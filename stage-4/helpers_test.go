package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const fleet = `{
 "teams": [{"team_id":"t1","token":"T1"},{"team_id":"t2","token":"T2"}],
 "deployments": [
  {"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0]},
  {"deployment_id":"d2","team_id":"t2","criticality":5,"windows":[3,0]},
  {"deployment_id":"d3","team_id":"t1","criticality":1,"windows":[0,1,2,3,4,5,6]}],
 "feed_token":"F","scanner_token":"S","ops_token":"O"}`

// service is a server under test, called through its handler.
type service struct {
	t    *testing.T
	dir  string
	v    *server
	keys int
}

type reply struct {
	status int
	raw    string
}

func start(t *testing.T) *service {
	s := &service{t: t, dir: t.TempDir()}
	s.restart()
	s.want(s.do("POST", "/_test/reset", "", "", fleet), 204, "")
	return s
}

// restart opens the same data again, as after a kill.
func (s *service) restart() {
	s.t.Helper()
	v, err := newServer(s.dir)
	if err != nil {
		s.t.Fatal(err)
	}
	s.v = v
}

func (s *service) do(method, target, token, key, body string) reply {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	s.v.ServeHTTP(w, r)
	return reply{w.Code, w.Body.String()}
}

func (s *service) get(target, token string) reply { return s.do("GET", target, token, "", "") }

// post sends a request with a key of its own.
func (s *service) post(target, token, body string) reply {
	s.keys++
	return s.do("POST", target, token, fmt.Sprintf("auto-%d", s.keys), body)
}

// want checks a status and, when one is given, an error code or the exact JSON.
func (s *service) want(got reply, status int, body string) {
	s.t.Helper()
	if got.status != status {
		s.t.Fatalf("status %d, want %d: %s", got.status, status, got.raw)
	}
	if status >= 400 {
		var e struct {
			Error struct{ Code, Message string }
		}
		json.Unmarshal([]byte(got.raw), &e)
		if e.Error.Code != body || e.Error.Message == "" {
			s.t.Fatalf("body %s, want code %s", got.raw, body)
		}
	} else if body != "" && normal(s.t, got.raw) != normal(s.t, body) {
		s.t.Fatalf("got  %s\nwant %s", got.raw, body)
	}
}

func normal(t *testing.T, raw string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

func (s *service) release(name string, day int, versions ...string) {
	s.t.Helper()
	for _, v := range versions {
		s.want(s.post("/releases", "F", fmt.Sprintf(`{"package":%q,"version":%q,"day":%d}`, name, v, day)), 201, "")
	}
}

// advise publishes an advisory on libz with the ranges given as JSON.
func (s *service) advise(id string, severity, day int, ranges string) {
	s.t.Helper()
	s.want(s.post("/advisories", "F", fmt.Sprintf(
		`{"advisory_id":%q,"package":"libz","ranges":%s,"severity":%d,"likelihood":5,"day":%d}`, id, ranges, severity, day)), 201, "")
}

func (s *service) scan(deployment string, day int, packages string) {
	s.t.Helper()
	s.want(s.post("/deployments/"+deployment+"/scans", "S", fmt.Sprintf(`{"day":%d,"packages":%s}`, day, packages)), 200, "")
}

func libz(v string) string { return fmt.Sprintf(`[{"package":"libz","version":%q}]`, v) }

// exposures lists the open exposures as "deployment/advisory@opened".
func (s *service) exposures(query string) string {
	s.t.Helper()
	got := s.get("/exposures"+query, "O")
	s.want(got, 200, "")
	var page struct {
		Exposures []exposureRowText
		HasMore   bool `json:"has_more"`
	}
	json.Unmarshal([]byte(got.raw), &page)
	var out []string
	for _, e := range page.Exposures {
		out = append(out, fmt.Sprintf("%s/%s@%d", e.D, e.A, e.Opened))
	}
	if page.HasMore {
		out = append(out, "more")
	}
	return strings.Join(out, " ")
}

type exposureRowText struct {
	D      string `json:"deployment_id"`
	A      string `json:"advisory_id"`
	Opened int    `json:"opened_day"`
}

// counted lists the exposures that rule 4 counts on a day.
func counted(d *deployment, day int64) []*exposedTo {
	var list []*exposedTo
	for _, e := range d.exposed {
		if e.open() && e.acceptedUntil(day) == nil {
			list = append(list, e)
		}
	}
	return list
}

// revise amends and withdraws some advisories and accepts some exposures. It has
// its own numbers, so that the fleet stays the one it was.
func revise(s *state, seed uint64) {
	rng := rand.New(rand.NewPCG(seed, 77))
	for _, a := range slices.SortedFunc(maps.Values(s.advisories), func(a, b *advisory) int { return a.number - b.number }) {
		switch rng.IntN(8) {
		case 0:
			s.withdraw(a, 0)
		case 1:
			severity := int64(rng.IntN(101))
			s.amend(a, []versionRange{{Introduced: a.Ranges[0].Introduced}}, &severity, 0)
		}
	}
	for _, d := range s.order {
		for _, e := range d.exposed {
			if e.open() && rng.IntN(4) == 0 {
				e.accept(0, int64(rng.IntN(5)))
			}
		}
	}
}

// covers reports whether an advisory covers a version now.
func (a *advisory) covers(v version) bool { return a.WithdrawnDay == nil && anyContains(a.Ranges, v) }

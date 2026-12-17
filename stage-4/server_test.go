package main

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

const z12 = `[{"introduced":"1.0.0","fixed":"1.2.0"}]`

func TestHealthAndUnknownRoutes(t *testing.T) {
	s := start(t)
	s.want(s.get("/health", ""), 200, "")
	for _, target := range []string{"/", "/nope", "/health/", "/releases", "/deployments", "/deployments/d1/scans", "/deployments/d1/x/y"} {
		s.want(s.get(target, "O"), 404, "not_found")
	}
}

func TestCallers(t *testing.T) {
	s := start(t)
	posts := map[string]string{"/releases": "F", "/advisories": "F", "/advisories/A/exploited": "F",
		"/deployments/d1/scans": "S", "/deployments/d1/changes": "O", "/tokens": "O", "/plans": "O", "/yanks": "F", "/freezes": "O T1"}
	for target, allowed := range posts {
		s.want(s.post(target, "", `{}`), 401, "unauthenticated")
		s.want(s.post(target, "nobody", `{}`), 401, "unauthenticated")
		for _, token := range []string{"F", "S", "O", "T1"} {
			if !strings.Contains(allowed, token) {
				s.want(s.post(target, token, `{}`), 403, "forbidden")
			}
		}
	}
	gets := map[string]string{"/summary": "O", "/advisories/A": "O", "/exposures": "O T1", "/deployments/d1": "O T1"}
	for target, allowed := range gets {
		s.want(s.get(target, "nobody"), 401, "unauthenticated")
		for _, token := range []string{"F", "S", "O", "T1"} {
			if !strings.Contains(allowed, token) {
				s.want(s.get(target, token), 403, "forbidden")
			}
		}
	}
	s.want(s.get("/deployments/d1", "T2"), 404, "not_found")
	s.want(s.get("/deployments/dx", "O"), 404, "not_found")
	s.want(s.get("/advisories/A", "O"), 404, "not_found")
}

// Each request carries every fault from one check on; the first one answers.
func TestCheckOrder(t *testing.T) {
	s := start(t)
	s.release("libz", 16, "1.0.0")
	const bad, stale = `{"day":"x"}`, `{"day":1,"packages":[{"package":"nope","version":"1.0.0"}]}`
	s.want(s.do("POST", "/deployments/dx/scans", "?", "", bad), 401, "unauthenticated")
	s.want(s.do("POST", "/deployments/dx/scans", "O", "", bad), 403, "forbidden")
	s.want(s.do("POST", "/deployments/dx/scans", "S", "", bad), 404, "not_found")
	s.want(s.do("POST", "/deployments/d1/scans", "S", "", stale), 422, "validation_failed")
	s.want(s.do("POST", "/deployments/d1/scans", "S", strings.Repeat("k", 201), stale), 422, "validation_failed")
	s.want(s.do("POST", "/deployments/d1/scans", "S", "used", `{"day":16,"packages":[]}`), 200, "")
	s.want(s.do("POST", "/deployments/d1/scans", "S", "used", bad), 422, "validation_failed")
	s.want(s.do("POST", "/deployments/d1/scans", "S", "used", stale), 409, "idempotency_key_reuse")
	s.want(s.do("POST", "/deployments/d1/scans", "S", "new", stale), 409, "stale_time")
	s.want(s.post("/deployments/d1/scans", "S", strings.Replace(stale, "1", "9", 1)), 409, "unknown_release")
	s.want(s.get("/summary", "O"), 200, `{"day":16,"open_exposures":0,"overdue":0,"exploited_open":0,"risk":0}`)
}

func TestInvalidBodies(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0")
	s.advise("A", 5, 0, z12)
	advisory := func(ranges string) string {
		return `{"advisory_id":"B","package":"libz","severity":1,"likelihood":1,"day":0,"ranges":` + ranges + `}`
	}
	eleven := "[" + strings.Repeat(`{"introduced":null,"fixed":null},`, 10) + `{"introduced":null,"fixed":null}]`
	for _, c := range []struct{ target, token, body string }{
		{"/releases", "F", ``},
		{"/releases", "F", `[]`},
		{"/releases", "F", `{"package":"a","version":"1.0.0","day":0}{}`},
		{"/releases", "F", "{\"package\":\"a\",\"version\":\"1.0.0\",\"day\":0,\"\xff\":1}"},
		{"/releases", "F", `{"package":"a","version":"1.0.0"}`},
		{"/releases", "F", `{"package":"a","version":"1.0.0","day":0,"x":1}`},
		{"/releases", "F", `{"package":"a","version":"1.0.0","Day":0}`},
		{"/releases", "F", `{"package":"A","version":"1.0.0","day":0}`},
		{"/releases", "F", `{"package":"a","version":"1.0","day":0}`},
		{"/releases", "F", `{"package":"a","version":null,"day":0}`},
		{"/releases", "F", `{"package":"a","version":"1.0.0","day":-1}`},
		{"/releases", "F", `{"package":"a","version":"1.0.0","day":1.0}`},
		{"/releases", "F", `{"package":"a","version":"1.0.0","day":true}`},
		{"/releases", "F", `{"package":"a","version":"1.0.0","day":"1"}`},
		{"/advisories", "F", advisory(`[]`)},
		{"/advisories", "F", advisory(eleven)},
		{"/advisories", "F", advisory(`[{"introduced":null}]`)},
		{"/advisories", "F", advisory(`[{"introduced":null,"fixed":null,"x":1}]`)},
		{"/advisories", "F", advisory(`[{"introduced":"1.0.0","fixed":"1.0.0"}]`)},
		{"/advisories", "F", advisory(`[null]`)},
		{"/advisories/A/exploited", "F", `{}`},
		{"/deployments/d1/scans", "S", `{"day":0}`},
		{"/deployments/d1/scans", "S", `{"day":0,"packages":null}`},
		{"/deployments/d1/scans", "S", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"},{"package":"libz","version":"1.0.0"}]}`},
		{"/deployments/d1/changes", "O", `{"day":0}`},
		{"/deployments/d1/changes", "O", `{"day":0,"criticality":6}`},
		{"/deployments/d1/changes", "O", `{"day":0,"criticality":null,"windows":[1]}`},
		{"/deployments/d1/changes", "O", `{"day":0,"windows":[]}`},
		{"/deployments/d1/changes", "O", `{"day":0,"windows":[1,1]}`},
		{"/deployments/d1/changes", "O", `{"day":0,"windows":[7]}`},
		{"/tokens", "O", `{"day":0,"token":"x"}`},
		{"/tokens", "O", `{"day":0,"token":"x","role":"ops"}`},
		{"/tokens", "O", `{"day":0,"token":"x","role":"feed","team_id":"t1"}`},
		{"/tokens", "O", `{"day":0,"token":"","role":"feed"}`},
		{"/plans", "O", `{"day":0,"slots":1001}`},
		{"/plans", "O", `{"day":0,"slots":-1}`},
	} {
		if got := s.post(c.target, c.token, c.body); got.status != 422 {
			t.Errorf("%s %s: %d %s", c.target, c.body, got.status, got.raw)
		}
	}
}

func TestInvalidResetChangesNothing(t *testing.T) {
	s := start(t)
	for _, swap := range [][2]string{
		{`"T2"`, `"T1"`}, {`"O"`, `"F"`}, {`"O"`, `""`}, {`"t2","token"`, `"t1","token"`}, {`"d2"`, `"d1"`},
		{`"team_id":"t2","crit`, `"team_id":"t9","crit`}, {`:3,`, `:0,`}, {`[0]`, `[]`}, {`[3,0]`, `[3,3]`}, {`"d1"`, `"d/1"`},
		{`"ops_token"`, `"x":1,"ops_token"`}, {`"criticality":3,`, ``},
	} {
		body := strings.Replace(fleet, swap[0], swap[1], 1)
		if body == fleet {
			t.Fatalf("%v changes nothing", swap)
		}
		if got := s.do("POST", "/_test/reset", "", "", body); got.status != 422 {
			t.Errorf("%v: %d", swap, got.status)
		}
	}
	s.want(s.get("/deployments/d2", "T2"), 200,
		`{"deployment":{"deployment_id":"d2","team_id":"t2","criticality":5,"windows":[3,0],"packages":[],"last_scan_day":null}}`)
}

func TestAdvisoryResponses(t *testing.T) {
	s := start(t)
	body := `{"advisory_id":"A1","package":"libz","ranges":[{"introduced":null,"fixed":"1.2.0"}],"severity":75,"likelihood":120,"day":3}`
	want := `{"advisory":{"advisory_id":"A1","ecosystem":"plain","package":"libz","ranges":[{"introduced":null,"fixed":"1.2.0"}],"severity":75,"likelihood":120,"published_day":3,"exploited_day":null,"amended_day":null,"withdrawn_day":null}}`
	s.want(s.post("/advisories", "F", body), 201, want)
	s.want(s.post("/advisories", "F", body), 409, "already_exists")
	s.want(s.get("/advisories/A1", "O"), 200, want)
	flagged := strings.Replace(want, `"exploited_day":null`, `"exploited_day":9`, 1)
	s.want(s.post("/advisories/A1/exploited", "F", `{"day":9}`), 200, flagged)
	s.want(s.post("/advisories/A1/exploited", "F", `{"day":9}`), 409, "already_exploited")
	s.want(s.get("/advisories/A1", "O"), 200, flagged)
}

func TestExposuresOpenAndClose(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0")
	s.scan("d1", 1, libz("1.0.0"))
	s.advise("A", 75, 2, z12) // opens by publication
	s.scan("d2", 3, libz("1.1.0"))
	if got := s.exposures(""); got != "d1/A@2 d2/A@3" {
		t.Fatal(got)
	}
	s.scan("d1", 4, libz("1.1.0")) // still inside: the same exposure
	s.want(s.get("/exposures?deployment_id=d1", "T1"), 200, `{"exposures":[{"deployment_id":"d1","advisory_id":"A",
		"ecosystem":"plain","package":"libz","version":"1.1.0","via":["libz"],"opened_day":2,"fix_by":32,"exploited":false,"overdue":false,"accepted_until":null}],"has_more":false}`)
	s.scan("d1", 5, libz("1.2.0"))
	s.scan("d2", 5, `[]`)
	if got := s.exposures(""); got != "" {
		t.Fatal(got)
	}
	s.scan("d1", 6, libz("1.0.0")) // holds again: a new exposure
	if got := s.exposures(""); got != "d1/A@6" {
		t.Fatal(got)
	}
}

func TestRiskAndOverdue(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0")
	s.scan("d1", 0, libz("1.0.0"))
	s.advise("A", 90, 0, z12)
	s.advise("B", 40, 0, z12)
	summary := func(day, overdue, exploited, risk int) {
		t.Helper()
		s.want(s.get("/summary", "O"), 200, fmt.Sprintf(
			`{"day":%d,"open_exposures":2,"overdue":%d,"exploited_open":%d,"risk":%d}`, day, overdue, exploited, risk))
	}
	summary(0, 0, 0, 3*90+3*40)
	s.release("libq", 7, "1.0.0")
	summary(7, 0, 0, 3*90+3*40)
	s.want(s.post("/advisories/A/exploited", "F", `{"day":8}`), 200, "")
	summary(8, 1, 1, 3*90*10*5+3*40)
	s.want(s.post("/deployments/d1/changes", "O", `{"day":8,"criticality":5}`), 200, "")
	summary(8, 1, 1, 5*90*10*5+5*40)
}

func TestFixByBands(t *testing.T) {
	for severity, want := range map[int64]int64{100: 7, 90: 7, 89: 30, 70: 30, 69: 90, 40: 90, 39: 180, 0: 180} {
		if got := daysToFix(severity); got != want {
			t.Errorf("severity %d: %d, want %d", severity, got, want)
		}
	}
}

func TestExposurePages(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0")
	for _, id := range []string{"b", "B", "a"} {
		s.advise(id, 1, 0, z12)
	}
	for _, d := range []string{"d3", "d1", "d2"} {
		s.scan(d, 0, libz("1.0.0"))
	}
	for query, want := range map[string]string{
		"":                                      "d1/B@0 d1/a@0 d1/b@0 d2/B@0 d2/a@0 d2/b@0 d3/B@0 d3/a@0 d3/b@0",
		"?limit=2":                              "d1/B@0 d1/a@0 more",
		"?limit=2&after=d1/a":                   "d1/b@0 d2/B@0 more",
		"?limit=3&after=d2/b":                   "d3/B@0 d3/a@0 d3/b@0",
		"?after=d2/Z&limit=1":                   "d2/a@0 more",
		"?after=d20/Z&limit=1":                  "d3/B@0 more",
		"?after=d3/b":                           "",
		"?deployment_id=d2&after=d1/b":          "d2/B@0 d2/a@0 d2/b@0",
		"?deployment_id=d2&after=d2/B":          "d2/a@0 d2/b@0",
		"?deployment_id=d2&after=d3/B":          "",
		"?deployment_id=d2&limit=3":             "d2/B@0 d2/a@0 d2/b@0",
		"?deployment_id=d2&after=d2%2Fa&x=1":    "d2/b@0",
		"?limit=500&after=0/0&deployment_id=d3": "d3/B@0 d3/a@0 d3/b@0",
	} {
		if got := s.exposures(query); got != want {
			t.Errorf("%s: %s, want %s", query, got, want)
		}
	}
	for _, query := range []string{"limit=0", "limit=501", "limit=", "limit=x", "limit=1.0", "after=d1", "after=", "after=d1/", "after=/a", "after=d1/a/b"} {
		s.want(s.get("/exposures?"+query, "O"), 422, "validation_failed")
	}
	s.want(s.get("/exposures?deployment_id=dx", "O"), 404, "not_found")
	s.want(s.get("/exposures?deployment_id=d2", "T1"), 404, "not_found")
	if got := s.get("/exposures", "T2"); strings.Count(got.raw, `"d2"`) != 3 || strings.Contains(got.raw, `"d1"`) {
		t.Error(got.raw)
	}
}

func TestReplay(t *testing.T) {
	s := start(t)
	const body = `{"package":"libz","version":"1.0.0","day":4}`
	first := s.do("POST", "/releases", "F", "k", body)
	s.want(first, 201, "")
	refused := s.do("POST", "/releases", "F", "k2", body)
	s.want(refused, 409, "already_released")
	stale := s.do("POST", "/releases", "F", "k3", `{"package":"libz","version":"1.0.0","day":1}`)
	s.want(stale, 409, "stale_time")
	s.release("libz", 9, "2.0.0")

	s.want(s.post("/tokens", "O", `{"role":"feed","token":"F2","day":9}`), 200, `{"token":{"role":"feed","day":9}}`)
	s.want(s.do("POST", "/releases", "F", "k", body), 401, "unauthenticated")
	for round := 0; round < 2; round++ {
		if got := s.do("POST", "/releases", "F2", "k", `{ "day":4, "version":"1.0.0", "package":"libz" }`); got != first {
			t.Errorf("replay %+v, want %+v", got, first)
		}
		if got := s.do("POST", "/releases", "F2", "k2", body); got != refused {
			t.Errorf("replay %+v, want %+v", got, refused)
		}
		if got := s.do("POST", "/releases", "F2", "k3", `{"package":"libz","version":"1.0.0","day":1}`); got != stale {
			t.Errorf("replay %+v, want %+v", got, stale)
		}
		s.want(s.do("POST", "/releases", "F2", "k", `{"package":"libz","version":"1.0.1","day":4}`), 409, "idempotency_key_reuse")
		s.want(s.do("POST", "/advisories/A/exploited", "F2", "k", `{"day":4}`), 404, "not_found")
		s.restart()
	}
	// Another caller's key is another key, and an unrecorded refusal uses none.
	s.want(s.do("POST", "/plans", "O", "k", `{"day":9,"slots":"x"}`), 422, "validation_failed")
	s.want(s.do("POST", "/plans", "O", "k", `{"day":9,"slots":0}`), 201, `{"plan":{"day":9,"slots":0,"upgrades":[]}}`)
	s.want(s.do("POST", "/tokens", "O", "k", `{"day":9,"role":"feed","token":"F3"}`), 409, "idempotency_key_reuse")
}

func TestTokens(t *testing.T) {
	s := start(t)
	s.want(s.post("/tokens", "O", `{"team_id":"t1","token":"N1","day":2}`), 200, `{"token":{"team_id":"t1","day":2}}`)
	s.want(s.get("/deployments/d1", "T1"), 401, "unauthenticated")
	s.want(s.get("/deployments/d1", "N1"), 200, "")
	s.want(s.post("/tokens", "O", `{"team_id":"t9","token":"N1","day":2}`), 404, "not_found")
	for _, held := range []string{"T1", "N1", "T2", "F", "S", "O"} {
		s.want(s.post("/tokens", "O", `{"team_id":"t2","token":"`+held+`","day":2}`), 409, "token_taken")
	}
}

func TestChangeKeepsFixBy(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0")
	s.scan("d1", 0, libz("1.0.0"))
	s.advise("A", 75, 0, z12)
	before := s.get("/exposures", "O")
	s.want(s.post("/deployments/d1/changes", "O", `{"day":20,"criticality":5,"windows":[4,1]}`), 200,
		`{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":5,"windows":[4,1],"packages":[{"ecosystem":"plain","package":"libz","version":"1.0.0"}],"last_scan_day":0}}`)
	if after := s.get("/exposures", "O"); after != before {
		t.Errorf("%s became %s", before.raw, after.raw)
	}
}

func TestConcurrentRequestsTakeEffectOnce(t *testing.T) {
	race := func(s *service, target, token, body string, key func(int) string) map[reply]int {
		var mu sync.Mutex
		var wg sync.WaitGroup
		got := map[reply]int{}
		for i := range 50 {
			wg.Go(func() {
				r := s.do("POST", target, token, key(i), body)
				mu.Lock()
				got[r]++
				mu.Unlock()
			})
		}
		wg.Wait()
		return got
	}
	for target, c := range map[string][3]string{
		"/releases":   {"F", `{"package":"libz","version":"%d.0.0","day":0}`, "already_released"},
		"/advisories": {"F", `{"advisory_id":"A%d","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":1,"likelihood":1,"day":0}`, "already_exists"},
		"/plans":      {"O", `{"day":%d,"slots":3}`, "already_planned"},
		"/tokens":     {"O", `{"team_id":"t1","token":"new%d","day":0}`, "token_taken"},
		"/yanks":      {"F", `{"ecosystem":"wren","package":"old","version":"%d.0.0","day":0}`, "already_yanked"},
	} {
		s := start(t) // its own: an accepted plan makes earlier days stale
		s.releaseIn(wren, "old", 0, "0.0.0", "1.0.0")
		same := race(s, target, c[0], fmt.Sprintf(c[1], 0), func(int) string { return "same" + target })
		if len(same) != 1 {
			t.Errorf("%s: one key got %d answers", target, len(same))
		}
		winners := 0
		for r, n := range race(s, target, c[0], fmt.Sprintf(c[1], 1), func(i int) string { return fmt.Sprint(target, i) }) {
			if r.status < 300 {
				winners += n
			} else {
				s.want(r, 409, c[2])
			}
		}
		if winners != 1 {
			t.Errorf("%s: %d winners", target, winners)
		}
	}
}

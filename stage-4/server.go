package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxBody   = 8 << 20
	maxImport = 512 << 20
)

// server answers HTTP requests. Every request sees and changes the state under
// one lock, so requests take effect one after another.
type server struct {
	dir     string // where the journal is
	mu      gate
	state   *state
	journal *journal
}

func newServer(dir string) (*server, error) {
	j, s, err := openJournal(dir)
	if err != nil {
		return nil, err
	}
	return &server{dir: dir, state: s, journal: j}, nil
}

func (v *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch r.Method {
	case http.MethodGet:
		if path == "/health" {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			return
		}
		if serveDashboard(w, path) {
			return
		}
		if path == "/_test/export" {
			v.export(w)
			return
		}
		if read := findRead(path); read != nil {
			v.read(w, r, read)
			return
		}
	case http.MethodPost:
		if path == "/_test/reset" {
			v.reset(w, r)
			return
		}
		if path == "/_test/import" {
			v.load(w, r)
			return
		}
		if e, ok := findEndpoint(path); ok {
			v.write(w, r, e)
			return
		}
	}
	writeRefusal(w, refuse(http.StatusNotFound, "not_found", "there is no such endpoint"))
}

// --- responses

func writeJSON(w http.ResponseWriter, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		internalError(w, err)
		return
	}
	writeBody(w, status, body)
}

func writeBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

func (f *refusal) body() any {
	return map[string]any{"error": map[string]string{"code": f.code, "message": f.message}}
}

func writeRefusal(w http.ResponseWriter, f *refusal) { writeJSON(w, f.status, f.body()) }

func internalError(w http.ResponseWriter, err error) {
	log.Printf("internal error: %v", err)
	writeRefusal(w, refuse(http.StatusInternalServerError, "internal", "the service could not complete the request"))
}

// --- callers

// authenticate finds the caller of a request from its bearer token.
func (s *state) authenticate(r *http.Request) (string, *refusal) {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if caller, known := s.callers[token]; known && strings.EqualFold(scheme, "Bearer") {
		return caller, nil
	}
	return "", refuse(http.StatusUnauthorized, "unauthenticated", "a known bearer token is required")
}

var errForbidden = refuse(http.StatusForbidden, "forbidden", "this caller may not do that")

// --- the POST endpoints of §12

func (v *server) write(w http.ResponseWriter, r *http.Request, e endpoint) {
	// Reading and validating need no state. A fault in them is reported in its
	// turn, after the checks that come before it (§4).
	key := r.Header.Get("Idempotency-Key")
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var req request
	if err == nil {
		req, err = e.parseRequest(raw)
	}
	if n := characters(key); n < 1 || n > 200 {
		err = errors.New("an Idempotency-Key header of 1 to 200 characters is required")
	}

	status, body, failure := v.complete(r, e, key, req, err)
	if failure != nil {
		internalError(w, failure)
		return
	}
	writeBody(w, status, body)
}

func characters(s string) int {
	if utf8.ValidString(s) {
		return utf8.RuneCountInString(s)
	}
	return len(s)
}

// complete takes a request through the checks of §4 and, once it has got as
// far as the repeated-key check, records its outcome.
func (v *server) complete(r *http.Request, e endpoint, key string, req request, invalidBody error) (int, []byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s := v.state
	refused := func(f *refusal) (int, []byte, error) {
		body, err := json.Marshal(f.body())
		return f.status, body, err
	}

	caller, failed := s.authenticate(r)
	if failed != nil {
		return refused(failed)
	}
	if !e.allows(caller) {
		return refused(errForbidden)
	}
	if e.known != nil && !e.known(s) {
		return refused(refuse(http.StatusNotFound, "not_found", "the path names an unknown id"))
	}
	if invalidBody != nil {
		return refused(invalid(invalidBody))
	}
	if one, ok := req.(resolver); ok {
		if err := one.resolve(s); err != nil {
			return refused(invalid(err))
		}
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		return 0, nil, err
	}
	if first, repeated := s.answers[answerKey{caller, key}]; repeated {
		if first.request != requestHash(r.URL.Path, canonical) {
			return refused(refuse(http.StatusConflict, "idempotency_key_reuse", "the key was used for a different request"))
		}
		return first.status, first.response, nil
	}

	var status int
	var response any
	if earliest := s.earliestFor(req); req.day() < earliest {
		failed = refuse(http.StatusConflict, "stale_time", "day %d is before day %d", req.day(), earliest)
	} else {
		status, response, failed = req.prepare(s, caller)
	}
	if failed != nil {
		status, response = failed.status, failed.body()
	}
	body, err := json.Marshal(response)
	if err != nil {
		return 0, nil, err
	}
	rec := &record{Caller: caller, Key: []byte(key), Path: r.URL.Path, Body: canonical, Status: status, Response: body}
	if err := v.journal.append(rec); err != nil {
		return 0, nil, err
	}
	s.apply(rec, req)
	return status, body, nil
}

// --- the GET endpoints

// reader answers a GET for an authenticated caller.
type reader func(s *state, caller string, query url.Values) (any, *refusal)

func findRead(path string) reader {
	part := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch {
	case path == "/exposures":
		return readExposures
	case path == "/summary":
		return opsOnly(readSummary)
	case len(part) == 2 && part[0] == "deployments":
		return func(s *state, caller string, query url.Values) (any, *refusal) {
			d, failed := s.visibleDeployment(caller, part[1])
			if failed != nil {
				return nil, failed
			}
			day, failed := s.asOf(query)
			if failed != nil {
				return nil, failed
			}
			return map[string]any{"deployment": d.record(day)}, nil
		}
	case len(part) == 2 && part[0] == "advisories":
		return opsOnly(func(s *state, _ string, _ url.Values) (any, *refusal) {
			a := s.advisories[part[1]]
			if a == nil {
				return nil, refuse(http.StatusNotFound, "not_found", "there is no such advisory")
			}
			return map[string]any{"advisory": *a}, nil
		})
	}
	return nil
}

func opsOnly(read reader) reader {
	return func(s *state, caller string, query url.Values) (any, *refusal) {
		if caller != ops {
			return nil, errForbidden
		}
		return read(s, caller, query)
	}
}

func (v *server) read(w http.ResponseWriter, r *http.Request, read reader) {
	// A response has copies, or what never changes, so writing it as JSON does not
	// keep the writers waiting.
	response, failed := func() (any, *refusal) {
		v.mu.RLock()
		defer v.mu.RUnlock()
		caller, failed := v.state.authenticate(r)
		if failed != nil {
			return nil, failed
		}
		return read(v.state, caller, r.URL.Query())
	}()
	status := http.StatusOK
	if failed != nil {
		status, response = failed.status, failed.body()
	}
	body, err := json.Marshal(response)
	if err != nil {
		internalError(w, err)
		return
	}
	writeBody(w, status, body)
}

// visibleDeployment finds a deployment ops or its own team asks for.
func (s *state) visibleDeployment(caller, id string) (*deployment, *refusal) {
	if !opsOrTeam(caller) {
		return nil, errForbidden
	}
	d := s.deployments[id]
	if d == nil || caller != ops && caller != teamCaller(d.TeamID) {
		return nil, refuse(http.StatusNotFound, "not_found", "there is no such deployment")
	}
	return d, nil
}

var dayText = regexp.MustCompile(`^(?:0|[1-9][0-9]*)$`)

// asOf is the day whose end a read shows. Without as_of that is the highest
// accepted day, which has seen every request so far.
func (s *state) asOf(query url.Values) (int64, *refusal) {
	if !query.Has("as_of") {
		return s.day, nil
	}
	return dayOf(query, "as_of", s.earliest, s.day)
}

// asOfKnown reads as_of, and the day whose knowledge a read answers with: the
// latest without known.
func (s *state) asOfKnown(query url.Values) (day, known int64, failed *refusal) {
	if day, failed = s.asOf(query); failed != nil || !query.Has("known") {
		return day, forever, failed
	}
	if !query.Has("as_of") {
		return 0, 0, invalid(errors.New("known goes with as_of"))
	}
	known, failed = dayOf(query, "known", max(day, s.firstKnown), s.day)
	return day, known, failed
}

func dayOf(query url.Values, name string, low, high int64) (int64, *refusal) {
	text := query.Get(name)
	day, err := strconv.ParseInt(text, 10, 64)
	if err != nil || !dayText.MatchString(text) || day < low || day > high {
		return 0, invalid(fmt.Errorf("%s must be an integer from %d to %d", name, low, high))
	}
	return day, nil
}

type exposureRow struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	packageID
	Version   version  `json:"version"`
	Via       []string `json:"via"`
	OpenedDay int64    `json:"opened_day"`
	FixBy     int64    `json:"fix_by"`
	Exploited bool     `json:"exploited"`
	Overdue   bool     `json:"overdue"`

	AcceptedUntil *int64 `json:"accepted_until"`
}

var limitText = regexp.MustCompile(`^[1-9][0-9]{0,2}$`)

func readExposures(s *state, caller string, query url.Values) (any, *refusal) {
	if !opsOrTeam(caller) {
		return nil, errForbidden
	}
	limit := 100
	if query.Has("limit") {
		text := query.Get("limit")
		limit, _ = strconv.Atoi(text)
		if !limitText.MatchString(text) || limit > 500 {
			return nil, invalid(errors.New("limit must be an integer from 1 to 500"))
		}
	}
	var afterDeployment, afterAdvisory string
	if query.Has("after") {
		afterDeployment, afterAdvisory, _ = strings.Cut(query.Get("after"), "/")
		if !idText.MatchString(afterDeployment) || !idText.MatchString(afterAdvisory) {
			return nil, invalid(errors.New("after must be <deployment_id>/<advisory_id>"))
		}
	}
	ecosystem := query.Get("ecosystem")
	if query.Has("ecosystem") && !isEcosystem(ecosystem) {
		return nil, invalid(errors.New("ecosystem must be plain, wren, heron or crane"))
	}
	day, known, failed := s.asOfKnown(query)
	if failed != nil {
		return nil, failed
	}
	deployments := s.order
	if query.Has("deployment_id") {
		d, failed := s.visibleDeployment(caller, query.Get("deployment_id"))
		if failed != nil {
			return nil, failed
		}
		deployments = []*deployment{d}
	}

	rows, more := []exposureRow{}, false
	start, _ := slices.BinarySearchFunc(deployments, afterDeployment, func(d *deployment, id string) int {
		return strings.Compare(d.ID, id)
	})
list:
	for _, d := range deployments[start:] {
		if caller != ops && caller != teamCaller(d.TeamID) {
			continue
		}
		after := ""
		if d.ID == afterDeployment {
			after = afterAdvisory
		}
		ran := d.ranOn(day, known)
		for e := range d.exposures(day, known, after) {
			if ecosystem != "" && e.advisory.Ecosystem != ecosystem {
				continue
			}
			if len(rows) == limit {
				more = true
				break list
			}
			i, _ := ran.find(e.advisory.packageID)
			rows = append(rows, exposureRow{d.ID, e.advisory.ID, e.advisory.packageID, ran.Packages[i].Version, ran.via(i),
				e.openedDay, e.fixBy, e.exploited, e.overdue, e.acceptedUntil})
		}
	}
	return map[string]any{"exposures": rows, "has_more": more}, nil
}

func readSummary(s *state, _ string, query url.Values) (any, *refusal) {
	day, known, failed := s.asOfKnown(query)
	if failed != nil {
		return nil, failed
	}
	var sum struct {
		Day           int64 `json:"day"`
		OpenExposures int64 `json:"open_exposures"`
		Overdue       int64 `json:"overdue"`
		ExploitedOpen int64 `json:"exploited_open"`
		Risk          int64 `json:"risk"`
	}
	sum.Day = day
	for _, d := range s.order {
		criticality := d.pastSettings.at(day, d.settings).Criticality
		for e := range d.exposures(day, known, "") {
			sum.OpenExposures++
			if e.overdue {
				sum.Overdue++
			}
			if e.exploited {
				sum.ExploitedOpen++
			}
			sum.Risk += e.weight(criticality)
		}
	}
	return sum, nil
}

// --- the /_test/ endpoints

func (v *server) reset(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	var req *resetRequest
	if err == nil {
		req, err = parseReset(raw)
	}
	if err != nil {
		writeRefusal(w, invalid(err))
		return
	}
	canonical, err := json.Marshal(req)
	if err != nil {
		internalError(w, err)
		return
	}
	next, err := newJournal(v.dir)
	if err != nil {
		internalError(w, err)
		return
	}
	if err := next.append(&record{Reset: canonical}); err != nil {
		next.discard()
		internalError(w, err)
		return
	}
	v.replace(w, newState(req), next)
}

func (v *server) load(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxImport))
	var lines io.Reader
	var from *record
	if err == nil {
		lines, from, err = parseExport(raw)
	}
	if err != nil {
		writeRefusal(w, invalid(err))
		return
	}
	next, err := newJournal(v.dir)
	if err != nil {
		internalError(w, err)
		return
	}
	s, err := next.fill(lines)
	if err == nil && from != nil {
		err = next.append(from)
		s.mark(from)
	}
	if err != nil {
		next.discard()
		if failed := (*fs.PathError)(nil); errors.As(err, &failed) { // the new file, not the document
			internalError(w, err)
		} else {
			writeRefusal(w, invalid(err))
		}
		return
	}
	v.replace(w, s, next)
}

// replace puts a whole new state in the place of the current one. Everything
// slow has happened before it takes the lock.
func (v *server) replace(w http.ResponseWriter, s *state, next *journal) {
	v.mu.Lock()
	err := v.journal.replaceWith(next)
	if err == nil {
		v.state = s
	}
	v.mu.Unlock()
	if err != nil {
		internalError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (v *server) export(w http.ResponseWriter) {
	v.mu.RLock()
	h := history{packed: v.journal.packed, tail: bytes.Clone(v.journal.tail)}
	v.mu.RUnlock()
	writeExport(w, h)
}

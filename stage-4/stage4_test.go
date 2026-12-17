package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func (s *service) amend(id string, day int, fields string) reply {
	return s.post("/advisories/"+id+"/amendments", "F", fmt.Sprintf(`{"day":%d,%s}`, day, fields))
}

func (s *service) accept(token, deployment, advisory string, until, day int) reply {
	return s.post("/acceptances", token, fmt.Sprintf(`{"deployment_id":%q,"advisory_id":%q,"until":%d,"day":%d}`, deployment, advisory, until, day))
}

// opened lists the open exposures as "deployment/advisory@opened<=fix_by", with
// what else is true of them.
func (s *service) opened(query string) string {
	s.t.Helper()
	got := s.get("/exposures"+query, "O")
	s.want(got, 200, "")
	var rows struct{ Exposures []map[string]any }
	if err := json.Unmarshal([]byte(got.raw), &rows); err != nil {
		s.t.Fatal(err)
	}
	var out []string
	for _, e := range rows.Exposures {
		text := fmt.Sprintf("%v/%v@%v<=%v", e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"])
		for _, name := range []string{"exploited", "overdue"} {
			if e[name] == true {
				text += " " + name
			}
		}
		if e["accepted_until"] != nil {
			text += fmt.Sprintf(" until %v", e["accepted_until"])
		}
		out = append(out, text)
	}
	return strings.Join(out, ", ")
}

func (s *service) see(query, want string) {
	s.t.Helper()
	if got := s.opened(query); got != want {
		s.t.Fatalf("%s: %s, want %s", query, got, want)
	}
}

func (s *service) risk(query string, overdue, exploited, risk int) {
	s.t.Helper()
	got := s.get("/summary"+query, "O")
	s.want(got, 200, "")
	var sum struct {
		Overdue, Risk int
		Exploited     int `json:"exploited_open"`
	}
	json.Unmarshal([]byte(got.raw), &sum)
	if sum.Overdue != overdue || sum.Exploited != exploited || sum.Risk != risk {
		s.t.Fatalf("%s: %s, want %d overdue, %d exploited, risk %d", query, got.raw, overdue, exploited, risk)
	}
}

func libzFleet(t *testing.T) *service {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0")
	return s
}

func TestAmendment(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 50, 0, below("1.1.0"))
	s.scan("d1", 0, libz("1.0.0"))
	s.scan("d2", 1, libz("1.1.0"))
	body := `{"day":3,"ranges":[{"introduced":"1.1.0","fixed":null}]}`
	first := s.do("POST", "/advisories/A/amendments", "F", "k", body)
	s.want(first, 200, `{"advisory":{"advisory_id":"A","ecosystem":"plain","package":"libz","ranges":[{"introduced":"1.1.0","fixed":null}],
		"severity":50,"likelihood":5,"published_day":0,"exploited_day":null,"amended_day":3,"withdrawn_day":null}}`)
	s.want(s.get("/advisories/A", "O"), 200, first.raw)
	s.see("", "d2/A@3<=93")
	// A severity moves the fix-by day of what is open, on the days from then on.
	s.want(s.amend("A", 5, `"severity":95`), 200, "")
	s.see("", "d2/A@3<=10")
	s.see("?as_of=4", "d2/A@3<=93")
	s.see("?as_of=2", "d1/A@0<=90")
	s.want(s.amend("A", 12, `"severity":95`), 200, "") // the same again still counts
	if got := s.get("/advisories/A", "O").raw; !strings.Contains(got, `"amended_day":12`) {
		t.Error(got)
	}
	s.see("", "d2/A@3<=10 overdue")
	s.see("?as_of=10", "d2/A@3<=10")
	for range 2 {
		if got := s.do("POST", "/advisories/A/amendments", "F", "k", body); got != first {
			t.Errorf("%+v, want %+v", got, first)
		}
		s.want(s.do("POST", "/advisories/A/amendments", "F", "k", `{"day":3,"severity":1}`), 409, "idempotency_key_reuse")
		s.restart()
	}
	s.want(s.amend("A", 11, `"severity":95`), 409, "stale_time")
}

func TestWithdrawal(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 50, 0, below("1.1.0"))
	s.scan("d1", 0, libz("1.0.0"))
	first := s.do("POST", "/advisories/A/withdrawal", "F", "k", `{"day":4}`)
	s.want(first, 200, "")
	if !strings.Contains(first.raw, `"amended_day":null,"withdrawn_day":4`) || !strings.Contains(first.raw, `"fixed":"1.1.0"`) {
		t.Error(first.raw)
	}
	s.see("", "")
	s.see("?as_of=3", "d1/A@0<=90")
	s.want(s.do("POST", "/advisories/A/withdrawal", "F", "k", `{"day":4}`), 200, first.raw)
	s.want(s.post("/advisories/A/withdrawal", "F", `{"day":4}`), 409, "withdrawn")
	s.want(s.amend("A", 4, `"severity":1`), 409, "withdrawn")
	s.want(s.post("/advisories/A/exploited", "F", `{"day":4}`), 409, "withdrawn")
	s.advise("A2", 50, 4, below("1.1.0"))
	s.want(s.post("/advisories/A", "F", `{}`), 404, "not_found")
	s.want(s.post("/advisories", "F", `{"advisory_id":"A","package":"libz","ranges":[{"introduced":null,"fixed":null}],"severity":1,"likelihood":1,"day":4}`), 409, "already_exists")
	s.want(s.accept("O", "d1", "A", 9, 4), 409, "not_exposed")
	s.scan("d1", 5, libz("1.1.0"))
	s.scan("d1", 6, libz("1.0.0"))
	s.see("", "d1/A2@6<=96")
}

func TestLateFlag(t *testing.T) {
	s := libzFleet(t)
	s.release("libq", 2, "1.0.0")
	s.advise("A", 50, 2, below("1.1.0"))
	s.scan("d1", 3, libz("1.0.0"))
	s.want(s.post("/advisories/A/exploited", "F", `{"day":9,"since":1}`), 409, "before_publication")
	got := s.do("POST", "/advisories/A/exploited", "F", "k", `{"day":10,"since":5}`)
	s.want(got, 200, "")
	if !strings.Contains(got.raw, `"exploited_day":5`) {
		t.Error(got.raw)
	}
	s.want(s.do("POST", "/advisories/A/exploited", "F", "k", `{"day":10,"since":5}`), 200, got.raw)
	s.want(s.do("POST", "/advisories/A/exploited", "F", "k", `{"day":10}`), 409, "idempotency_key_reuse")
	// The order of the checks: already flagged comes before the publication.
	s.want(s.post("/advisories/A/exploited", "F", `{"day":10,"since":0}`), 409, "already_exploited")
	s.see("?as_of=4", "d1/A@3<=93")
	s.see("?as_of=5", "d1/A@3<=93 exploited")
	s.see("?as_of=5&known=9", "d1/A@3<=93")
	s.see("?as_of=5&known=10", "d1/A@3<=93 exploited")
	s.want(s.post("/advisories/A/withdrawal", "F", `{"day":10}`), 200, "")
	s.want(s.post("/advisories/A/exploited", "F", `{"day":10,"since":0}`), 409, "withdrawn")
}

// The worked example of the brief: a late scan splits an exposure in two.
func TestLateScanSplitsAnExposure(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 50, 0, below("1.1.0"))
	s.scan("d1", 4, libz("1.0.0"))
	s.scan("d1", 10, libz("1.0.0"))
	s.see("", "d1/A@4<=94")
	late := s.post("/deployments/d1/scans", "S", `{"day":6,"packages":`+libz("1.2.0")+`}`)
	// The answer shows the deployment as it is now.
	s.want(late, 200, `{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0],"packages":[{"ecosystem":"plain","package":"libz","version":"1.0.0"}],"last_scan_day":10}}`)
	for range 2 {
		s.see("", "d1/A@10<=100")
		s.see("?as_of=5", "d1/A@4<=94")
		s.see("?as_of=6", "")
		s.see("?as_of=9", "")
		s.see("?as_of=9&known=10", "")
		s.restart()
	}
	s.release("libq", 11, "1.0.0")
	s.scan("d1", 8, libz("1.1.0")) // also on an earlier day than another
	s.see("?as_of=9&known=10", "")
	// What was known of day 9 before a late scan that comes on day 12.
	s.release("libq", 12, "1.1.0")
	s.scan("d1", 8, libz("1.0.0")) // the last scan of day 8 counts
	s.see("", "d1/A@8<=98")
	s.see("?as_of=9", "d1/A@8<=98")
	s.see("?as_of=9&known=11", "")
	s.see("?as_of=10&known=11", "d1/A@10<=100")
	if got := s.get("/deployments/d1", "O").raw; !strings.Contains(got, `"last_scan_day":10`) {
		t.Error(got)
	}
	// 14 days back and no more, whatever release it names (R23).
	s.release("libz", 24, "3.0.0")
	s.want(s.post("/deployments/d2/scans", "S", `{"day":9,"packages":[]}`), 409, "stale_time")
	s.scan("d2", 10, libz("3.0.0"))
	s.want(s.post("/freezes", "O", `{"deployment_id":"d1","from":30,"until":30,"day":23}`), 409, "stale_time")
	s.want(s.post("/deployments/d2/scans", "S", `{"day":24,"packages":[{"package":"libz","version":"9.0.0"}]}`), 409, "unknown_release")
}

// A late scan meets the advisories as they were at its own moment.
func TestLateScanMeetsEarlierTerms(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 50, 2, below("1.1.0"))
	s.want(s.amend("A", 5, `"ranges":[{"introduced":"1.2.0","fixed":null}]`), 200, "")
	s.advise("B", 50, 7, below("1.1.0"))
	s.want(s.post("/advisories/B/withdrawal", "F", `{"day":9}`), 200, "")
	s.scan("d1", 1, libz("1.0.0"))
	s.see("", "")
	for day, want := range map[int]string{1: "", 2: "d1/A@2<=92", 4: "d1/A@2<=92", 5: "", 7: "d1/B@7<=97", 8: "d1/B@7<=97", 9: ""} {
		s.see(fmt.Sprint("?as_of=", day), want)
	}
	// On one day the order of acceptance decides: the scan comes after the amendment.
	s.scan("d2", 5, libz("1.0.0"))
	s.see("?as_of=5", "")
	s.scan("d2", 5, libz("1.2.0"))
	s.see("?as_of=5", "d2/A@5<=95")
}

func TestKnownChecks(t *testing.T) {
	s := libzFleet(t)
	s.release("libq", 20, "1.0.0")
	for _, target := range []string{"/exposures", "/summary"} {
		for _, query := range []string{"known=5", "known=", "as_of=5&known=", "as_of=5&known=4", "as_of=5&known=21", "as_of=5&known=x", "as_of=5&known=05",
			"as_of=5&known=1e1", "as_of=x&known=5", "as_of=5&known=-1", "as_of=5&known=6.0"} {
			s.want(s.get(target+"?"+query, "O"), 422, "validation_failed")
		}
		for _, query := range []string{"as_of=5&known=5", "as_of=5&known=20", "known=9&as_of=0"} {
			s.want(s.get(target+"?"+query, "O"), 200, "")
		}
	}
	if a, b := s.get("/summary?as_of=x&known=x", "O"), s.get("/summary?as_of=x", "O"); a != b {
		t.Errorf("%+v, want %+v", a, b) // after as_of
	}
	s.want(s.get("/exposures?as_of=5&known=4&deployment_id=dx", "O"), 422, "validation_failed")
	s.want(s.get("/exposures?as_of=5&known=5&deployment_id=dx", "O"), 404, "not_found")
	s.want(s.get("/deployments/d1?known=x", "O"), 200, "") // it has no such parameter
	s.want(s.get("/summary?as_of=5&known=x", "T1"), 403, "forbidden")
}

func TestAcceptance(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 95, 0, below("1.1.0"))
	s.scan("d1", 0, libz("1.0.0"))
	s.want(s.post("/advisories/A/exploited", "F", `{"day":1}`), 200, "")
	s.risk("", 0, 1, 3*95*10)
	const body = `{"deployment_id":"d1","advisory_id":"A","until":12,"day":9}`
	first := s.do("POST", "/acceptances", "T1", "k", body)
	s.want(first, 201, `{"acceptance":{"deployment_id":"d1","advisory_id":"A","from":9,"until":12}}`)
	s.see("", "d1/A@0<=7 exploited until 12")
	s.risk("", 0, 1, 0) // it still counts as open and exploited
	s.see("?as_of=8", "d1/A@0<=7 exploited overdue")
	s.risk("?as_of=8", 1, 1, 3*95*50)
	for range 2 {
		s.want(s.do("POST", "/acceptances", "T1", "k", body), 201, first.raw)
		s.want(s.do("POST", "/acceptances", "T1", "k", strings.Replace(body, "12", "13", 1)), 409, "idempotency_key_reuse")
		s.restart()
	}
	s.want(s.accept("O", "d1", "A", 10, 10), 201, "") // a shorter one takes nothing away
	s.see("", "d1/A@0<=7 exploited until 12")
	s.release("libq", 12, "1.0.0")
	s.see("", "d1/A@0<=7 exploited until 12")
	s.release("libq", 13, "1.1.0")
	s.see("", "d1/A@0<=7 exploited overdue")
	s.see("?as_of=12", "d1/A@0<=7 exploited until 12")
	// It covers an exposure that closes and opens again before its end (R28).
	s.want(s.accept("T1", "d1", "A", 20, 14), 201, "")
	s.scan("d1", 15, `[]`)
	s.want(s.accept("T1", "d1", "A", 20, 15), 409, "not_exposed")
	s.scan("d1", 16, libz("1.0.0"))
	s.see("", "d1/A@16<=23 exploited until 20")

	s.want(s.accept("T1", "d1", "A", 15, 16), 422, "validation_failed")
	s.want(s.accept("T2", "d1", "A", 20, 16), 404, "not_found")
	s.want(s.accept("O", "dx", "nope", 20, 16), 404, "not_found")
	s.want(s.accept("O", "dx", "nope", 20, 15), 409, "stale_time")
	s.want(s.accept("O", "d1", "nope", 20, 16), 409, "not_exposed")
	s.want(s.accept("O", "d2", "A", 20, 16), 409, "not_exposed")
	s.want(s.accept("F", "d1", "A", 20, 16), 403, "forbidden")
	s.want(s.accept("S", "d1", "A", 20, 16), 403, "forbidden")
	s.want(s.accept("x", "d1", "A", 20, 16), 401, "unauthenticated")
	// A 404 is kept like any other answer to a valid body.
	s.want(s.do("POST", "/acceptances", "T1", "gone", `{"deployment_id":"dx","advisory_id":"A","until":20,"day":16}`), 404, "not_found")
	s.want(s.do("POST", "/acceptances", "T1", "gone", body), 409, "idempotency_key_reuse")
}

func TestInvalidStage4Bodies(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 50, 0, below("1.1.0"))
	s.releaseIn(heron, "libh", 0, "1.0")
	s.adviseIn(heron, "libh", "H", 50, 0, below("1.0"))
	s.scan("d1", 0, libz("1.0.0"))
	for _, c := range []struct{ target, token, body string }{
		{"/advisories/A/amendments", "F", `{"day":1}`},
		{"/advisories/A/amendments", "F", `{"severity":1}`},
		{"/advisories/A/amendments", "F", `{"day":1,"severity":null}`},
		{"/advisories/A/amendments", "F", `{"day":1,"severity":101}`},
		{"/advisories/A/amendments", "F", `{"day":1,"severity":1,"likelihood":3}`},
		{"/advisories/A/amendments", "F", `{"day":1,"severity":1,"ranges":null}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[]}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":{}}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[null]}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[{"introduced":null}]}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[{"introduced":null,"fixed":1}]}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[{"introduced":null,"fixed":null,"x":1}]}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[{"introduced":"1.0","fixed":null}]}`}, // not a plain version
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[{"introduced":"1.0.0","fixed":"1.0.0"}]}`},
		{"/advisories/A/amendments", "F", `{"day":1,"ranges":[` + strings.Repeat(`{"introduced":null,"fixed":null},`, 10) + `{"introduced":null,"fixed":null}]}`},
		{"/advisories/H/amendments", "F", `{"day":1,"ranges":[{"introduced":"1.0","fixed":"1.0.0"}]}`}, // one version
		{"/advisories/A/withdrawal", "F", `{}`},
		{"/advisories/A/withdrawal", "F", `{"day":1,"severity":1}`},
		{"/advisories/A/exploited", "F", `{"day":1,"since":2}`},
		{"/advisories/A/exploited", "F", `{"day":1,"since":-1}`},
		{"/advisories/A/exploited", "F", `{"day":1,"since":null}`},
		{"/advisories/A/exploited", "F", `{"day":1,"since":"0"}`},
		{"/advisories/A/exploited", "F", `{"day":1,"since":0.0}`},
		{"/acceptances", "O", `{"deployment_id":"d1","advisory_id":"A","until":1}`},
		{"/acceptances", "O", `{"deployment_id":"d1","advisory_id":"A","day":1}`},
		{"/acceptances", "O", `{"deployment_id":"d1","advisory_id":"A","until":1,"day":2}`},
		{"/acceptances", "O", `{"deployment_id":"d/1","advisory_id":"A","until":2,"day":2}`},
		{"/acceptances", "O", `{"deployment_id":"d1","advisory_id":"","until":2,"day":2}`},
		{"/acceptances", "O", `{"deployment_id":"d1","advisory_id":"A","until":2,"day":2,"from":2}`},
	} {
		if got := s.post(c.target, c.token, c.body); got.status != 422 {
			t.Errorf("%s %s: %d %s", c.target, c.body, got.status, got.raw)
		}
	}
	for _, path := range []string{"amendments", "withdrawal"} {
		for _, token := range []string{"O", "S", "T1"} {
			s.want(s.post("/advisories/A/"+path, token, `{"day":1}`), 403, "forbidden")
		}
		s.want(s.post("/advisories/X/"+path, "F", `{}`), 404, "not_found")
		s.want(s.do("POST", "/advisories/A/"+path, "F", "", `{"day":1,"severity":1}`), 422, "validation_failed")
	}
	// A body that says too little uses up no key.
	s.want(s.do("POST", "/advisories/H/amendments", "F", "k", `{"day":1,"ranges":[{"introduced":"1-1","fixed":null}]}`), 422, "validation_failed")
	s.want(s.do("POST", "/advisories/H/amendments", "F", "k", `{"day":1,"ranges":[{"introduced":"1.1","fixed":null}]}`), 200, "")
	s.see("", "d1/A@0<=90")
}

// Rule 4 leaves out what is accepted or withdrawn, and an upgrade that a team did
// not carry out is planned again.
func TestPlansAfterRevisions(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 50, 0, below("1.1.0"))
	s.advise("B", 90, 0, below("1.2.0"))
	s.scan("d3", 0, libz("1.0.0"))
	fix := `[` + move("d3", plain, "libz", "1.2.0") + `]`
	s.plan(0, 1, fix)
	s.plan(1, 1, fix) // the scanner had no change to report
	s.want(s.post("/advisories/A/withdrawal", "F", `{"day":2}`), 200, "")
	s.want(s.post("/advisories/B/withdrawal", "F", `{"day":2}`), 200, "")
	s.plan(2, 1, `[]`)
}

// What stage 1 or 2 recorded bounds scans and known as well as as_of (R26).
func TestEarlierDocumentsBoundRevisions(t *testing.T) {
	for name, last := range map[string]int{"stage-1-export.json": 4, "stage-2-export.json": 6} {
		s := start(t)
		s.want(s.do("POST", "/_test/import", "", "", string(testdata(t, name))), 204, "")
		s.keys = 1 << 20
		for range 2 {
			s.want(s.post("/deployments/d1/scans", "S", fmt.Sprintf(`{"day":%d,"packages":[]}`, last-1)), 409, "stale_time")
			s.want(s.get(fmt.Sprintf("/summary?as_of=%d&known=%d", last-1, last), "O"), 422, "validation_failed")
			s.want(s.get(fmt.Sprintf("/summary?as_of=%d&known=%d", last, last), "O"), 200, "")
			s.restart()
		}
		s.release("new", last+10, "1.0.0")
		s.want(s.post("/deployments/d1/scans", "S", fmt.Sprintf(`{"day":%d,"packages":[]}`, last-1)), 409, "stale_time")
		s.scan("d1", last, `[]`)
		s.want(s.do("POST", "/_test/reset", "", "", fleet), 204, "")
		s.release("libz", 3, "1.0.0")
		s.scan("d1", 0, `[]`)
	}
}

// Answers are written as JSON after the lock is given back, so nothing in them
// may change any more. The race detector tells.
func TestReadsDuringWrites(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 50, 0, below("1.1.0"))
	s.scan("d1", 0, libz("1.0.0"))
	var wg sync.WaitGroup
	for _, target := range []string{"/advisories/A", "/exposures", "/exposures?as_of=0&known=0", "/summary", "/deployments/d1", "/_test/export"} {
		wg.Go(func() {
			for range 60 {
				if got := s.get(target, "O"); got.status != 200 {
					t.Errorf("%s: %+v", target, got)
				}
			}
		})
	}
	for day := range 40 {
		s.want(s.amend("A", day, fmt.Sprintf(`"severity":%d,"ranges":%s`, day, below("1.2.0"))), 200, "")
		s.want(s.accept("O", "d1", "A", day+3, day), 201, "")
		s.scan("d1", day, libz(fmt.Sprintf("1.%d.0", day%2)))
		s.scan("d1", max(0, day-5), libz("1.0.0"))
	}
	s.want(s.post("/advisories/A/exploited", "F", `{"day":40,"since":9}`), 200, "")
	wg.Wait()
}

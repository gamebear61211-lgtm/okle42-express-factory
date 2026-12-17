package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// in writes a package of an ecosystem, as the fields of a JSON object.
func in(ecosystem, name string) string {
	return fmt.Sprintf(`"ecosystem":%q,"package":%q`, ecosystem, name)
}

func (s *service) releaseIn(ecosystem, name string, day int, versions ...string) {
	s.t.Helper()
	for _, v := range versions {
		s.want(s.post("/releases", "F", fmt.Sprintf(`{%s,"version":%q,"day":%d}`, in(ecosystem, name), v, day)), 201, "")
	}
}

func (s *service) adviseIn(ecosystem, name, id string, severity, day int, ranges string) {
	s.t.Helper()
	s.want(s.post("/advisories", "F", fmt.Sprintf(
		`{"advisory_id":%q,%s,"ranges":%s,"severity":%d,"likelihood":5,"day":%d}`, id, in(ecosystem, name), ranges, severity, day)), 201, "")
}

func below(fixed string) string { return fmt.Sprintf(`[{"introduced":null,"fixed":%q}]`, fixed) }

func runs(ecosystem, name, version string) string {
	return fmt.Sprintf(`{%s,"version":%q}`, in(ecosystem, name), version)
}

func move(deployment, ecosystem, name, version string) string {
	return fmt.Sprintf(`{"deployment_id":%q,%s,"version":%q}`, deployment, in(ecosystem, name), version)
}

func TestPackagesOfTwoEcosystems(t *testing.T) {
	s := start(t)
	s.want(s.post("/releases", "F", `{"package":"libz","version":"1.0.0","day":0}`), 201,
		`{"release":{"ecosystem":"plain","package":"libz","version":"1.0.0","day":0,"requires":[]}}`)
	s.want(s.post("/releases", "F", `{"ecosystem":"plain","package":"libz","version":"1.0.0","day":0}`), 409, "already_released")
	s.releaseIn(wren, "libz", 0, "1.0.0")
	s.adviseIn(wren, "libz", "W", 50, 0, below("2.0.0"))
	s.advise("P", 50, 0, below("2.0.0"))
	s.releaseIn(crane, "liba", 0, "1.0")
	s.want(s.post("/deployments/d1/scans", "S", `{"day":0,"packages":[`+runs(wren, "libz", "1.0.0")+`,{"package":"libz","version":"1.0.0"},`+runs(crane, "liba", "1.0")+`]}`), 200,
		`{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":3,"windows":[0],"last_scan_day":0,"packages":[`+
			runs(crane, "liba", "1.0")+`,`+runs(plain, "libz", "1.0.0")+`,`+runs(wren, "libz", "1.0.0")+`]}}`)
	row := func(id, ecosystem string) string {
		return `{"deployment_id":"d1","advisory_id":"` + id + `",` + in(ecosystem, "libz") +
			`,"version":"1.0.0","via":["libz"],"opened_day":0,"fix_by":90,"exploited":false,"overdue":false,"accepted_until":null}`
	}
	s.want(s.get("/exposures", "O"), 200, `{"exposures":[`+row("P", plain)+`,`+row("W", wren)+`],"has_more":false}`)
	s.want(s.get("/exposures?ecosystem=wren", "T1"), 200, `{"exposures":[`+row("W", wren)+`],"has_more":false}`)
	s.want(s.get("/exposures?ecosystem=plain&limit=1", "O"), 200, `{"exposures":[`+row("P", plain)+`],"has_more":false}`)
	s.want(s.get("/exposures?ecosystem=heron", "O"), 200, `{"exposures":[],"has_more":false}`)
	s.want(s.get("/exposures?ecosystem=wren&after=d1/P", "O"), 200, `{"exposures":[`+row("W", wren)+`],"has_more":false}`)
	for _, query := range []string{"ecosystem=", "ecosystem=pip", "ecosystem=Wren", "ecosystem=pip&deployment_id=dx"} {
		s.want(s.get("/exposures?"+query, "O"), 422, "validation_failed")
	}
}

func TestInvalidStage2Bodies(t *testing.T) {
	s := start(t)
	s.releaseIn(heron, "libz", 0, "1.0")
	s.release("libz", 0, "1.0.0")
	for _, c := range []struct{ target, token, body string }{
		{"/releases", "F", `{"ecosystem":"pip","package":"a","version":"1.0.0","day":0}`},
		{"/releases", "F", `{"ecosystem":"","package":"a","version":"1.0.0","day":0}`},
		{"/releases", "F", `{"ecosystem":null,"package":"a","version":"1.0.0","day":0}`},
		{"/releases", "F", `{"package":"a","version":"1.0","day":0}`},
		{"/releases", "F", `{"ecosystem":"heron","package":"a","version":"1.0-1","day":0}`},
		{"/advisories", "F", `{"advisory_id":"B","ecosystem":"heron","package":"libz","severity":1,"likelihood":1,"day":0,"ranges":[{"introduced":"1.0","fixed":"1.0.0"}]}`},
		{"/advisories", "F", `{"advisory_id":"B","ecosystem":"heron","package":"libz","severity":1,"likelihood":1,"day":0,"ranges":[{"introduced":"1.0-1","fixed":null}]}`},
		{"/deployments/d1/scans", "S", `{"day":0,"packages":[{"package":"libz","version":"1.0.0"},{"ecosystem":"plain","package":"libz","version":"1.0.0"}]}`},
		{"/yanks", "F", `{"package":"libz","version":"1.0","day":0}`},
		{"/yanks", "F", `{"package":"libz","version":"1.0.0"}`},
		{"/freezes", "O", `{"deployment_id":"d1","from":4,"until":5,"day":5}`},
		{"/freezes", "O", `{"deployment_id":"d1","from":5,"until":4,"day":3}`},
		{"/freezes", "O", `{"deployment_id":"d/1","from":5,"until":5,"day":3}`},
		{"/freezes", "O", `{"deployment_id":"d1","from":5,"day":3}`},
	} {
		if got := s.post(c.target, c.token, c.body); got.status != 422 {
			t.Errorf("%s %s: %d %s", c.target, c.body, got.status, got.raw)
		}
	}
}

func TestOneVersionWrittenTwoWays(t *testing.T) {
	s := start(t)
	s.releaseIn(heron, "libz", 0, "2.0")
	s.want(s.post("/releases", "F", `{`+in(heron, "libz")+`,"version":"0!2","day":0}`), 409, "already_released")
	s.adviseIn(heron, "libz", "A", 75, 0, below("2.1"))
	s.scan("d1", 1, `[`+runs(heron, "libz", "2.0")+`]`)
	s.scan("d1", 5, `[`+runs(heron, "libz", "2.0.0")+`]`)
	s.want(s.get("/exposures", "O"), 200, `{"exposures":[{"deployment_id":"d1","advisory_id":"A",`+in(heron, "libz")+
		`,"version":"2.0.0","via":["libz"],"opened_day":1,"fix_by":31,"exploited":false,"overdue":false,"accepted_until":null}],"has_more":false}`)
	// The yank and the plan name the release as it was released.
	s.releaseIn(heron, "libz", 5, "2.1", "2.2.0")
	s.want(s.post("/yanks", "F", `{`+in(heron, "libz")+`,"version":"2.1.0","day":6}`), 200, `{"yank":{`+in(heron, "libz")+`,"version":"2.1","day":6}}`)
	s.want(s.post("/yanks", "F", `{`+in(heron, "libz")+`,"version":"2.1","day":6}`), 409, "already_yanked")
	s.want(s.post("/yanks", "F", `{`+in(heron, "libz")+`,"version":"2.3","day":6}`), 409, "unknown_release")
	s.want(s.post("/yanks", "F", `{`+in(crane, "libz")+`,"version":"2.1","day":6}`), 409, "unknown_release")
	s.want(s.post("/releases", "F", `{`+in(heron, "libz")+`,"version":"2.1","day":6}`), 409, "already_released")
	s.plan(7, 1, `[`+move("d1", heron, "libz", "2.2.0")+`]`)
	s.scan("d1", 8, `[`+runs(heron, "libz", "2.1.0")+`]`) // a yanked release may still run
	if got := s.exposures(""); got != "" {
		t.Error(got)
	}
}

func TestSharedSlots(t *testing.T) {
	s := start(t)
	s.releaseIn(heron, "libz", 0, "1.0", "1.1", "2.0")
	s.release("libp", 0, "1.0.0", "1.1.0")
	s.adviseIn(heron, "libz", "OLD", 50, 0, below("1.1"))
	s.adviseIn(heron, "libz", "MID", 60, 0, `[{"introduced":"1.1","fixed":"2.0"}]`)
	s.adviseIn(plain, "libp", "P", 40, 0, below("1.1.0"))
	s.scan("d1", 0, `[`+runs(heron, "libz", "1.0")+`]`)
	s.scan("d2", 0, `[`+runs(heron, "libz", "1.1.0")+`,`+runs(plain, "libp", "1.0.0")+`]`)
	s.scan("d3", 0, `[`+runs(heron, "libz", "1.0.0")+`,`+runs(plain, "libp", "1.0.0")+`]`)
	s.plan(0, 0, `[]`)
	// 1.1 would close OLD but open MID, so 2.0 is best for all three. A slot
	// left over goes to libp, where each upgrade takes one.
	two := move("d1", heron, "libz", "2.0") + `,` + move("d2", heron, "libz", "2.0") + `,` + move("d3", heron, "libz", "2.0")
	s.plan(7, 1, `[`+two+`]`)
	s.plan(14, 2, `[`+two+`,`+move("d2", plain, "libp", "1.1.0")+`]`)
	s.plan(21, 3, `[`+two+`,`+move("d2", plain, "libp", "1.1.0")+`,`+move("d3", plain, "libp", "1.1.0")+`]`)
}

func TestYankedOnlyFix(t *testing.T) {
	s := start(t)
	s.releaseIn(crane, "libz", 0, "1.0-1", "1.0-2")
	s.adviseIn(crane, "libz", "A", 50, 0, below("1.0-2"))
	s.scan("d3", 0, `[`+runs(crane, "libz", "1.0-1")+`]`)
	s.want(s.post("/yanks", "F", `{`+in(crane, "libz")+`,"version":"1.0-02","day":0}`), 200, "")
	s.plan(0, 5, `[]`)
	s.releaseIn(crane, "libz", 1, "1.0-3")
	s.plan(1, 5, `[`+move("d3", crane, "libz", "1.0-3")+`]`)
}

func TestFreezes(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.2.0")
	s.advise("A", 50, 0, z12)
	s.scan("d3", 0, libz("1.0.0")) // patches every day
	freeze := func(token string, from, until, day int) reply {
		return s.post("/freezes", token, fmt.Sprintf(`{"deployment_id":"d3","from":%d,"until":%d,"day":%d}`, from, until, day))
	}
	s.want(freeze("T2", 2, 3, 0), 404, "not_found")
	s.want(s.post("/freezes", "O", `{"deployment_id":"dx","from":2,"until":3,"day":0}`), 404, "not_found")
	s.want(freeze("T1", 2, 4, 0), 201, `{"freeze":{"deployment_id":"d3","from":2,"until":4,"day":0}}`)
	s.want(freeze("O", 3, 6, 0), 201, "")
	s.want(freeze("O", 8, 8, 0), 201, "")
	fix := `[` + move("d3", plain, "libz", "1.2.0") + `]`
	for day := 1; day <= 9; day++ {
		if day == 1 || day == 7 || day == 9 {
			s.plan(day, 1, fix)
		} else {
			s.plan(day, 1, `[]`)
		}
	}
	// A refusal for an unknown deployment comes after stale_time and is kept.
	s.want(s.do("POST", "/freezes", "T1", "k", `{"deployment_id":"dx","from":9,"until":9,"day":8}`), 409, "stale_time")
	s.want(s.do("POST", "/freezes", "T1", "k2", `{"deployment_id":"d2","from":9,"until":9,"day":9}`), 404, "not_found")
	s.want(s.do("POST", "/freezes", "T1", "k2", `{"deployment_id":"d3","from":9,"until":9,"day":9}`), 409, "idempotency_key_reuse")
}

// A team's keys are its own, outlive its token and survive a restart; naming
// plain is a different body from leaving the ecosystem out.
func TestStage2Replay(t *testing.T) {
	s := start(t)
	s.releaseIn(wren, "libz", 0, "1.0.0+a")
	const freezeBody = `{"deployment_id":"d1","from":2,"until":3,"day":0}`
	first := s.do("POST", "/freezes", "T1", "k", freezeBody)
	s.want(first, 201, "")
	yank := s.do("POST", "/yanks", "F", "k", `{`+in(wren, "libz")+`,"version":"1.0.0","day":1}`)
	s.want(yank, 200, "")
	s.want(s.do("POST", "/freezes", "T2", "k", `{"deployment_id":"d2","from":2,"until":3,"day":1}`), 201, "")
	s.want(s.do("POST", "/releases", "F", "r", `{"package":"a","version":"1.0.0","day":1}`), 201, "")
	s.want(s.post("/tokens", "O", `{"team_id":"t1","token":"N1","day":1}`), 200, "")
	for range 2 {
		if got := s.do("POST", "/freezes", "N1", "k", freezeBody); got != first {
			t.Errorf("%+v, want %+v", got, first)
		}
		if got := s.do("POST", "/yanks", "F", "k", `{"version":"1.0.0",`+in(wren, "libz")+`,"day":1}`); got != yank {
			t.Errorf("%+v, want %+v", got, yank)
		}
		s.want(s.do("POST", "/releases", "F", "r", `{"ecosystem":"plain","package":"a","version":"1.0.0","day":1}`), 409, "idempotency_key_reuse")
		if n := len(s.v.state.deployments["d1"].freezes); n != 1 {
			t.Errorf("%d freezes, want 1", n)
		}
		s.restart()
	}
}

// testdata/stage-1-export.json was exported by the stage-1 service at c3c4c76.
// testdata/stage-1-answers.json holds the requests it had completed, in order.
func TestImportFromStage1(t *testing.T) {
	document, err := os.ReadFile(filepath.Join("testdata", "stage-1-export.json"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join("testdata", "stage-1-answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	var answers []struct {
		Path, Token, Key, Body, Response string
		Status                           int
	}
	if err := json.Unmarshal(raw, &answers); err != nil {
		t.Fatal(err)
	}
	check := func(s *service) {
		t.Helper()
		for _, a := range answers {
			if got := s.do("POST", a.Path, a.Token, a.Key, a.Body); got.status != a.Status || got.raw != a.Response {
				t.Errorf("%s %s: %+v, want %d %s", a.Path, a.Body, got, a.Status, a.Response)
			}
		}
		s.want(s.get("/exposures", "O"), 200, `{"exposures":[
			{"deployment_id":"d1","advisory_id":"A","ecosystem":"plain","package":"libz","version":"1.1.0","via":["libz"],"opened_day":1,"fix_by":31,"exploited":true,"overdue":false,"accepted_until":null},
			{"deployment_id":"d3","advisory_id":"A","ecosystem":"plain","package":"libz","version":"1.0.0","via":["libz"],"opened_day":2,"fix_by":32,"exploited":true,"overdue":false,"accepted_until":null}],"has_more":false}`)
		s.want(s.get("/deployments/d1", "N1"), 200, `{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":4,"windows":[0],
			"packages":[{"ecosystem":"plain","package":"libz","version":"1.1.0"}],"last_scan_day":3}}`)
		s.want(s.get("/exposures?as_of=4", "O"), 200, s.get("/exposures", "O").raw)
		s.want(s.get("/exposures?as_of=3", "O"), 422, "validation_failed")
		s.want(s.get("/deployments/d1", "T1"), 401, "unauthenticated")
		s.want(s.post("/releases", "F", `{"package":"new","version":"1.0.0","day":3}`), 409, "stale_time")
		s.want(s.post("/plans", "O", `{"day":4,"slots":1}`), 409, "already_planned")
		s.want(s.post("/releases", "F", `{"ecosystem":"plain","package":"libz","version":"1.2.0","day":4}`), 409, "already_released")
	}
	a := start(t)
	a.want(a.do("POST", "/_test/import", "", "", string(document)), 204, "")
	check(a)
	a.restart()
	check(a)
	again := a.get("/_test/export", "").raw
	if !strings.Contains(again, exportFormat) {
		t.Error("an export from this service must be a document of this stage")
	}
	b := start(t)
	b.want(b.do("POST", "/_test/import", "", "", again), 204, "")
	check(b)
	b.plan(7, 9, `[`+move("d1", plain, "libz", "1.2.0")+`,`+move("d3", plain, "libz", "1.2.0")+`]`)

	for _, altered := range []string{
		strings.Replace(string(document), stage1Format, exportFormat, 1),
		strings.Replace(again, exportFormat, stage1Format, 1),
		strings.Replace(string(document), stage1Format, "exposure-journal-5", 1),
		strings.Replace(string(document), "H4sI", "H4sJ", 1),
	} {
		b.want(b.do("POST", "/_test/import", "", "", altered), 422, "validation_failed")
	}
}

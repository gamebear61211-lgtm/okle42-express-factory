package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// releaseOf releases a version that requires packages, each given as
// "name introduced fixed" with - for an open end.
func (s *service) releaseOf(ecosystem, name, version string, day int, requires ...string) {
	s.t.Helper()
	s.want(s.post("/releases", "F", fmt.Sprintf(`{%s,"version":%q,"day":%d,"requires":[%s]}`,
		in(ecosystem, name), version, day, requirements(requires))), 201, "")
}

func requirements(requires []string) string {
	bound := func(s string) string {
		if s == "-" {
			return "null"
		}
		return `"` + s + `"`
	}
	var all []string
	for _, r := range requires {
		f := strings.Fields(r)
		all = append(all, fmt.Sprintf(`{"package":%q,"range":{"introduced":%s,"fixed":%s}}`, f[0], bound(f[1]), bound(f[2])))
	}
	return strings.Join(all, ",")
}

// via lists the open exposures as "deployment/advisory:package,package".
func (s *service) via(query string) string {
	s.t.Helper()
	got := s.get("/exposures"+query, "O")
	s.want(got, 200, "")
	var page struct {
		Exposures []struct {
			D   string   `json:"deployment_id"`
			A   string   `json:"advisory_id"`
			Via []string `json:"via"`
		}
	}
	json.Unmarshal([]byte(got.raw), &page)
	var out []string
	for _, e := range page.Exposures {
		if e.Via == nil {
			s.t.Fatalf("no via list: %s", got.raw)
		}
		out = append(out, e.D+"/"+e.A+":"+strings.Join(e.Via, ","))
	}
	return strings.Join(out, " ")
}

func TestReleaseShowsRequirements(t *testing.T) {
	s := start(t)
	const requires = `[{"package":"z","range":{"introduced":"1.0","fixed":"2"}},{"package":"a","range":{"introduced":null,"fixed":null}}]`
	const body = `{"ecosystem":"heron","package":"app","version":"2.1","day":3,"requires":` + requires + `}`
	first := s.do("POST", "/releases", "F", "k", body)
	s.want(first, 201, `{"release":`+body+`}`)
	s.want(s.do("POST", "/releases", "F", "n", `{"package":"n","version":"1.0.0","day":3}`), 201,
		`{"release":{"ecosystem":"plain","package":"n","version":"1.0.0","day":3,"requires":[]}}`)
	s.want(s.do("POST", "/releases", "F", "e", `{"package":"e","version":"1.0.0","day":3,"requires":[]}`), 201, "")
	for range 2 {
		if got := s.do("POST", "/releases", "F", "k", body); got != first {
			t.Errorf("%+v, want %+v", got, first)
		}
		// Other requirements, another order and an empty list are other bodies.
		for key, other := range map[string]string{
			"k": strings.Replace(body, `"fixed":"2"`, `"fixed":"2.0"`, 1),
			"n": `{"package":"n","version":"1.0.0","day":3,"requires":[]}`,
			"e": `{"package":"e","version":"1.0.0","day":3}`,
		} {
			s.want(s.do("POST", "/releases", "F", key, other), 409, "idempotency_key_reuse")
		}
		s.restart()
	}
	s.want(s.post("/yanks", "F", `{"ecosystem":"heron","package":"app","version":"2.1.0","day":3}`), 200,
		`{"yank":{"ecosystem":"heron","package":"app","version":"2.1","day":3}}`)
}

func TestInvalidRequirements(t *testing.T) {
	s := start(t)
	body := func(requires string) string {
		return `{"ecosystem":"heron","package":"app","version":"1.0","day":0,"requires":` + requires + `}`
	}
	many := func(n int) string {
		var all []string
		for i := range n {
			all = append(all, fmt.Sprintf("p%d - -", i))
		}
		return "[" + requirements(all) + "]"
	}
	const open = `"range":{"introduced":null,"fixed":null}`
	for _, requires := range []string{
		`null`, `{}`, `"z"`, `[null]`, `["z"]`, `[{}]`, many(11),
		`[{"package":"z"}]`, `[{` + open + `}]`, `[{"package":"Z",` + open + `}]`, `[{"package":null,` + open + `}]`,
		`[{"package":"app",` + open + `}]`, `[{"package":"z",` + open + `},{"package":"z",` + open + `}]`,
		`[{"ecosystem":"heron","package":"z",` + open + `}]`, `[{"package":"z","x":1,` + open + `}]`,
		`[{"package":"z","range":null}]`, `[{"package":"z","range":[]}]`, `[{"package":"z","range":{}}]`,
		`[{"package":"z","range":{"introduced":null}}]`, `[{"package":"z","range":{"introduced":null,"fixed":null,"x":1}}]`,
		`[{"package":"z","range":{"introduced":"1.0-1","fixed":null}}]`, // of another ecosystem
		`[{"package":"z","range":{"introduced":"1.0","fixed":"1.0.0"}}]`,
		`[{"package":"z","range":{"introduced":"2.0","fixed":"1.0"}}]`,
	} {
		if got := s.post("/releases", "F", body(requires)); got.status != 422 {
			t.Errorf("%s: %d %s", requires, got.status, got.raw)
		}
	}
	s.want(s.post("/releases", "F", body(many(10))), 201, "")
}

func TestVia(t *testing.T) {
	for name, c := range map[string]struct {
		releases []string // "name version", then what it requires
		scan     string   // what d1 runs, as "name version"
		libz     string   // what reaches libz
	}{
		"itself":                   {[]string{"libz 1.0"}, "libz 1.0", "libz"},
		"a chain":                  {[]string{"libz 1.0", "mid 1.0|libz - -", "app 1.0|mid - -"}, "libz 1.0,mid 1.0,app 1.0", "app"},
		"shared, in package order": {[]string{"libz 1.0", "y 1.0|libz - -", "b 1.0|libz - -|y - -", "x 1.0|y - -"}, "libz 1.0,y 1.0,x 1.0,b 1.0", "b,x"},
		"a cycle alone":            {[]string{"libz 1.0|a - -", "a 1.0|libz - -"}, "libz 1.0,a 1.0", ""},
		"a cycle below another":    {[]string{"libz 1.0|a - -", "a 1.0|libz - -", "app 1.0|a - -", "other 1.0"}, "libz 1.0,a 1.0,app 1.0,other 1.0", "app"},
		"the link does not run":    {[]string{"libz 1.0", "mid 1.0|libz - -", "app 1.0|mid - -"}, "libz 1.0,app 1.0", "libz"},
		"a range that fails":       {[]string{"libz 1.0", "app 1.0|libz 2.0 -"}, "libz 1.0,app 1.0", "app"},
		"another release's":        {[]string{"libz 1.0", "app 1.0|libz - -", "app 2.0"}, "libz 1.0,app 2.0", "libz"},
		"a version written anew":   {[]string{"libz 1.0", "app 1.0|libz - -", "app 2.0"}, "libz 1.0.0,app 1.0.0", "app"},
	} {
		s := start(t)
		for _, text := range c.releases {
			part := strings.Split(text, "|")
			f := strings.Fields(part[0])
			s.releaseOf(heron, f[0], f[1], 0, part[1:]...)
		}
		// The same names in another ecosystem, with requirements the other way round.
		s.releaseOf(wren, "libz", "1.0.0", 0, "app - -")
		s.releaseOf(wren, "app", "1.0.0", 0)
		s.adviseIn(heron, "libz", "H", 10, 0, `[{"introduced":null,"fixed":null}]`)
		s.adviseIn(wren, "app", "W", 10, 0, `[{"introduced":null,"fixed":null}]`)
		packages := []string{runs(wren, "libz", "1.0.0"), runs(wren, "app", "1.0.0")}
		for _, p := range strings.Split(c.scan, ",") {
			f := strings.Fields(p)
			packages = append(packages, runs(heron, f[0], f[1]))
		}
		s.scan("d1", 0, "["+strings.Join(packages, ",")+"]")
		if got, want := s.via(""), "d1/H:"+c.libz+" d1/W:libz"; got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// findReach against the definition, on graphs on both sides of 64 packages.
func TestReachOnRandomGraphs(t *testing.T) {
	for seed := range uint64(300) {
		rng := rand.New(rand.NewPCG(seed, 2))
		n := 1 + rng.IntN(12)
		if seed%10 == 0 {
			n = 60 + rng.IntN(80)
		}
		requires, reaches, top := make([][]int, n), make([][]bool, n), make([]bool, n)
		for i := range n {
			reaches[i], top[i] = make([]bool, n), true
			reaches[i][i] = true
		}
		for range rng.IntN(2 * n) {
			a, b := rng.IntN(n), rng.IntN(n)
			if a != b && !slices.Contains(requires[a], b) {
				requires[a] = append(requires[a], b)
				reaches[a][b], top[b] = true, false
			}
		}
		for k := range n {
			for i := range n {
				for j := range n {
					reaches[i][j] = reaches[i][j] || reaches[i][k] && reaches[k][j]
				}
			}
		}
		r := findReach(requires)
		for i := range n {
			for t0 := range n {
				got := r.bits[i*r.words+t0/64]>>(t0%64)&1 == 1
				if want := top[t0] && reaches[t0][i]; got != want {
					t.Fatalf("seed %d: package %d of %d from %d: %v, want %v", seed, i, n, t0, got, want)
				}
			}
		}
	}
}

func TestReadingThePast(t *testing.T) {
	s := start(t)
	s.releaseIn(heron, "libz", 0, "1.0", "2.0")
	s.releaseOf(heron, "app", "1.0", 0, "libz - -")
	s.adviseIn(heron, "libz", "A", 95, 1, below("2.0"))
	old := runs(heron, "libz", "1.0")
	s.scan("d1", 2, `[`+old+`]`)
	s.want(s.post("/deployments/d1/changes", "O", `{"day":4,"criticality":5,"windows":[2]}`), 200, "")
	s.scan("d1", 5, `[`+runs(heron, "libz", "1.0.0")+`,`+runs(heron, "app", "1.0")+`]`)
	s.scan("d1", 6, `[]`)
	s.scan("d1", 6, `[`+old+`]`) // closed and opened again on one day
	s.scan("d1", 8, `[`+runs(heron, "libz", "2.0")+`]`)
	s.want(s.post("/advisories/A/exploited", "F", `{"day":20}`), 200, "")
	s.scan("d1", 22, `[`+old+`]`)

	row := func(version, via string, opened, fixBy int, exploited, overdue bool) string {
		return fmt.Sprintf(`{"exposures":[{"deployment_id":"d1","advisory_id":"A",%s,"version":%q,"via":[%q],"opened_day":%d,"fix_by":%d,"exploited":%v,"overdue":%v,"accepted_until":null}],"has_more":false}`,
			in(heron, "libz"), version, via, opened, fixBy, exploited, overdue)
	}
	const none = `{"exposures":[],"has_more":false}`
	d1 := func(criticality int, windows, packages, last string) string {
		return fmt.Sprintf(`{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":%d,"windows":[%s],"packages":[%s],"last_scan_day":%s}}`,
			criticality, windows, packages, last)
	}
	for _, c := range []struct {
		day                    int
		exposures, record, sum string
	}{
		{0, none, d1(3, "0", "", "null"), `0,0,0,0`},
		{1, none, d1(3, "0", "", "null"), `0,0,0,0`},
		{3, row("1.0", "libz", 2, 9, false, false), d1(3, "0", old, "2"), `1,0,0,285`},
		{4, row("1.0", "libz", 2, 9, false, false), d1(5, "2", old, "2"), `1,0,0,475`},
		{5, row("1.0.0", "app", 2, 9, false, false), d1(5, "2", runs(heron, "app", "1.0")+`,`+runs(heron, "libz", "1.0.0"), "5"), `1,0,0,475`},
		{7, row("1.0", "libz", 6, 13, false, false), d1(5, "2", old, "6"), `1,0,0,475`},
		{8, none, d1(5, "2", runs(heron, "libz", "2.0"), "8"), `0,0,0,0`},
		{22, row("1.0", "libz", 22, 29, true, false), d1(5, "2", old, "22"), `1,0,1,4750`},
	} {
		n := strings.Split(c.sum, ",")
		at := fmt.Sprint("?as_of=", c.day)
		s.want(s.get("/exposures"+at, "T1"), 200, c.exposures)
		s.want(s.get("/deployments/d1"+at, "T1"), 200, c.record)
		s.want(s.get("/summary"+at, "O"), 200, fmt.Sprintf(`{"day":%d,"open_exposures":%s,"overdue":%s,"exploited_open":%s,"risk":%s}`, c.day, n[0], n[1], n[2], n[3]))
		s.want(s.get("/exposures"+at, "T2"), 200, none)
	}
}

// A twin service is asked at the end of every day what it shows, and the past of
// the other must be the same: as it is, after a restart, and after an import.
func TestThePastIsWhatWasShown(t *testing.T) {
	targets := []string{"/summary?", "/exposures?", "/exposures?ecosystem=wren&", "/exposures?limit=2&", "/exposures?limit=2&after=d1/A3&",
		"/exposures?after=d2/zz&", "/exposures?deployment_id=d3&", "/deployments/d1?", "/deployments/d2?", "/deployments/d3?"}
	look := func(s *service, as string) string {
		var out []string
		for _, target := range targets {
			got := s.get(target+as, "O")
			s.want(got, 200, "")
			out = append(out, target+got.raw)
		}
		team := s.get("/exposures?"+as, "T1")
		s.want(team, 200, "")
		return strings.Join(append(out, team.raw), "\n")
	}
	const days = 45
	for seed := range uint64(6) {
		rng := rand.New(rand.NewPCG(seed, 3))
		s, twin := start(t), start(t)
		shown := make([]string, days)
		ecosystems := []string{heron, wren}
		text := func(ecosystem string, n int) string {
			if ecosystem == wren {
				return fmt.Sprintf("%d.0.0%s", n, []string{"", "+x"}[rng.IntN(2)])
			}
			return fmt.Sprintf("%d%s", n, []string{"", ".0"}[rng.IntN(2)])
		}
		both := func(target, token, body string) {
			if a, b := s.post(target, token, body), twin.post(target, token, body); a.status != b.status || a.raw != b.raw || a.status == 422 {
				t.Fatalf("%s %s: %+v, %+v", target, body, a, b)
			}
		}
		for i := range 5 {
			for v := range 4 {
				for _, ecosystem := range ecosystems {
					var requires []string
					for j := range 5 {
						if j != i && rng.IntN(4) == 0 {
							requires = append(requires, fmt.Sprintf("p%d - %d%s", j, 1+rng.IntN(3), map[string]string{wren: ".0.0"}[ecosystem]))
						}
					}
					both("/releases", "F", fmt.Sprintf(`{%s,"version":%q,"day":0,"requires":[%s]}`,
						in(ecosystem, fmt.Sprint("p", i)), text(ecosystem, v), requirements(requires)))
				}
			}
		}
		advisories := 0
		for day := range days {
			for range max(0, rng.IntN(9)-2) {
				ecosystem := ecosystems[rng.IntN(2)]
				d := 1 + rng.IntN(3)
				switch rng.IntN(6) {
				case 0:
					both("/advisories", "F", fmt.Sprintf(`{"advisory_id":"A%d",%s,"ranges":[{"introduced":null,"fixed":%q}],"severity":%d,"likelihood":5,"day":%d}`,
						advisories, in(ecosystem, fmt.Sprint("p", rng.IntN(5))), text(ecosystem, 1+rng.IntN(3)), 60+rng.IntN(41), day))
					advisories++
				case 1:
					both(fmt.Sprintf("/advisories/A%d/exploited", rng.IntN(advisories+1)), "F", fmt.Sprintf(`{"day":%d}`, day))
				case 2:
					both(fmt.Sprintf("/deployments/d%d/changes", d), "O", fmt.Sprintf(`{"day":%d,"criticality":%d,"windows":[%d]}`, day, 1+rng.IntN(5), rng.IntN(7)))
				default:
					var packages []string
					for i := range 5 {
						if rng.IntN(3) > 0 {
							packages = append(packages, runs(ecosystem, fmt.Sprint("p", i), text(ecosystem, rng.IntN(4))))
						}
					}
					both(fmt.Sprintf("/deployments/d%d/scans", d), "S", fmt.Sprintf(`{"day":%d,"packages":[%s]}`, day, strings.Join(packages, ",")))
				}
			}
			// The twin always reaches the day; the other may hear nothing on it.
			twin.releaseIn(plain, fmt.Sprint("day", day), day, "1.0.0")
			shown[day] = look(twin, "")
		}
		s.releaseIn(plain, "last", days-1, "1.0.0")
		check := func(s *service, when string) {
			t.Helper()
			for day := range days {
				if got := look(s, fmt.Sprint("as_of=", day)); got != shown[day] {
					t.Fatalf("seed %d, %s, day %d:\n%s\nwant\n%s", seed, when, day, got, shown[day])
				}
			}
			s.want(s.get(fmt.Sprint("/summary?as_of=", days), "O"), 422, "validation_failed")
		}
		check(s, "as it is")
		s.restart()
		check(s, "after a restart")
		other := start(t)
		other.want(other.do("POST", "/_test/import", "", "", s.get("/_test/export", "").raw), 204, "")
		check(other, "after an import")
	}
}

func TestAsOfChecks(t *testing.T) {
	s := start(t)
	s.release("libz", 12, "1.0.0")
	for _, target := range []string{"/exposures", "/summary", "/deployments/d1"} {
		for _, day := range []string{"", "-1", "13", "x", "1.0", "1e1", "%2B1", "01", "00", "+1", "1+", "99999999999999999999", "null"} {
			s.want(s.get(target+"?as_of="+day, "O"), 422, "validation_failed")
		}
		for _, day := range []string{"0", "12"} {
			s.want(s.get(target+"?as_of="+day, "O"), 200, "")
		}
		s.want(s.get(target+"?as_of=x", "nobody"), 401, "unauthenticated")
		s.want(s.get(target+"?as_of=x", "F"), 403, "forbidden")
	}
	message := func(target string) string {
		got := s.get(target, "O")
		s.want(got, 422, "validation_failed")
		return got.raw
	}
	for _, earlier := range []string{"limit=0", "after=x", "ecosystem=pip"} {
		if got, want := message("/exposures?as_of=x&"+earlier), message("/exposures?"+earlier); got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	s.want(s.get("/exposures?as_of=x&deployment_id=dx", "O"), 422, "validation_failed")
	s.want(s.get("/exposures?as_of=1&deployment_id=dx", "O"), 404, "not_found")
	s.want(s.get("/exposures?as_of=1&deployment_id=d2", "T1"), 404, "not_found")
	s.want(s.get("/deployments/dx?as_of=x", "O"), 404, "not_found")
	s.want(s.get("/deployments/d2?as_of=x", "T1"), 404, "not_found")
}

type answered struct {
	Path, Token, Key, Body, Response string
	Status                           int
}

func testdata(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// testdata/stage-2-export.json was exported by the stage-2 service at 5379e92,
// and testdata/stage-2-answers.json holds the requests it had completed.
func TestImportFromStage2(t *testing.T) {
	document := string(testdata(t, "stage-2-export.json"))
	var answers []answered
	if err := json.Unmarshal(testdata(t, "stage-2-answers.json"), &answers); err != nil {
		t.Fatal(err)
	}
	check := func(s *service) {
		t.Helper()
		for _, a := range answers {
			if got := s.do("POST", a.Path, a.Token, a.Key, a.Body); got.status != a.Status || got.raw != a.Response {
				t.Errorf("%s %s: %+v, want %d %s", a.Path, a.Body, got, a.Status, a.Response)
			}
		}
		for _, target := range []string{"/exposures", "/summary", "/deployments/d1"} {
			s.want(s.get(target+"?as_of=5", "O"), 422, "validation_failed")
			s.want(s.get(target+"?as_of=6", "O"), 200, s.get(target, "O").raw)
		}
		s.want(s.get("/exposures?as_of=6", "O"), 200, `{"exposures":[
			{"deployment_id":"d1","advisory_id":"A",`+in(heron, "libz")+`,"version":"1.0.0","via":["libz"],"opened_day":3,"fix_by":33,"exploited":true,"overdue":false,"accepted_until":null},
			{"deployment_id":"d3","advisory_id":"A",`+in(heron, "libz")+`,"version":"1.1","via":["libz"],"opened_day":3,"fix_by":33,"exploited":true,"overdue":false,"accepted_until":null}],"has_more":false}`)
		s.want(s.get("/deployments/d1", "T1"), 200, `{"deployment":{"deployment_id":"d1","team_id":"t1","criticality":4,"windows":[0],
			"packages":[`+runs(heron, "libz", "1.0.0")+`,`+runs(wren, "api", "1.1.0")+`],"last_scan_day":1}}`)
		s.want(s.get("/deployments/d2", "T2"), 401, "unauthenticated")
	}
	a := start(t)
	a.want(a.do("POST", "/_test/import", "", "", document), 204, "")
	check(a)
	a.restart()
	check(a)
	again := a.get("/_test/export", "").raw
	b := start(t)
	b.want(b.do("POST", "/_test/import", "", "", again), 204, "")
	check(b)

	// The quarter goes on, also in the past.
	b.releaseOf(heron, "app", "1.0", 8, "libz - 2.0")
	b.scan("d3", 8, `[`+runs(heron, "libz", "1.0")+`,`+runs(heron, "app", "1.0")+`]`)
	b.want(b.post("/releases", "F", `{`+in(heron, "libz")+`,"version":"2.0.0","day":8}`), 409, "already_released")
	for range 2 {
		if got := b.via("?as_of=8"); got != "d1/A:libz d3/A:app" {
			t.Error(got)
		}
		if got := b.via("?as_of=7"); got != "d1/A:libz d3/A:libz" {
			t.Error(got)
		}
		b.want(b.get("/summary?as_of=5", "O"), 422, "validation_failed")
		b.restart()
	}

	for _, altered := range []string{
		strings.Replace(document, stage2Format, exportFormat, 1),
		strings.Replace(document, stage2Format, stage1Format, 1),
		strings.Replace(again, exportFormat, stage2Format, 1),
		strings.Replace(document, "H4sI", "H4sJ", 1),
	} {
		b.want(b.do("POST", "/_test/import", "", "", altered), 422, "validation_failed")
	}
	b.want(b.do("POST", "/_test/reset", "", "", fleet), 204, "")
	b.release("libz", 3, "1.0.0")
	b.want(b.get("/summary?as_of=0", "O"), 200, "")
}

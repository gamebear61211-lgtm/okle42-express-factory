package main

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// model answers reads about any day as it was known on any other straight from
// the text of the spec: it keeps the accepted requests and goes through them all
// for every answer. Its versions are "3" or "3.0", and p0 is what the package top
// requires, if that runs.
type model struct {
	log                       []logged
	day, firstKnown, earliest int
}

type logged struct {
	kind, id string // what the path says: the last part and the id before it, if any
	body     map[string]any
	day      int
}

func count(v any) int { return int(v.(float64)) }

func major(v any) int {
	text, _, _ := strings.Cut(v.(string), ".")
	n, _ := strconv.Atoi(text)
	return n
}

// accept notes a request that the service has accepted.
func (m *model) accept(path, body string) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	one := logged{kind: parts[len(parts)-1]}
	if len(parts) == 3 {
		one.id = parts[1]
	}
	if err := json.Unmarshal([]byte(body), &one.body); err != nil {
		panic(err)
	}
	one.day = count(one.body["day"])
	m.day = max(m.day, one.day)
	m.log = append(m.log, one)
}

type modelRow struct {
	deployment, advisory, pkg, version, via string
	opened, fixBy                           int
	exploited, overdue                      bool
	until                                   int
	risk                                    int
}

type modelView struct {
	rows        []modelRow
	packages    map[string]map[string]string // by deployment, package: version
	lastScan    map[string]int
	criticality map[string]int
}

// view is the end of a day as it was known at the end of another.
func (m *model) view(asOf, known int) modelView {
	log := m.log
	if i := slices.IndexFunc(log, func(l logged) bool { return l.day > known }); i >= 0 {
		log = log[:i]
	}
	moments := slices.Clone(log)
	slices.SortStableFunc(moments, func(a, b logged) int { return a.day - b.day })
	v := modelView{nil, map[string]map[string]string{}, map[string]int{}, map[string]int{"d1": 3, "d2": 5, "d3": 1}}
	type terms struct {
		pkg       string
		ranges    []any
		severity  int
		withdrawn bool
	}
	advisories, open := map[string]*terms{}, map[[2]string]int{}
	for _, l := range moments {
		if l.day > asOf {
			break
		}
		switch l.kind {
		case "scans":
			runs := map[string]string{}
			for _, p := range l.body["packages"].([]any) {
				runs[p.(map[string]any)["package"].(string)] = p.(map[string]any)["version"].(string)
			}
			v.packages[l.id], v.lastScan[l.id] = runs, l.day
		case "changes":
			if c, ok := l.body["criticality"]; ok {
				v.criticality[l.id] = count(c)
			}
		case "advisories":
			advisories[l.body["advisory_id"].(string)] = &terms{l.body["package"].(string), l.body["ranges"].([]any), count(l.body["severity"]), false}
		case "amendments":
			if ranges, ok := l.body["ranges"]; ok {
				advisories[l.id].ranges = ranges.([]any)
			}
			if severity, ok := l.body["severity"]; ok {
				advisories[l.id].severity = count(severity)
			}
		case "withdrawal":
			advisories[l.id].withdrawn = true
		}
		for d, runs := range v.packages {
			for id, a := range advisories {
				version, holds := runs[a.pkg]
				holds = holds && !a.withdrawn && slices.ContainsFunc(a.ranges, func(r any) bool {
					from, to := r.(map[string]any)["introduced"], r.(map[string]any)["fixed"]
					return (from == nil || major(from) <= major(version)) && (to == nil || major(version) < major(to))
				})
				if at := [2]string{d, id}; !holds {
					delete(open, at)
				} else if _, was := open[at]; !was {
					open[at] = l.day
				}
			}
		}
	}
	for at, opened := range open {
		a := advisories[at[1]]
		r := modelRow{deployment: at[0], advisory: at[1], pkg: a.pkg, version: v.packages[at[0]][a.pkg], via: a.pkg, opened: opened, until: -1}
		if _, runs := v.packages[at[0]]["top"]; runs && a.pkg == "p0" {
			r.via = "top"
		}
		r.fixBy = opened + int(daysToFix(int64(a.severity)))
		for _, l := range log {
			switch l.kind {
			case "exploited":
				since := l.day
				if s, ok := l.body["since"]; ok {
					since = count(s)
				}
				r.exploited = r.exploited || l.id == r.advisory && since <= asOf
			case "acceptances":
				if l.body["deployment_id"] == r.deployment && l.body["advisory_id"] == r.advisory && l.day <= asOf && count(l.body["until"]) >= asOf {
					r.until = max(r.until, count(l.body["until"]))
				}
			}
		}
		if r.until < 0 {
			r.overdue = asOf > r.fixBy
			r.risk = v.criticality[r.deployment] * a.severity
			if r.exploited {
				r.risk *= 10
			}
			if r.overdue {
				r.risk *= 5
			}
		}
		v.rows = append(v.rows, r)
	}
	slices.SortFunc(v.rows, func(a, b modelRow) int {
		return strings.Compare(a.deployment+"/"+a.advisory, b.deployment+"/"+b.advisory)
	})
	return v
}

// text is what the service has to answer for the view.
func (v modelView) text(day int) (exposures, summary string) {
	var rows []string
	overdue, exploited, risk := 0, 0, 0
	for _, r := range v.rows {
		until := "null"
		if r.until >= 0 {
			until = fmt.Sprint(r.until)
		}
		rows = append(rows, fmt.Sprintf(`{"deployment_id":%q,"advisory_id":%q,"ecosystem":"heron","package":%q,"version":%q,"via":[%q],"opened_day":%d,"fix_by":%d,"exploited":%v,"overdue":%v,"accepted_until":%s}`,
			r.deployment, r.advisory, r.pkg, r.version, r.via, r.opened, r.fixBy, r.exploited, r.overdue, until))
		risk += r.risk
		if r.overdue {
			overdue++
		}
		if r.exploited {
			exploited++
		}
	}
	return `{"exposures":[` + strings.Join(rows, ",") + `],"has_more":false}`,
		fmt.Sprintf(`{"day":%d,"open_exposures":%d,"overdue":%d,"exploited_open":%d,"risk":%d}`, day, len(rows), overdue, exploited, risk)
}

// check compares every day as it was known on every day, or on one in step.
func (m *model) check(s *service, when string, step int) {
	s.t.Helper()
	for asOf := m.earliest; asOf <= m.day; asOf++ {
		for known := m.day; known >= max(asOf, m.firstKnown); known -= step {
			v := m.view(asOf, known)
			exposures, summary := v.text(asOf)
			queries := []string{fmt.Sprintf("?limit=500&as_of=%d&known=%d", asOf, known)}
			if known == m.day {
				queries = append(queries, fmt.Sprintf("?limit=500&as_of=%d", asOf))
				if asOf == m.day {
					queries = append(queries, "?limit=500")
				}
				for _, d := range []string{"d1", "d2", "d3"} {
					var one struct {
						Deployment struct {
							Criticality int
							Packages    []struct{ Package, Version string }
							LastScanDay *int `json:"last_scan_day"`
						}
					}
					got := s.get(fmt.Sprintf("/deployments/%s?as_of=%d", d, asOf), "O")
					s.want(got, 200, "")
					json.Unmarshal([]byte(got.raw), &one)
					last, scanned := v.lastScan[d]
					right := one.Deployment.Criticality == v.criticality[d] && len(one.Deployment.Packages) == len(v.packages[d]) &&
						scanned == (one.Deployment.LastScanDay != nil) && (!scanned || *one.Deployment.LastScanDay == last)
					for _, p := range one.Deployment.Packages {
						right = right && v.packages[d][p.Package] == p.Version
					}
					if !right {
						s.t.Fatalf("%s, day %d: %s\nwant %v %v", when, asOf, got.raw, v.packages[d], v.lastScan)
					}
				}
			}
			for _, query := range queries {
				if got := s.get("/exposures"+query, "O"); got.status != 200 || strings.TrimSpace(got.raw) != exposures {
					s.t.Fatalf("%s, %s:\n%s\nwant\n%s", when, query, got.raw, exposures)
				}
				if got := s.get("/summary"+query, "O"); got.status != 200 || strings.TrimSpace(got.raw) != summary {
					s.t.Fatalf("%s, %s:\n%s\nwant\n%s", when, query, got.raw, summary)
				}
			}
		}
	}
}

// step sends a random request of a day or, for a scan, up to 16 days earlier, and
// checks whether it is accepted.
func (m *model) step(s *service, rng *rand.Rand, day, lateInTen int) {
	s.t.Helper()
	version := func(low int) string { return fmt.Sprintf("%d%s", low+rng.IntN(4-low), []string{"", ".0"}[rng.IntN(2)]) }
	ranges := func() string {
		var all []string
		for range 1 + rng.IntN(2) {
			from, to := "null", "null"
			low := rng.IntN(3)
			if rng.IntN(2) == 0 {
				from = strconv.Quote(strconv.Itoa(low))
			}
			if rng.IntN(4) > 0 {
				to = strconv.Quote(version(low + 1))
			}
			all = append(all, `{"introduced":`+from+`,"fixed":`+to+`}`)
		}
		return "[" + strings.Join(all, ",") + "]"
	}
	deployment := fmt.Sprintf("d%d", 1+rng.IntN(3))
	var path, body string
	token, want := "F", 200
	published, flagged, withdrawn := map[string]int{}, map[string]bool{}, map[string]bool{}
	for _, l := range m.log {
		switch l.kind {
		case "advisories":
			published[l.body["advisory_id"].(string)] = l.day
		case "exploited":
			flagged[l.id] = true
		case "withdrawal":
			withdrawn[l.id] = true
		}
	}
	advisory := fmt.Sprintf("A%d", rng.IntN(max(1, len(published))))
	_, exists := published[advisory]
	switch n := rng.IntN(20); {
	case n < 3 && len(published) < 9:
		path, want = "/advisories", 201
		body = fmt.Sprintf(`{"advisory_id":"A%d","ecosystem":"heron","package":"p%d","ranges":%s,"severity":%d,"likelihood":5,"day":%d}`,
			len(published), rng.IntN(3), ranges(), 60+rng.IntN(41), day)
	case n < 5:
		path = "/advisories/" + advisory + "/amendments"
		body = fmt.Sprintf(`{"day":%d,%s}`, day, []string{
			fmt.Sprintf(`"severity":%d`, 60+rng.IntN(41)), `"ranges":` + ranges(),
			fmt.Sprintf(`"severity":%d,"ranges":%s`, 60+rng.IntN(41), ranges())}[rng.IntN(3)])
	case n == 5 && rng.IntN(2) == 0:
		path = "/advisories/" + advisory + "/withdrawal"
		body = fmt.Sprintf(`{"day":%d}`, day)
	case n == 6:
		path = "/advisories/" + advisory + "/exploited"
		body = fmt.Sprintf(`{"day":%d}`, day)
		if since := rng.IntN(day + 1); rng.IntN(3) > 0 {
			body = fmt.Sprintf(`{"day":%d,"since":%d}`, day, since)
			if exists && !withdrawn[advisory] && !flagged[advisory] && since < published[advisory] {
				want = 409
			}
		}
		if flagged[advisory] {
			want = 409
		}
	case n < 9:
		path, token, want = "/acceptances", "O", 409
		for _, r := range m.view(max(day, m.day), max(day, m.day)).rows {
			if rng.IntN(2) == 0 {
				deployment, advisory = r.deployment, r.advisory
			}
			if r.deployment == deployment && r.advisory == advisory {
				want = 201
			}
		}
		body = fmt.Sprintf(`{"deployment_id":%q,"advisory_id":%q,"until":%d,"day":%d}`, deployment, advisory, day+rng.IntN(12), day)
	case n == 9:
		path, token = "/deployments/"+deployment+"/changes", "O"
		body = fmt.Sprintf(`{"day":%d,"criticality":%d}`, day, 1+rng.IntN(5))
	default:
		path, token = "/deployments/"+deployment+"/scans", "S"
		if rng.IntN(10) < lateInTen {
			day = max(0, m.day-rng.IntN(17))
			if day < max(m.day-14, m.firstKnown) {
				want = 409
			}
		}
		var packages []string
		for p := range 3 {
			if rng.IntN(5) > 0 {
				packages = append(packages, runs("heron", fmt.Sprint("p", p), version(0)))
			}
		}
		if rng.IntN(3) == 0 {
			packages = append(packages, runs("heron", "top", "1"))
		}
		body = fmt.Sprintf(`{"day":%d,"packages":[%s]}`, day, strings.Join(packages, ","))
	}
	if strings.HasPrefix(path, "/advisories/") {
		if withdrawn[advisory] {
			want = 409
		}
		if !exists {
			want = 404
		}
	}
	got := s.post(path, token, body)
	if got.status != want {
		s.t.Fatalf("%s %s: %+v, want %d", path, body, got, want)
	}
	if want < 300 {
		m.accept(path, body)
	}
}

func modelReleases(s *service) {
	for p := range 3 {
		s.releaseIn(heron, fmt.Sprint("p", p), 0, "0", "1", "2", "3")
	}
	s.releaseOf(heron, "top", "1", 0, "p0 - -")
}

// Whatever happens, every day as it was known on every other day is what the
// model finds, also after a restart and an import.
func TestRandomRevisions(t *testing.T) {
	for seed := range uint64(24) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(seed, 11))
			s, m := start(t), &model{}
			modelReleases(s)
			late := []int{1, 5, 8}[seed%3]
			for day := range 34 {
				for range rng.IntN(9) {
					m.step(s, rng, day, late)
				}
				if rng.IntN(10) == 0 {
					m.check(s, fmt.Sprint("on day ", day), 5)
					s.restart()
				}
			}
			m.check(s, "at the end", 1)
			s.restart()
			m.check(s, "after a restart", 1)
			other := start(t)
			other.want(other.do("POST", "/_test/import", "", "", s.get("/_test/export", "").raw), 204, "")
			m.check(other, "after an import", 1)
			body := fmt.Sprintf(`{"day":%d,"slots":2}`, m.day)
			if a, b := s.post("/plans", "O", body), other.post("/plans", "O", body); a != b || a.status != 201 {
				t.Errorf("%+v and %+v after an import", a, b)
			}
		})
	}
}

// A quarter that the stage-3 service at 84293de played. The requests it completed
// are in testdata/stage-3-answers.json.
func TestImportFromStage3(t *testing.T) {
	document := string(testdata(t, "stage-3-export.json"))
	var answers []answered
	if err := json.Unmarshal(testdata(t, "stage-3-answers.json"), &answers); err != nil {
		t.Fatal(err)
	}
	m := &model{}
	for _, a := range answers {
		if a.Status < 300 {
			m.accept(a.Path, a.Body)
		}
	}
	m.firstKnown = m.day
	repeats := func(s *service) {
		t.Helper()
		for _, a := range answers {
			if got := s.do("POST", a.Path, a.Token, a.Key, a.Body); got.status != a.Status || got.raw != a.Response {
				t.Fatalf("%s %s: %+v, want %d %s", a.Path, a.Body, got, a.Status, a.Response)
			}
		}
	}
	bounds := func(s *service) {
		t.Helper()
		first := m.firstKnown
		s.want(s.post("/deployments/d1/scans", "S", fmt.Sprintf(`{"day":%d,"packages":[]}`, first-1)), 409, "stale_time")
		s.want(s.get(fmt.Sprintf("/summary?as_of=0&known=%d", first-1), "O"), 422, "validation_failed")
		s.want(s.get(fmt.Sprintf("/exposures?as_of=0&known=%d", first), "O"), 200, "")
	}
	s := start(t)
	s.keys = 1 << 20
	s.want(s.do("POST", "/_test/import", "", "", document), 204, "")
	repeats(s)
	bounds(s)
	m.check(s, "as imported", 1)
	// The quarter goes on. The bounds stay after a restart and in a new document.
	rng := rand.New(rand.NewPCG(1, 12))
	for day := m.day; day < m.firstKnown+20; day++ {
		for range 6 {
			m.step(s, rng, day, 5)
		}
		if day%7 == 0 {
			s.restart()
		}
	}
	bounds(s)
	m.check(s, "later", 1)
	other := start(t)
	other.keys = 1 << 21
	other.want(other.do("POST", "/_test/import", "", "", s.get("/_test/export", "").raw), 204, "")
	repeats(other)
	bounds(other)
	m.check(other, "passed on", 1)
	other.want(other.do("POST", "/_test/import", "", "", strings.Replace(document, stage3Format, exportFormat, 1)), 422, "validation_failed")
	other.want(other.do("POST", "/_test/reset", "", "", fleet), 204, "")
	other.release("libz", 12, "1.0.0")
	other.scan("d1", 0, libz("1.0.0"))
	other.want(other.get("/summary?as_of=0&known=0", "O"), 200, "")
}

package main

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
)

// The callers of §5. A team's caller is teamCaller(team_id).
const (
	feed    = "feed"
	scanner = "scanner"
	ops     = "ops"
)

func teamCaller(teamID string) string { return "team:" + teamID }

type advisory struct {
	ID string `json:"advisory_id"`
	packageID
	Ranges       []versionRange `json:"ranges"`
	Severity     int64          `json:"severity"`
	Likelihood   int64          `json:"likelihood"`
	PublishedDay int64          `json:"published_day"`
	ExploitedDay *int64         `json:"exploited_day"`

	number int // counts the advisories from 0, in the order they were published
}

func (a *advisory) covers(v version) bool {
	return slices.ContainsFunc(a.Ranges, func(r versionRange) bool { return r.contains(v) })
}

// daysToFix is the time §9 gives an exposure of a severity.
func daysToFix(severity int64) int64 {
	switch {
	case severity >= 90:
		return 7
	case severity >= 70:
		return 30
	case severity >= 40:
		return 90
	}
	return 180
}

type installed struct {
	packageID
	Version version `json:"version"`
}

type deployment struct {
	ID          string      `json:"deployment_id"`
	TeamID      string      `json:"team_id"`
	Criticality int64       `json:"criticality"`
	Windows     []int64     `json:"windows"`
	Packages    []installed `json:"packages"` // by package
	LastScanDay *int64      `json:"last_scan_day"`

	open    []exposure // by advisory id
	freezes []freeze
}

// runs returns the version of a package the deployment runs.
func (d *deployment) runs(id packageID) (version, bool) {
	i, found := slices.BinarySearchFunc(d.Packages, id, func(p installed, id packageID) int {
		return comparePackages(p.packageID, id)
	})
	if !found {
		return version{}, false
	}
	return d.Packages[i].Version, true
}

func (d *deployment) openAdvisory(id string) (int, bool) {
	return slices.BinarySearchFunc(d.open, id, func(e exposure, id string) int {
		return strings.Compare(e.advisory.ID, id)
	})
}

// freeze keeps plans from upgrading a deployment from a day until another, both
// included.
type freeze struct{ from, until int64 }

// plannable reports whether a plan may upgrade the deployment on a day: the day
// is in its windows and in none of its freezes.
func (d *deployment) plannable(day int64) bool {
	return slices.Contains(d.Windows, day%7) &&
		!slices.ContainsFunc(d.freezes, func(f freeze) bool { return f.from <= day && day <= f.until })
}

type exposure struct {
	advisory  *advisory
	version   version
	openedDay int64
	fixBy     int64
}

// weight is the exposure's weight on a day in a deployment of a criticality (§11).
func (e exposure) weight(criticality, day int64) int64 {
	w := criticality * e.advisory.Severity
	if e.advisory.ExploitedDay != nil && *e.advisory.ExploitedDay <= day {
		w *= 10
	}
	if day > e.fixBy {
		w *= 5
	}
	return w
}

// answer is a completed response of §12.
type answer struct {
	request  [sha256.Size]byte
	status   int
	response []byte
}

type answerKey struct{ caller, key string }

// state is everything the service knows. It changes only through newState and
// apply, so playing the same journal always gives the same state.
type state struct {
	day         int64 // the highest accepted day
	callers     map[string]string
	tokenOf     map[string]string
	taken       map[string]bool // every token any caller holds or has held
	deployments map[string]*deployment
	order       []*deployment           // by id
	releases    map[packageID][]release // oldest first
	advisories  map[string]*advisory
	byPackage   map[packageID][]*advisory
	planned     map[int64]int64 // the slots of each day that has a plan
	answers     map[answerKey]answer
}

func newState(r *resetRequest) *state {
	s := &state{
		callers:     map[string]string{},
		tokenOf:     map[string]string{},
		taken:       map[string]bool{},
		deployments: map[string]*deployment{},
		releases:    map[packageID][]release{},
		advisories:  map[string]*advisory{},
		byPackage:   map[packageID][]*advisory{},
		planned:     map[int64]int64{},
		answers:     map[answerKey]answer{},
	}
	if r == nil { // before the first reset nobody can call
		return s
	}
	s.giveToken(feed, r.FeedToken)
	s.giveToken(scanner, r.ScannerToken)
	s.giveToken(ops, r.OpsToken)
	for _, t := range r.Teams {
		s.giveToken(teamCaller(t.TeamID), t.Token)
	}
	for _, row := range r.Deployments {
		d := &deployment{ID: row.DeploymentID, TeamID: row.TeamID, Criticality: row.Criticality,
			Windows: row.Windows, Packages: []installed{}}
		s.deployments[d.ID] = d
		s.order = append(s.order, d)
	}
	slices.SortFunc(s.order, func(a, b *deployment) int { return strings.Compare(a.ID, b.ID) })
	return s
}

// apply makes a recorded request part of the state: its answer always, its
// effect when it was accepted.
func (s *state) apply(rec *record, req request) {
	s.answers[answerKey{rec.Caller, string(rec.Key)}] = answer{requestHash(rec.Path, rec.Body), rec.Status, rec.Response}
	if rec.Status < 300 {
		s.day = max(s.day, req.day())
		req.apply(s)
	}
}

func requestHash(path string, body json.RawMessage) [sha256.Size]byte {
	return sha256.Sum256(append([]byte(path+"\n"), body...))
}

func (s *state) giveToken(caller, token string) {
	delete(s.callers, s.tokenOf[caller])
	s.callers[token], s.tokenOf[caller], s.taken[token] = caller, token, true
}

// released finds the release that is the same version as v, however it is
// written, or nil.
func (s *state) released(id packageID, v version) *release {
	i, found := findRelease(s.releases[id], v)
	if !found {
		return nil
	}
	return &s.releases[id][i]
}

func (s *state) addRelease(id packageID, v version) {
	i, _ := findRelease(s.releases[id], v)
	s.releases[id] = slices.Insert(s.releases[id], i, release{version: v})
}

// addAdvisory publishes an advisory and opens its exposures.
func (s *state) addAdvisory(a *advisory) {
	a.number = len(s.advisories)
	s.advisories[a.ID] = a
	s.byPackage[a.packageID] = append(s.byPackage[a.packageID], a)
	for _, d := range s.order {
		if v, runs := d.runs(a.packageID); runs && a.covers(v) {
			i, _ := d.openAdvisory(a.ID)
			d.open = slices.Insert(d.open, i, newExposure(a, v, a.PublishedDay))
		}
	}
}

func newExposure(a *advisory, v version, day int64) exposure {
	return exposure{advisory: a, version: v, openedDay: day, fixBy: day + daysToFix(a.Severity)}
}

// scan replaces what a deployment runs, and opens and closes its exposures. An
// exposure that still holds keeps its opening and fix-by days, and takes the
// version as this scan writes it.
func (s *state) scan(d *deployment, packages []installed, day int64) {
	var open []exposure
	for _, p := range packages {
		for _, a := range s.byPackage[p.packageID] {
			if !a.covers(p.Version) {
				continue
			}
			e := newExposure(a, p.Version, day)
			if i, held := d.openAdvisory(a.ID); held {
				e.openedDay, e.fixBy = d.open[i].openedDay, d.open[i].fixBy
			}
			open = append(open, e)
		}
	}
	slices.SortFunc(open, func(a, b exposure) int { return strings.Compare(a.advisory.ID, b.advisory.ID) })
	d.Packages, d.LastScanDay, d.open = packages, &day, open
}

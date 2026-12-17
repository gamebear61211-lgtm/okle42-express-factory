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

// exploitedBy reports whether the advisory was flagged by the end of a day.
func (a *advisory) exploitedBy(day int64) bool {
	return a.ExploitedDay != nil && *a.ExploitedDay <= day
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

// settings is what ops can change of a deployment.
type settings struct {
	Criticality int64   `json:"criticality"`
	Windows     []int64 `json:"windows"`
}

type deployment struct {
	ID, TeamID string
	settings
	running
	open    []exposure // by advisory id
	freezes []freeze

	pastSettings past[settings]
	pastRunning  past[running]
	closed       []closedExposure // by closedDay

	fit *fit // kept from the last plan while it still applies; see fitOf
}

// deploymentRecord is how answers show a deployment.
type deploymentRecord struct {
	ID     string `json:"deployment_id"`
	TeamID string `json:"team_id"`
	settings
	running
}

// record is the deployment as it stood at the end of a day.
func (d *deployment) record(day int64) deploymentRecord {
	return deploymentRecord{d.ID, d.TeamID, d.pastSettings.at(day, d.settings), d.pastRunning.at(day, d.running)}
}

func (d *deployment) change(to settings, day int64) {
	d.pastSettings.replace(d.settings, day)
	d.settings = to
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
	openedDay int64
	fixBy     int64
}

// weight is the exposure's weight on a day in a deployment of a criticality (§11).
func (e exposure) weight(criticality, day int64) int64 {
	w := criticality * e.advisory.Severity
	if e.advisory.exploitedBy(day) {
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
	earliest    int64 // the first day that can be read back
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

	table *requirementTable // kept from the last plan while it still applies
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
		d := &deployment{ID: row.DeploymentID, TeamID: row.TeamID,
			settings: settings{row.Criticality, row.Windows}, running: running{Packages: []installed{}}}
		s.deployments[d.ID] = d
		s.order = append(s.order, d)
	}
	slices.SortFunc(s.order, func(a, b *deployment) int { return strings.Compare(a.ID, b.ID) })
	return s
}

// cameFromEarlierStage notes that everything so far was recorded by an earlier
// stage's service: only from here on can the past be read.
func (s *state) cameFromEarlierStage() { s.earliest = s.day }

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

func (s *state) addRelease(id packageID, v version, requires []requirement) {
	i, _ := findRelease(s.releases[id], v)
	s.table = nil
	s.releases[id] = slices.Insert(s.releases[id], i, release{packageID: id, version: v, requires: requires})
}

func (s *state) yank(id packageID, v version) {
	s.table = nil
	s.released(id, v).yanked = true
}

// addAdvisory publishes an advisory and opens its exposures.
func (s *state) addAdvisory(a *advisory) {
	a.number = len(s.advisories)
	s.advisories[a.ID] = a
	s.byPackage[a.packageID] = append(s.byPackage[a.packageID], a)
	for _, d := range s.order {
		if v, runs := d.runs(a.packageID); runs && a.covers(v) {
			i, _ := d.openAdvisory(a.ID)
			d.open = slices.Insert(d.open, i, newExposure(a, a.PublishedDay))
		}
	}
}

func newExposure(a *advisory, day int64) exposure {
	return exposure{advisory: a, openedDay: day, fixBy: day + daysToFix(a.Severity)}
}

// scan replaces what a deployment runs, and opens and closes its exposures. An
// exposure that still holds keeps its opening and fix-by days.
func (s *state) scan(d *deployment, packages []installed, day int64) {
	now := running{packages, &day, reach{}}
	now.reach = s.resolve(now)

	var open []exposure
	held := make([]bool, len(d.open))
	for _, p := range packages {
		for _, a := range s.byPackage[p.packageID] {
			if !a.covers(p.Version) {
				continue
			}
			e := newExposure(a, day)
			if i, found := d.openAdvisory(a.ID); found {
				e, held[i] = d.open[i], true
			}
			open = append(open, e)
		}
	}
	slices.SortFunc(open, func(a, b exposure) int { return strings.Compare(a.advisory.ID, b.advisory.ID) })
	for i, e := range d.open {
		if !held[i] && e.openedDay < day {
			d.closed = append(d.closed, closedExposure{e, day})
		}
	}
	d.pastRunning.replace(d.running, day)
	d.running, d.open, d.fit = now, open, nil
}

// resolve finds the releases a scan reported: the requirements between them give
// its reach. The packages take the releases' strings where those are the same,
// so that the scans of a quarter do not each hold their own.
func (s *state) resolve(r running) reach {
	requires := make([][]int, len(r.Packages))
	for i := range r.Packages {
		p := &r.Packages[i]
		release := s.released(p.packageID, p.Version)
		p.packageID = release.packageID
		if p.Version == release.version {
			p.Version = release.version
		}
		for _, one := range release.requires {
			if j, runs := r.find(packageID{p.Ecosystem, one.Name}); runs {
				requires[i] = append(requires[i], j)
			}
		}
	}
	return findReach(requires)
}

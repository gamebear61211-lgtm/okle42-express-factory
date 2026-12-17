package main

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"sort"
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
	AmendedDay   *int64         `json:"amended_day"`
	WithdrawnDay *int64         `json:"withdrawn_day"`

	number int // counts the advisories from 0, in the order they were published
	// terms are what it said from its publication, each amendment and its
	// withdrawal on.
	terms     []terms
	flaggedOn int64 // the day of the request that flagged it, which may be after ExploitedDay
}

// terms are the ranges, none once it is withdrawn, and the severity that an
// advisory has from a moment on.
type terms struct {
	from     moment
	ranges   []versionRange
	covers   []bool // by the number of the release
	severity int64
}

func anyContains(ranges []versionRange, v version) bool {
	return slices.ContainsFunc(ranges, func(r versionRange) bool { return r.contains(v) })
}

// severityOn is the severity at the end of a day from its publication on.
func (a *advisory) severityOn(day int64) int64 {
	later := sort.Search(len(a.terms), func(i int) bool { return a.terms[i].from.day > day })
	return a.terms[max(later, 1)-1].severity
}

// exploitedBy reports whether the advisory was exploited by the end of a day, as
// far as that was known at the end of another.
func (a *advisory) exploitedBy(day, known int64) bool {
	return a.ExploitedDay != nil && *a.ExploitedDay <= day && a.flaggedOn <= known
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
	freezes []freeze

	pastSettings past[settings]
	scans        []scan // by moment
	// ran is how the version of each package changed, by moment.
	ran map[packageID][]versionChange
	// exposed has an entry for every advisory the deployment was ever exposed to,
	// by advisory id.
	exposed []*exposedTo
	// byAdvisory has the same by the number of the advisory, as far as it goes.
	byAdvisory []*exposedTo

	fit *fit // kept from the last plan while it still applies; see fitOf
}

func newDeployment(id, teamID string, s settings) *deployment {
	return &deployment{ID: id, TeamID: teamID, settings: s, running: nothing, ran: map[packageID][]versionChange{}}
}

// deploymentRecord is how answers show a deployment.
type deploymentRecord struct {
	ID     string `json:"deployment_id"`
	TeamID string `json:"team_id"`
	settings
	running
}

// record is the deployment as it stood at the end of a day, as it is known now.
func (d *deployment) record(day int64) deploymentRecord {
	return deploymentRecord{d.ID, d.TeamID, d.pastSettings.at(day, d.settings), d.ranOn(day, forever)}
}

func (d *deployment) change(to settings, day int64) {
	d.pastSettings.replace(d.settings, day)
	d.settings = to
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

// exposure is an open exposure as it stood at the end of a day.
type exposure struct {
	advisory      *advisory
	openedDay     int64
	severity      int64
	fixBy         int64
	exploited     bool
	overdue       bool
	acceptedUntil *int64
}

// weight is the exposure's weight in a deployment of a criticality (§11).
func (e *exposure) weight(criticality int64) int64 {
	if e.acceptedUntil != nil {
		return 0
	}
	w := criticality * e.severity
	if e.exploited {
		w *= 10
	}
	if e.overdue {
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
	accepted    int   // counts the accepted requests
	earliest    int64 // the first day that can be read back
	firstKnown  int64 // the first day that has its own account of the days before it
	callers     map[string]string
	tokenOf     map[string]string
	taken       map[string]bool // every token any caller holds or has held
	deployments map[string]*deployment
	order       []*deployment           // by id
	releases    map[packageID][]release // oldest first
	advisories  map[string]*advisory
	byPackage   map[packageID][]*advisory
	planned     map[int64]int64 // the slots of each day that has a plan
	made        []madePlan      // the latest plans, see remember
	answers     map[answerKey]answer

	table  *requirementTable // kept from the last plan while it still applies
	spells []spell           // for retell to work in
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
		d := newDeployment(row.DeploymentID, row.TeamID, settings{row.Criticality, row.Windows})
		s.deployments[d.ID] = d
		s.order = append(s.order, d)
	}
	slices.SortFunc(s.order, func(a, b *deployment) int { return strings.Compare(a.ID, b.ID) })
	return s
}

// cameFromBeforeHistory notes that everything so far was recorded by the service
// of stage 1 or 2: only from here on can the past be read.
func (s *state) cameFromBeforeHistory() { s.earliest = s.day }

// cameFromBeforeRevisions notes that everything so far was recorded by the
// service of an earlier stage: scans cannot change that any more, and only from
// here on is there anything to tell about what was known.
func (s *state) cameFromBeforeRevisions() { s.firstKnown = s.day }

// maxLag is how many days a scan may be behind the highest accepted day.
const maxLag = 14

// earliestFor is the lowest day that a request may have.
func (s *state) earliestFor(req request) int64 {
	if _, isScan := req.(*scanRequest); isScan {
		return max(s.day-maxLag, s.firstKnown)
	}
	return s.day
}

// apply makes a recorded request part of the state: its answer always, its
// effect when it was accepted.
func (s *state) apply(rec *record, req request) {
	s.answers[answerKey{rec.Caller, string(rec.Key)}] = answer{requestHash(rec.Path, rec.Body), rec.Status, rec.Response}
	if rec.Status < 300 {
		s.day = max(s.day, req.day())
		s.accepted++
		req.apply(s)
	}
}

// now is the moment of the request that is being applied, when its day is day.
func (s *state) now(day int64) moment { return moment{day, s.accepted} }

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
	s.releases[id] = slices.Insert(s.releases[id], i, release{packageID: id, number: len(s.releases[id]), version: v, requires: requires})
	for _, a := range s.byPackage[id] {
		for i := range a.terms {
			a.terms[i].covers = append(a.terms[i].covers, anyContains(a.terms[i].ranges, v))
		}
	}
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
	s.setTerms(a, a.PublishedDay)
}

// amend changes what an advisory says from a day on. What is nil stays.
func (s *state) amend(a *advisory, ranges []versionRange, severity *int64, day int64) {
	a.amend(ranges, severity, day)
	s.setTerms(a, day)
}

func (a *advisory) amend(ranges []versionRange, severity *int64, day int64) {
	if ranges != nil {
		a.Ranges = ranges
	}
	if severity != nil {
		a.Severity = *severity
	}
	a.AmendedDay = &day
}

func (s *state) withdraw(a *advisory, day int64) {
	a.WithdrawnDay = &day
	s.setTerms(a, day)
}

// setTerms notes what an advisory says since a request of a day, the latest one,
// and opens and closes its exposures.
func (s *state) setTerms(a *advisory, day int64) {
	now := terms{from: s.now(day), severity: a.Severity}
	if a.WithdrawnDay == nil {
		now.ranges = a.Ranges
	}
	now.covers = make([]bool, len(s.releases[a.packageID]))
	for _, r := range s.releases[a.packageID] {
		now.covers[r.number] = anyContains(now.ranges, r.version)
	}
	a.terms = append(a.terms, now)
	for _, d := range s.order {
		if i, runs := d.find(a.packageID); runs {
			d.turn(a, now.covers[d.releases[i]], day)
		}
	}
}

// scan notes what a deployment ran at a moment, and works out what that changes
// about its exposures, then and since.
func (s *state) scan(d *deployment, packages []installed, day int64) {
	one := scan{moment: s.now(day), received: s.day, running: running{Packages: packages, LastScanDay: &day}}
	s.resolve(&one.running)

	i := sort.Search(len(d.scans), func(i int) bool { return one.before(d.scans[i].moment) })
	before := nothing
	if i > 0 {
		before = d.scans[i-1].running
	}
	var next *moment
	if i < len(d.scans) {
		at := d.scans[i].moment // a copy, as the scans are about to move
		next = &at
	} else {
		d.running, d.fit = one.running, nil
	}
	d.scans = slices.Insert(d.scans, i, one)

	for id, release := range changes(before, one.running) {
		d.ran[id] = splice(d.ran[id], one.moment, next, release)
		for _, a := range s.byPackage[id] {
			if day < s.day {
				s.spells = d.retell(a, s.day, s.spells)
			} else {
				d.turn(a, release != none && a.terms[len(a.terms)-1].covers[release], day)
			}
		}
	}
}

// resolve finds the releases a scan reported: the requirements between them give
// its reach. The packages take the releases' strings where those are the same,
// so that the scans of a quarter do not each hold their own.
func (s *state) resolve(r *running) {
	requires := make([][]int, len(r.Packages))
	r.releases = make([]int, len(r.Packages))
	for i := range r.Packages {
		p := &r.Packages[i]
		release := s.released(p.packageID, p.Version)
		p.packageID, r.releases[i] = release.packageID, release.number
		if p.Version == release.version {
			p.Version = release.version
		}
		for _, one := range release.requires {
			if j, runs := r.find(packageID{p.Ecosystem, one.Name}); runs {
				requires[i] = append(requires[i], j)
			}
		}
	}
	r.reach = findReach(requires)
}

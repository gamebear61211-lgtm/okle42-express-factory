package main

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// maxDay leaves room to add the longest time to fix without overflow.
const maxDay = math.MaxInt64 / 2

var (
	packageText = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	idText      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

func nonEmpty(s string) bool { return s != "" }

// refusal is an error response.
type refusal struct {
	status        int
	code, message string
}

func refuse(status int, code, format string, args ...any) *refusal {
	return &refusal{status, code, fmt.Sprintf(format, args...)}
}

func invalid(err error) *refusal {
	return refuse(http.StatusUnprocessableEntity, "validation_failed", "%v", err)
}

// request is a validated body of one of the POST endpoints of §12. Its JSON
// form is the body itself: equal bodies have equal forms.
type request interface {
	day() int64
	// prepare checks the state the request needs and returns the accepted
	// response, changing nothing.
	prepare(s *state, caller string) (int, any, *refusal)
	// apply makes the accepted request's change.
	apply(s *state)
}

// resolver is a request that can only be validated in full with the state.
type resolver interface{ resolve(s *state) error }

// endpoint is one POST endpoint of §12, for the ids of one path.
type endpoint struct {
	allows func(caller string) bool
	known  func(*state) bool // whether the ids in the path exist; nil without ids
	parse  func(*object) request
}

// only allows one caller, and opsOrTeam ops and every team.
func only(caller string) func(string) bool {
	return func(c string) bool { return c == caller }
}

func opsOrTeam(caller string) bool { return caller != feed && caller != scanner }

func findEndpoint(path string) (endpoint, bool) {
	part := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch len(part) {
	case 1:
		switch part[0] {
		case "releases":
			return endpoint{only(feed), nil, parseRelease}, true
		case "yanks":
			return endpoint{only(feed), nil, parseYank}, true
		case "freezes":
			return endpoint{opsOrTeam, nil, parseFreeze}, true
		case "advisories":
			return endpoint{only(feed), nil, parseAdvisory}, true
		case "tokens":
			return endpoint{only(ops), nil, parseToken}, true
		case "acceptances":
			return endpoint{opsOrTeam, nil, parseAcceptance}, true
		case "plans":
			return endpoint{only(ops), nil, parsePlan}, true
		}
	case 3:
		id := part[1]
		advisoryKnown := func(s *state) bool { return s.advisories[id] != nil }
		deploymentKnown := func(s *state) bool { return s.deployments[id] != nil }
		switch part[0] + "/" + part[2] {
		case "advisories/exploited":
			return endpoint{only(feed), advisoryKnown,
				func(o *object) request { return parseExploited(o, id) }}, true
		case "advisories/amendments":
			return endpoint{only(feed), advisoryKnown,
				func(o *object) request { return parseAmendment(o, id) }}, true
		case "advisories/withdrawal":
			return endpoint{only(feed), advisoryKnown,
				func(o *object) request { return parseWithdrawal(o, id) }}, true
		case "deployments/scans":
			return endpoint{only(scanner), deploymentKnown,
				func(o *object) request { return parseScan(o, id) }}, true
		case "deployments/changes":
			return endpoint{only(ops), deploymentKnown,
				func(o *object) request { return parseChange(o, id) }}, true
		}
	}
	return endpoint{}, false
}

// parseRequest reads a body for an endpoint.
func (e endpoint) parseRequest(raw []byte) (request, error) {
	o := parseObject(raw)
	req := e.parse(o)
	return req, o.done()
}

func (o *object) day() int64 { return o.integer("day", 0, maxDay) }
func (o *object) id(name string) string {
	return o.text(name, idText.MatchString)
}

// packageRef reads the package and, when there is one, its ecosystem.
func (o *object) packageRef() packageRef {
	var r packageRef
	if o.has("ecosystem") {
		r.Ecosystem = o.text("ecosystem", isEcosystem)
	}
	r.Name = o.text("package", packageText.MatchString)
	return r
}

// version reads a version of an ecosystem.
func (o *object) version(name, ecosystem string) version {
	s, _ := o.take(name).(string)
	v, ok := parseVersion(ecosystem, s)
	if !ok {
		o.fail("%s is not a version of its ecosystem", name)
	}
	return v
}

func (o *object) optionalVersion(name, ecosystem string) *version {
	if v, present := o.fields[name]; present && v == nil {
		o.read++
		return nil
	}
	v := o.version(name, ecosystem)
	return &v
}

func (o *object) versionRange(ecosystem string) versionRange {
	r := versionRange{o.optionalVersion("introduced", ecosystem), o.optionalVersion("fixed", ecosystem)}
	if r.Introduced != nil && r.Fixed != nil && r.Introduced.compare(*r.Fixed) >= 0 {
		o.fail("introduced must be older than fixed")
	}
	return r
}

func (o *object) criticality() int64 { return o.integer("criticality", 1, 5) }

func (o *object) windows() []int64 {
	var windows []int64
	for _, v := range o.list("windows") {
		n, ok := asInteger(v)
		if !ok || n < 0 || n > 6 || slices.Contains(windows, n) {
			o.fail("windows must hold distinct integers from 0 to 6")
			return nil
		}
		windows = append(windows, n)
	}
	if len(windows) == 0 {
		o.fail("windows must not be empty")
	}
	return windows
}

// --- POST /releases

const maxRequirements = 10

type releaseRequest struct {
	packageRef
	Version version `json:"version"`
	Day     int64   `json:"day"`
	// Requires is nil when the body has none: to §12 that is another body than
	// one with an empty list, and it is how the earlier stages' bodies read.
	Requires []requirement `json:"requires,omitzero"`
}

func parseRelease(o *object) request {
	p := o.packageRef()
	r := &releaseRequest{packageRef: p, Version: o.version("version", p.id().Ecosystem), Day: o.day()}
	if !o.has("requires") {
		return r
	}
	r.Requires = []requirement{}
	named := map[string]bool{p.Name: true}
	o.objects("requires", func(item *object) {
		one := requirement{Name: item.text("package", packageText.MatchString)}
		if named[one.Name] {
			item.fail("%s is the release's own package or is named twice", one.Name)
		}
		named[one.Name] = true
		item.object("range", func(bounds *object) { one.Range = bounds.versionRange(p.id().Ecosystem) })
		r.Requires = append(r.Requires, one)
	})
	if len(r.Requires) > maxRequirements {
		o.fail("requires must hold at most %d requirements", maxRequirements)
	}
	return r
}

func (r *releaseRequest) day() int64 { return r.Day }

type releaseRecord struct {
	packageID
	Version  version       `json:"version"`
	Requires []requirement `json:"requires"`
	Day      int64         `json:"day"`
}

func (r *releaseRequest) prepare(s *state, _ string) (int, any, *refusal) {
	if s.released(r.id(), r.Version) != nil {
		return 0, nil, refuse(http.StatusConflict, "already_released", "%s %s is already released", r.Name, r.Version)
	}
	requires := r.Requires
	if requires == nil {
		requires = []requirement{}
	}
	return http.StatusCreated, map[string]any{"release": releaseRecord{r.id(), r.Version, requires, r.Day}}, nil
}

func (r *releaseRequest) apply(s *state) { s.addRelease(r.id(), r.Version, r.Requires) }

// --- POST /yanks

type yankRequest struct {
	packageRef
	Version version `json:"version"`
	Day     int64   `json:"day"`
}

func parseYank(o *object) request {
	p := o.packageRef()
	return &yankRequest{p, o.version("version", p.id().Ecosystem), o.day()}
}

func (r *yankRequest) day() int64 { return r.Day }

type yankRecord struct {
	packageID
	Version version `json:"version"`
	Day     int64   `json:"day"`
}

func (r *yankRequest) prepare(s *state, _ string) (int, any, *refusal) {
	release := s.released(r.id(), r.Version)
	if release == nil {
		return 0, nil, refuse(http.StatusConflict, "unknown_release", "%s %s has not been released", r.Name, r.Version)
	}
	if release.yanked {
		return 0, nil, refuse(http.StatusConflict, "already_yanked", "%s %s is already yanked", r.Name, release.version)
	}
	return http.StatusOK, map[string]any{"yank": yankRecord{r.id(), release.version, r.Day}}, nil
}

func (r *yankRequest) apply(s *state) { s.yank(r.id(), r.Version) }

// --- POST /advisories

type advisoryRequest struct {
	AdvisoryID string `json:"advisory_id"`
	packageRef
	Ranges     []versionRange `json:"ranges"`
	Severity   int64          `json:"severity"`
	Likelihood int64          `json:"likelihood"`
	Day        int64          `json:"day"`
}

func parseAdvisory(o *object) request {
	r := &advisoryRequest{
		AdvisoryID: o.id("advisory_id"),
		packageRef: o.packageRef(),
		Severity:   o.severity(),
		Likelihood: o.integer("likelihood", 0, 1000),
		Day:        o.day(),
	}
	ecosystem := r.id().Ecosystem
	o.objects("ranges", func(item *object) {
		r.Ranges = append(r.Ranges, item.versionRange(ecosystem))
	})
	o.checkRanges(len(r.Ranges))
	return r
}

func (o *object) severity() int64 { return o.integer("severity", 0, 100) }

func (o *object) checkRanges(n int) {
	if n < 1 || n > 10 {
		o.fail("ranges must hold 1 to 10 ranges")
	}
}

func (r *advisoryRequest) advisory() *advisory {
	return &advisory{ID: r.AdvisoryID, packageID: r.id(), Ranges: r.Ranges,
		Severity: r.Severity, Likelihood: r.Likelihood, PublishedDay: r.Day}
}

func (r *advisoryRequest) day() int64 { return r.Day }

func (r *advisoryRequest) prepare(s *state, _ string) (int, any, *refusal) {
	if s.advisories[r.AdvisoryID] != nil {
		return 0, nil, refuse(http.StatusConflict, "already_exists", "advisory %s already exists", r.AdvisoryID)
	}
	return http.StatusCreated, map[string]any{"advisory": r.advisory()}, nil
}

func (r *advisoryRequest) apply(s *state) { s.addAdvisory(r.advisory()) }

// --- POST /advisories/{advisory_id}/exploited

type exploitedRequest struct {
	advisoryID string
	Day        int64  `json:"day"`
	Since      *int64 `json:"since,omitempty"`
}

func parseExploited(o *object, id string) request {
	r := &exploitedRequest{advisoryID: id, Day: o.day()}
	if o.has("since") {
		since := o.integer("since", 0, r.Day)
		r.Since = &since
	}
	return r
}

// since is the day from which the advisory has been exploited.
func (r *exploitedRequest) since() int64 {
	if r.Since != nil {
		return *r.Since
	}
	return r.Day
}

func (r *exploitedRequest) day() int64 { return r.Day }

func (r *exploitedRequest) prepare(s *state, _ string) (int, any, *refusal) {
	a, failed := s.standing(r.advisoryID)
	if failed != nil {
		return 0, nil, failed
	}
	if a.ExploitedDay != nil {
		return 0, nil, refuse(http.StatusConflict, "already_exploited", "advisory %s is already flagged", a.ID)
	}
	if r.since() < a.PublishedDay {
		return 0, nil, refuse(http.StatusConflict, "before_publication", "advisory %s was published on day %d", a.ID, a.PublishedDay)
	}
	since := r.since()
	a.ExploitedDay = &since
	return http.StatusOK, map[string]any{"advisory": a}, nil
}

func (r *exploitedRequest) apply(s *state) {
	a, since := s.advisories[r.advisoryID], r.since()
	a.ExploitedDay, a.flaggedOn = &since, r.Day
}

// standing returns a copy of an advisory that is not withdrawn.
func (s *state) standing(id string) (advisory, *refusal) {
	a := *s.advisories[id]
	if a.WithdrawnDay != nil {
		return a, refuse(http.StatusConflict, "withdrawn", "advisory %s was withdrawn on day %d", id, *a.WithdrawnDay)
	}
	return a, nil
}

// --- POST /advisories/{advisory_id}/amendments

type amendmentRequest struct {
	advisoryID string
	Day        int64 `json:"day"`
	// Ranges is as it was sent: only the advisory says in which ecosystem.
	Ranges   []rangeText `json:"ranges,omitempty"`
	Severity *int64      `json:"severity,omitempty"`

	ranges []versionRange // Ranges, once it is resolved
}

type rangeText struct {
	Introduced *string `json:"introduced"`
	Fixed      *string `json:"fixed"`
}

func parseAmendment(o *object, id string) request {
	r := &amendmentRequest{advisoryID: id, Day: o.day()}
	if o.has("ranges") {
		o.objects("ranges", func(item *object) {
			r.Ranges = append(r.Ranges, rangeText{item.optionalText("introduced"), item.optionalText("fixed")})
		})
		o.checkRanges(len(r.Ranges))
	}
	if o.has("severity") {
		severity := o.severity()
		r.Severity = &severity
	}
	if !o.has("ranges") && !o.has("severity") {
		o.fail("an amendment names ranges, severity or both")
	}
	return r
}

// optionalText reads a string or null.
func (o *object) optionalText(name string) *string {
	v := o.take(name)
	if v == nil {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		o.fail("%s is not valid", name)
	}
	return &s
}

func (r *amendmentRequest) resolve(s *state) error {
	ecosystem := s.advisories[r.advisoryID].Ecosystem
	for i, text := range r.Ranges {
		// Read once more as the body of an advisory is, now with its ecosystem.
		item := &object{fields: map[string]any{"introduced": nil, "fixed": nil}}
		if text.Introduced != nil {
			item.fields["introduced"] = *text.Introduced
		}
		if text.Fixed != nil {
			item.fields["fixed"] = *text.Fixed
		}
		r.ranges = append(r.ranges, item.versionRange(ecosystem))
		if err := item.done(); err != nil {
			return fmt.Errorf("ranges[%d]: %w", i, err)
		}
	}
	return nil
}

func (r *amendmentRequest) day() int64 { return r.Day }

func (r *amendmentRequest) prepare(s *state, _ string) (int, any, *refusal) {
	a, failed := s.standing(r.advisoryID)
	if failed != nil {
		return 0, nil, failed
	}
	a.amend(r.ranges, r.Severity, r.Day)
	return http.StatusOK, map[string]any{"advisory": a}, nil
}

func (r *amendmentRequest) apply(s *state) {
	s.amend(s.advisories[r.advisoryID], r.ranges, r.Severity, r.Day)
}

// --- POST /advisories/{advisory_id}/withdrawal

type withdrawalRequest struct {
	advisoryID string
	Day        int64 `json:"day"`
}

func parseWithdrawal(o *object, id string) request { return &withdrawalRequest{id, o.day()} }

func (r *withdrawalRequest) day() int64 { return r.Day }

func (r *withdrawalRequest) prepare(s *state, _ string) (int, any, *refusal) {
	a, failed := s.standing(r.advisoryID)
	if failed != nil {
		return 0, nil, failed
	}
	a.WithdrawnDay = &r.Day
	return http.StatusOK, map[string]any{"advisory": a}, nil
}

func (r *withdrawalRequest) apply(s *state) { s.withdraw(s.advisories[r.advisoryID], r.Day) }

// --- POST /acceptances

type acceptanceRequest struct {
	DeploymentID string `json:"deployment_id"`
	AdvisoryID   string `json:"advisory_id"`
	Until        int64  `json:"until"`
	Day          int64  `json:"day"`
}

func parseAcceptance(o *object) request {
	r := &acceptanceRequest{o.id("deployment_id"), o.id("advisory_id"), o.integer("until", 0, maxDay), o.day()}
	if r.Until < r.Day {
		o.fail("until must not be before day")
	}
	return r
}

func (r *acceptanceRequest) day() int64 { return r.Day }

func (r *acceptanceRequest) prepare(s *state, caller string) (int, any, *refusal) {
	d, failed := s.visibleDeployment(caller, r.DeploymentID)
	if failed != nil {
		return 0, nil, failed
	}
	if a := s.advisories[r.AdvisoryID]; a == nil || d.exposedTo(a) == nil || !d.exposedTo(a).open() {
		return 0, nil, refuse(http.StatusConflict, "not_exposed", "%s has no open exposure to %s", d.ID, r.AdvisoryID)
	}
	return http.StatusCreated, map[string]any{"acceptance": struct {
		DeploymentID string `json:"deployment_id"`
		AdvisoryID   string `json:"advisory_id"`
		From         int64  `json:"from"`
		Until        int64  `json:"until"`
	}{r.DeploymentID, r.AdvisoryID, r.Day, r.Until}}, nil
}

func (r *acceptanceRequest) apply(s *state) {
	s.deployments[r.DeploymentID].exposedTo(s.advisories[r.AdvisoryID]).accept(r.Day, r.Until)
}

// --- POST /deployments/{deployment_id}/scans

type scanRequest struct {
	deploymentID string
	Day          int64     `json:"day"`
	Packages     []scanned `json:"packages"` // in the order of the body
}

type scanned struct {
	packageRef
	Version version `json:"version"`
}

func parseScan(o *object, id string) request {
	r := &scanRequest{deploymentID: id, Day: o.day(), Packages: []scanned{}}
	seen := map[packageID]bool{}
	o.objects("packages", func(item *object) {
		p := item.packageRef()
		if seen[p.id()] {
			item.fail("%s %s is listed twice", p.id().Ecosystem, p.Name)
		}
		seen[p.id()] = true
		r.Packages = append(r.Packages, scanned{p, item.version("version", p.id().Ecosystem)})
	})
	return r
}

// sorted is what the deployment runs, as its record lists it.
func (r *scanRequest) sorted() []installed {
	packages := make([]installed, len(r.Packages))
	for i, p := range r.Packages {
		packages[i] = installed{p.id(), p.Version}
	}
	slices.SortFunc(packages, func(a, b installed) int { return comparePackages(a.packageID, b.packageID) })
	return packages
}

func (r *scanRequest) day() int64 { return r.Day }

func (r *scanRequest) prepare(s *state, _ string) (int, any, *refusal) {
	for _, p := range r.Packages {
		if s.released(p.id(), p.Version) == nil {
			return 0, nil, refuse(http.StatusConflict, "unknown_release", "%s %s has not been released", p.Name, p.Version)
		}
	}
	// The answer shows the deployment as it is now, whatever the scan's day.
	record := s.deployments[r.deploymentID].record(forever)
	if record.LastScanDay == nil || *record.LastScanDay <= r.Day {
		record.Packages, record.LastScanDay = r.sorted(), &r.Day
	}
	return http.StatusOK, map[string]any{"deployment": record}, nil
}

func (r *scanRequest) apply(s *state) { s.scan(s.deployments[r.deploymentID], r.sorted(), r.Day) }

// --- POST /deployments/{deployment_id}/changes

type changeRequest struct {
	deploymentID string
	Day          int64   `json:"day"`
	Criticality  *int64  `json:"criticality,omitempty"`
	Windows      []int64 `json:"windows,omitempty"`
}

func parseChange(o *object, id string) request {
	r := &changeRequest{deploymentID: id, Day: o.day()}
	if o.has("criticality") {
		c := o.criticality()
		r.Criticality = &c
	}
	if o.has("windows") {
		r.Windows = o.windows()
	}
	if !o.has("criticality") && !o.has("windows") {
		o.fail("a change names criticality, windows or both")
	}
	return r
}

func (r *changeRequest) day() int64 { return r.Day }

// changed is the settings after the change.
func (r *changeRequest) changed(now settings) settings {
	if r.Criticality != nil {
		now.Criticality = *r.Criticality
	}
	if r.Windows != nil {
		now.Windows = r.Windows
	}
	return now
}

func (r *changeRequest) prepare(s *state, _ string) (int, any, *refusal) {
	record := s.deployments[r.deploymentID].record(forever)
	record.settings = r.changed(record.settings)
	return http.StatusOK, map[string]any{"deployment": record}, nil
}

func (r *changeRequest) apply(s *state) {
	d := s.deployments[r.deploymentID]
	d.change(r.changed(d.settings), r.Day)
}

// --- POST /freezes

type freezeRequest struct {
	DeploymentID string `json:"deployment_id"`
	From         int64  `json:"from"`
	Until        int64  `json:"until"`
	Day          int64  `json:"day"`
}

func parseFreeze(o *object) request {
	r := &freezeRequest{o.id("deployment_id"), o.integer("from", 0, maxDay), o.integer("until", 0, maxDay), o.day()}
	if r.From < r.Day || r.Until < r.From {
		o.fail("a freeze runs from a day that is not before day, until one that is not before from")
	}
	return r
}

func (r *freezeRequest) day() int64 { return r.Day }

func (r *freezeRequest) prepare(s *state, caller string) (int, any, *refusal) {
	if _, failed := s.visibleDeployment(caller, r.DeploymentID); failed != nil {
		return 0, nil, failed
	}
	return http.StatusCreated, map[string]any{"freeze": r}, nil
}

func (r *freezeRequest) apply(s *state) {
	d := s.deployments[r.DeploymentID]
	d.freezes = append(d.freezes, freeze{r.From, r.Until})
}

// --- POST /tokens

type tokenRequest struct {
	Role   string `json:"role,omitempty"`
	TeamID string `json:"team_id,omitempty"`
	Token  string `json:"token"`
	Day    int64  `json:"day"`
}

func parseToken(o *object) request {
	r := &tokenRequest{Token: o.text("token", nonEmpty), Day: o.day()}
	if o.has("role") == o.has("team_id") {
		o.fail("the body names exactly one of role and team_id")
	} else if o.has("role") {
		r.Role = o.text("role", func(s string) bool { return s == feed || s == scanner })
	} else {
		r.TeamID = o.id("team_id")
	}
	return r
}

func (r *tokenRequest) caller() string {
	if r.Role != "" {
		return r.Role
	}
	return teamCaller(r.TeamID)
}

func (r *tokenRequest) day() int64 { return r.Day }

func (r *tokenRequest) prepare(s *state, _ string) (int, any, *refusal) {
	if _, known := s.tokenOf[r.caller()]; !known {
		return 0, nil, refuse(http.StatusNotFound, "not_found", "there is no team %s", r.TeamID)
	}
	if s.taken[r.Token] {
		return 0, nil, refuse(http.StatusConflict, "token_taken", "the token is or was in use")
	}
	return http.StatusOK, map[string]any{"token": struct {
		Role   string `json:"role,omitempty"`
		TeamID string `json:"team_id,omitempty"`
		Day    int64  `json:"day"`
	}{r.Role, r.TeamID, r.Day}}, nil
}

func (r *tokenRequest) apply(s *state) { s.giveToken(r.caller(), r.Token) }

// --- POST /plans

type planRequest struct {
	Day   int64 `json:"day"`
	Slots int64 `json:"slots"`

	upgrades []upgrade // the answer, from prepare or recall
}

func parsePlan(o *object) request {
	return &planRequest{Day: o.day(), Slots: o.integer("slots", 0, 1000)}
}

func (r *planRequest) day() int64 { return r.Day }

func (r *planRequest) prepare(s *state, _ string) (int, any, *refusal) {
	if _, planned := s.planned[r.Day]; planned {
		return 0, nil, refuse(http.StatusConflict, "already_planned", "day %d already has a plan", r.Day)
	}
	r.upgrades = plan(s, r.Day, int(r.Slots))
	return http.StatusCreated, map[string]any{"plan": struct {
		Day      int64     `json:"day"`
		Slots    int64     `json:"slots"`
		Upgrades []upgrade `json:"upgrades"`
	}{r.Day, r.Slots, r.upgrades}}, nil
}

// apply only notes what was planned: a plan changes nothing a deployment runs.
func (r *planRequest) apply(s *state) {
	s.planned[r.Day] = r.Slots
	s.remember(madePlan{r.Day, r.upgrades})
}

// --- POST /_test/reset

type resetRequest struct {
	Teams        []resetTeam       `json:"teams"`
	Deployments  []resetDeployment `json:"deployments"`
	FeedToken    string            `json:"feed_token"`
	ScannerToken string            `json:"scanner_token"`
	OpsToken     string            `json:"ops_token"`
}

type resetTeam struct {
	TeamID string `json:"team_id"`
	Token  string `json:"token"`
}

type resetDeployment struct {
	DeploymentID string  `json:"deployment_id"`
	TeamID       string  `json:"team_id"`
	Criticality  int64   `json:"criticality"`
	Windows      []int64 `json:"windows"`
}

func parseReset(raw []byte) (*resetRequest, error) {
	o := parseObject(raw)
	r := &resetRequest{Teams: []resetTeam{}, Deployments: []resetDeployment{}}
	tokens, teams, deployments := map[string]bool{}, map[string]bool{}, map[string]bool{}
	unique := func(o *object, seen map[string]bool, what, value string) string {
		if seen[value] {
			o.fail("%s is used twice", what)
		}
		seen[value] = true
		return value
	}
	token := func(o *object, name string) string {
		return unique(o, tokens, name, o.text(name, nonEmpty))
	}
	o.objects("teams", func(item *object) {
		r.Teams = append(r.Teams, resetTeam{unique(item, teams, "team_id", item.id("team_id")), token(item, "token")})
	})
	o.objects("deployments", func(item *object) {
		d := resetDeployment{unique(item, deployments, "deployment_id", item.id("deployment_id")),
			item.id("team_id"), item.criticality(), item.windows()}
		if !teams[d.TeamID] {
			item.fail("team_id is not a listed team")
		}
		r.Deployments = append(r.Deployments, d)
	})
	r.FeedToken = token(o, "feed_token")
	r.ScannerToken = token(o, "scanner_token")
	r.OpsToken = token(o, "ops_token")
	return r, o.done()
}

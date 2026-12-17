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
	prepare(s *state) (int, any, *refusal)
	// apply makes the accepted request's change.
	apply(s *state)
}

// endpoint is one POST endpoint of §12, for the ids of one path.
type endpoint struct {
	caller string            // who may call it
	known  func(*state) bool // whether the ids in the path exist; nil without ids
	parse  func(*object) request
}

func findEndpoint(path string) (endpoint, bool) {
	part := strings.Split(strings.TrimPrefix(path, "/"), "/")
	switch len(part) {
	case 1:
		switch part[0] {
		case "releases":
			return endpoint{feed, nil, parseRelease}, true
		case "advisories":
			return endpoint{feed, nil, parseAdvisory}, true
		case "tokens":
			return endpoint{ops, nil, parseToken}, true
		case "plans":
			return endpoint{ops, nil, parsePlan}, true
		}
	case 3:
		id := part[1]
		deploymentKnown := func(s *state) bool { return s.deployments[id] != nil }
		switch part[0] + "/" + part[2] {
		case "advisories/exploited":
			return endpoint{feed, func(s *state) bool { return s.advisories[id] != nil },
				func(o *object) request { return parseExploited(o, id) }}, true
		case "deployments/scans":
			return endpoint{scanner, deploymentKnown,
				func(o *object) request { return parseScan(o, id) }}, true
		case "deployments/changes":
			return endpoint{ops, deploymentKnown,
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

func (o *object) day() int64          { return o.integer("day", 0, maxDay) }
func (o *object) packageName() string { return o.text("package", packageText.MatchString) }
func (o *object) id(name string) string {
	return o.text(name, idText.MatchString)
}

func (o *object) version(name string) version {
	s, _ := o.take(name).(string)
	v, ok := parseVersion(plain, s)
	if !ok {
		o.fail("%s is not a version", name)
	}
	return v
}

func (o *object) optionalVersion(name string) *version {
	if v, present := o.fields[name]; present && v == nil {
		o.read++
		return nil
	}
	v := o.version(name)
	return &v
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

type releaseRequest struct {
	Package string  `json:"package"`
	Version version `json:"version"`
	Day     int64   `json:"day"`
}

func parseRelease(o *object) request {
	return &releaseRequest{o.packageName(), o.version("version"), o.day()}
}

func (r *releaseRequest) day() int64 { return r.Day }

func (r *releaseRequest) prepare(s *state) (int, any, *refusal) {
	if s.released(r.Package, r.Version) {
		return 0, nil, refuse(http.StatusConflict, "already_released", "%s %s is already released", r.Package, r.Version)
	}
	return http.StatusCreated, map[string]any{"release": r}, nil
}

func (r *releaseRequest) apply(s *state) { s.addRelease(r.Package, r.Version) }

// --- POST /advisories

type advisoryRequest struct {
	AdvisoryID string         `json:"advisory_id"`
	Package    string         `json:"package"`
	Ranges     []versionRange `json:"ranges"`
	Severity   int64          `json:"severity"`
	Likelihood int64          `json:"likelihood"`
	Day        int64          `json:"day"`
}

func parseAdvisory(o *object) request {
	r := &advisoryRequest{
		AdvisoryID: o.id("advisory_id"),
		Package:    o.packageName(),
		Severity:   o.integer("severity", 0, 100),
		Likelihood: o.integer("likelihood", 0, 1000),
		Day:        o.day(),
	}
	o.objects("ranges", func(item *object) {
		one := versionRange{item.optionalVersion("introduced"), item.optionalVersion("fixed")}
		if one.Introduced != nil && one.Fixed != nil && one.Introduced.compare(*one.Fixed) >= 0 {
			item.fail("introduced must be older than fixed")
		}
		r.Ranges = append(r.Ranges, one)
	})
	if len(r.Ranges) < 1 || len(r.Ranges) > 10 {
		o.fail("ranges must hold 1 to 10 ranges")
	}
	return r
}

func (r *advisoryRequest) advisory() *advisory {
	return &advisory{ID: r.AdvisoryID, Package: r.Package, Ranges: r.Ranges,
		Severity: r.Severity, Likelihood: r.Likelihood, PublishedDay: r.Day}
}

func (r *advisoryRequest) day() int64 { return r.Day }

func (r *advisoryRequest) prepare(s *state) (int, any, *refusal) {
	if s.advisories[r.AdvisoryID] != nil {
		return 0, nil, refuse(http.StatusConflict, "already_exists", "advisory %s already exists", r.AdvisoryID)
	}
	return http.StatusCreated, map[string]any{"advisory": r.advisory()}, nil
}

func (r *advisoryRequest) apply(s *state) { s.addAdvisory(r.advisory()) }

// --- POST /advisories/{advisory_id}/exploited

type exploitedRequest struct {
	advisoryID string
	Day        int64 `json:"day"`
}

func parseExploited(o *object, id string) request { return &exploitedRequest{id, o.day()} }

func (r *exploitedRequest) day() int64 { return r.Day }

func (r *exploitedRequest) prepare(s *state) (int, any, *refusal) {
	a := *s.advisories[r.advisoryID]
	if a.ExploitedDay != nil {
		return 0, nil, refuse(http.StatusConflict, "already_exploited", "advisory %s is already flagged", a.ID)
	}
	a.ExploitedDay = &r.Day
	return http.StatusOK, map[string]any{"advisory": a}, nil
}

func (r *exploitedRequest) apply(s *state) { s.advisories[r.advisoryID].ExploitedDay = &r.Day }

// --- POST /deployments/{deployment_id}/scans

type scanRequest struct {
	deploymentID string
	Day          int64       `json:"day"`
	Packages     []installed `json:"packages"` // in the order of the body
}

func parseScan(o *object, id string) request {
	r := &scanRequest{deploymentID: id, Day: o.day(), Packages: []installed{}}
	seen := map[string]bool{}
	o.objects("packages", func(item *object) {
		p := installed{item.packageName(), item.version("version")}
		if seen[p.Package] {
			item.fail("package %s is listed twice", p.Package)
		}
		seen[p.Package] = true
		r.Packages = append(r.Packages, p)
	})
	return r
}

func (r *scanRequest) sorted() []installed {
	packages := slices.Clone(r.Packages)
	slices.SortFunc(packages, func(a, b installed) int { return strings.Compare(a.Package, b.Package) })
	return packages
}

func (r *scanRequest) day() int64 { return r.Day }

func (r *scanRequest) prepare(s *state) (int, any, *refusal) {
	for _, p := range r.Packages {
		if !s.released(p.Package, p.Version) {
			return 0, nil, refuse(http.StatusConflict, "unknown_release", "%s %s has not been released", p.Package, p.Version)
		}
	}
	d := *s.deployments[r.deploymentID]
	d.Packages, d.LastScanDay = r.sorted(), &r.Day
	return http.StatusOK, map[string]any{"deployment": d}, nil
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

func (r *changeRequest) change(d *deployment) {
	if r.Criticality != nil {
		d.Criticality = *r.Criticality
	}
	if r.Windows != nil {
		d.Windows = r.Windows
	}
}

func (r *changeRequest) prepare(s *state) (int, any, *refusal) {
	d := *s.deployments[r.deploymentID]
	r.change(&d)
	return http.StatusOK, map[string]any{"deployment": d}, nil
}

func (r *changeRequest) apply(s *state) { r.change(s.deployments[r.deploymentID]) }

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

func (r *tokenRequest) prepare(s *state) (int, any, *refusal) {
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
}

func parsePlan(o *object) request {
	return &planRequest{o.day(), o.integer("slots", 0, 1000)}
}

func (r *planRequest) day() int64 { return r.Day }

func (r *planRequest) prepare(s *state) (int, any, *refusal) {
	if _, planned := s.planned[r.Day]; planned {
		return 0, nil, refuse(http.StatusConflict, "already_planned", "day %d already has a plan", r.Day)
	}
	return http.StatusCreated, map[string]any{"plan": struct {
		Day      int64     `json:"day"`
		Slots    int64     `json:"slots"`
		Upgrades []upgrade `json:"upgrades"`
	}{r.Day, r.Slots, plan(s, r.Day, int(r.Slots))}}, nil
}

// apply only notes the day and its slots: the upgrades are in the recorded
// response, and a plan changes nothing a deployment runs.
func (r *planRequest) apply(s *state) { s.planned[r.Day] = r.Slots }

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

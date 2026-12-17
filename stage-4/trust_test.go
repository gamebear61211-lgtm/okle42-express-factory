package main

import (
	"fmt"
	"slices"
	"testing"
)

// trustFleet has deployments of two teams that run libz 1.0.0, with two newer
// releases and an advisory that the newest closes.
func trustFleet(t *testing.T) (*state, func(team string, n int) *deployment) {
	s := newState(nil)
	id := packageID{plain, "libz"}
	for n := 1; n <= 3; n++ {
		s.addRelease(id, parsed(t, plain, fmt.Sprintf("%d.0.0", n)), nil)
	}
	for _, team := range []string{"a", "b"} {
		for n := range 3 {
			d := newDeployment(fmt.Sprint(team, n), team, settings{3, []int64{0, 1, 2, 3, 4, 5, 6}})
			s.deployments[d.ID], s.order = d, append(s.order, d)
			s.scan(d, []installed{{id, parsed(t, plain, "1.0.0")}}, 0)
		}
	}
	fixed := parsed(t, plain, "2.0.0")
	s.addAdvisory(&advisory{ID: "A", packageID: id, Ranges: []versionRange{{Fixed: &fixed}}, Severity: 80, Likelihood: 100})
	return s, func(team string, n int) *deployment { return s.deployments[fmt.Sprint(team, n)] }
}

func TestTrust(t *testing.T) {
	s, at := trustFleet(t)
	id := packageID{plain, "libz"}
	planned := func(day int64, deployments ...string) {
		p := madePlan{day: day}
		for _, d := range deployments {
			p.upgrades = append(p.upgrades, upgrade{d, id, parsed(t, plain, "2.0.0")})
		}
		s.remember(p)
	}
	scan := func(d *deployment, day int64, v string) {
		s.day = max(s.day, day)
		s.accepted++
		s.scan(d, []installed{{id, parsed(t, plain, v)}}, day)
	}
	want := func(day int64, trust ...float64) {
		t.Helper()
		got := s.trust(day)
		if !slices.EqualFunc(got, trust, func(x, y float64) bool { return x-y < 1e-9 && y-x < 1e-9 }) {
			t.Fatalf("day %d: %v, want %v", day, got, trust)
		}
	}
	const u = unseenTrust
	third := (1 - idleTrust) / 3
	want(1, 1, 1, 1, 1, 1, 1)

	// One upgrade of b that does not show says nothing about the team. Two of a
	// that do not show do, whatever else it has.
	planned(1, "a0", "a1", "b0")
	want(2, idleTrust, idleTrust, idleTrust, u, 1, 1)

	// With one of the two done the team works, and only a1 is in doubt.
	scan(at("a", 0), 2, "2.0.0")
	want(2, 1, u, 1, u, 1, 1)
	// A scan of a later day that still shows the old version settles it. One of the
	// plan's own day was made before the upgrade.
	scan(at("a", 1), 2, "1.0.0")
	scan(at("b", 0), 1, "1.0.0")
	want(2, 1, 1, 1, u, 1, 1)
	// Something newer than planned shows it too, even if a late scan tells.
	scan(at("b", 0), 1, "3.0.0")
	want(2, 1, 1, 1, 1, 1, 1)

	// The doubt about a team fades with each plan that has nothing for it.
	planned(3, "a1", "a2")
	want(4, idleTrust, idleTrust, idleTrust, 1, 1, 1)
	planned(4)
	want(5, idleTrust+third, idleTrust+third, idleTrust+third, 1, 1, 1)
	planned(5)
	want(6, idleTrust+2*third, idleTrust+2*third, idleTrust+2*third, 1, 1, 1)
	planned(6)
	want(7, 1, u, u, 1, 1, 1)
	// After 14 days no scan can tell any more.
	want(17, 1, u, u, 1, 1, 1)
	want(18, 1, 1, 1, 1, 1, 1)
	planned(40)
	if len(s.made) != idlePlans {
		t.Errorf("%d plans are kept", len(s.made))
	}
}

// With one slot for two equal deployments, it goes to the one without doubt, and
// with slots for both rule 4 still gives them both one.
func TestDoubtGoesLast(t *testing.T) {
	s, _ := trustFleet(t)
	id := packageID{plain, "libz"}
	first := plan(s, 1, 1)
	if len(first) != 1 {
		t.Fatal(first)
	}
	s.planned[1] = 1
	s.remember(madePlan{1, first})
	if second := plan(s, 2, 1); len(second) != 1 || second[0].DeploymentID == first[0].DeploymentID {
		t.Errorf("%v after %v", second, first)
	}
	s.remember(madePlan{1, []upgrade{{"a0", id, parsed(t, plain, "3.0.0")}, {"a1", id, parsed(t, plain, "3.0.0")}}})
	if all := plan(s, 2, 10); len(all) != 6 {
		t.Errorf("%d of 6 upgrades with slots to spare", len(all))
	}
}

// An accepted exposure weighs nothing until the day after its acceptance ends.
func TestAcceptedWeighsLater(t *testing.T) {
	s, at := trustFleet(t)
	a, d := s.advisories["A"], at("a", 0)
	o := newOutlook(s, packageID{plain, "libz"}, 2)
	weight := func(k int) float64 { return o.weight(0, k, o.phases(d, fixDays(d, 2, 1))) }
	full, later := weight(0), weight(4)
	if full <= later || later <= 0 {
		t.Fatal(full, later)
	}
	d.exposedTo(a).accept(1, 5) // over on day 6, which is day 4 from day 2 on
	if got := weight(0); got != later {
		t.Errorf("%v, want %v", got, later)
	}
	if got := weight(5); got <= 0 || got >= later {
		t.Errorf("%v after it is over", got)
	}
	d.exposedTo(a).accept(1, 2+horizon)
	if got := weight(0); got != 0 {
		t.Errorf("%v, want 0", got)
	}
}

// What the planner remembers of its plans comes back with a restart and an import,
// also from the documents of earlier stages.
func TestPlansAreRemembered(t *testing.T) {
	s := libzFleet(t)
	s.advise("A", 80, 0, below("1.1.0"))
	s.advise("B", 80, 0, below("1.1.0"))
	for _, d := range []string{"d1", "d3"} {
		s.scan(d, 0, libz("1.0.0"))
	}
	s.want(s.post("/plans", "O", `{"day":0,"slots":5}`), 201, "")
	want := fmt.Sprint(s.v.state.made, s.v.state.trust(1))
	if trust := s.v.state.trust(1); !slices.Equal(trust, []float64{idleTrust, 1, idleTrust}) {
		t.Fatal(trust)
	}
	s.restart()
	if got := fmt.Sprint(s.v.state.made, s.v.state.trust(1)); got != want {
		t.Errorf("%s after a restart, want %s", got, want)
	}
	other := start(t)
	other.want(other.do("POST", "/_test/import", "", "", s.get("/_test/export", "").raw), 204, "")
	if got := fmt.Sprint(other.v.state.made, other.v.state.trust(1)); got != want {
		t.Errorf("%s after an import, want %s", got, want)
	}
	for _, name := range []string{"stage-1-export.json", "stage-2-export.json", "stage-3-export.json"} {
		other.want(other.do("POST", "/_test/import", "", "", string(testdata(t, name))), 204, "")
		upgrades := 0
		for _, p := range other.v.state.made {
			upgrades += len(p.upgrades)
		}
		other.v.state.trust(other.v.state.day)
		if upgrades == 0 {
			t.Errorf("%s: no plan of it is remembered", name)
		}
	}
}

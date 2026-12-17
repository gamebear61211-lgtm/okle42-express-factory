package main

import (
	"fmt"
	"math/rand/v2"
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
		var upgrades []upgrade
		for _, d := range deployments {
			upgrades = append(upgrades, upgrade{d, id, parsed(t, plain, "2.0.0")})
		}
		s.remember(day, upgrades)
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
	s.remember(1, first)
	if second := plan(s, 2, 1); len(second) != 1 || second[0].DeploymentID == first[0].DeploymentID {
		t.Errorf("%v after %v", second, first)
	}
	s.remember(1, []upgrade{{"a0", id, parsed(t, plain, "3.0.0")}, {"a1", id, parsed(t, plain, "3.0.0")}})
	if all := plan(s, 2, 10); len(all) != 6 {
		t.Errorf("%d of 6 upgrades with slots to spare", len(all))
	}
}

// An accepted exposure weighs nothing until the day after its acceptance ends.
func TestAcceptedWeighsLater(t *testing.T) {
	s, at := trustFleet(t)
	a, d := s.advisories["A"], at("a", 0)
	o := newOutlook(s, packageID{plain, "libz"}, 2)
	weight := func(k int) float64 { return o.weight(0, k, o.phases(d)) }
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
	remembered := func(s *state) string {
		var out []string
		for _, made := range s.made {
			for _, p := range made.parts {
				for _, u := range p.upgrades {
					out = append(out, fmt.Sprint(made.day, *u))
				}
			}
		}
		return fmt.Sprint(out, s.trust(1))
	}
	want := remembered(s.v.state)
	if trust := s.v.state.trust(1); !slices.Equal(trust, []float64{idleTrust, 1, idleTrust}) {
		t.Fatal(trust)
	}
	s.restart()
	if got := remembered(s.v.state); got != want {
		t.Errorf("%s after a restart, want %s", got, want)
	}
	other := start(t)
	other.want(other.do("POST", "/_test/import", "", "", s.get("/_test/export", "").raw), 204, "")
	if got := remembered(other.v.state); got != want {
		t.Errorf("%s after an import, want %s", got, want)
	}
	for _, name := range []string{"stage-1-export.json", "stage-2-export.json", "stage-3-export.json"} {
		other.want(other.do("POST", "/_test/import", "", "", string(testdata(t, name))), 204, "")
		upgrades := 0
		for _, p := range other.v.state.made {
			upgrades += len(p.parts)
		}
		other.v.state.trust(other.v.state.day)
		if upgrades == 0 {
			t.Errorf("%s: no plan of it is remembered", name)
		}
	}
}

// plainTrust is trust straight from its two rules, going through every upgrade.
func plainTrust(s *state, plans []plannedDay, day int64) []float64 {
	shows := func(u upgrade) bool {
		v, runs := s.deployments[u.DeploymentID].runs(u.packageID)
		return runs && v.compare(u.Version) >= 0
	}
	trust := make([]float64, len(s.order))
	for i, d := range s.order {
		trust[i] = 1
		for _, p := range plans {
			for _, u := range p.upgrades {
				if u.DeploymentID == d.ID && p.day >= day-maxLag && *d.LastScanDay <= p.day && !shows(u) {
					trust[i] = unseenTrust
				}
			}
		}
		for back := 1; back <= min(idlePlans, len(plans)); back++ {
			asked, done := 0, 0
			for _, u := range plans[len(plans)-back].upgrades {
				if s.deployments[u.DeploymentID].TeamID == d.TeamID {
					asked++
					if shows(u) {
						done++
					}
				}
			}
			if done > 0 {
				break
			}
			if asked >= teamUpgrades {
				trust[i] = idleTrust + (1-idleTrust)*float64(back-1)/idlePlans
				break
			}
		}
	}
	return trust
}

type plannedDay struct {
	day      int64
	upgrades []upgrade
}

func TestTrustFollowsItsRules(t *testing.T) {
	doubts := map[float64]int{}
	for seed := range uint64(300) {
		rng := rand.New(rand.NewPCG(seed, 21))
		s := newState(nil)
		ids := []packageID{{plain, "p"}, {heron, "q"}}
		at := func(id packageID, n int) version { return parsed(t, id.Ecosystem, fmt.Sprintf("%d.0.0", n)) }
		for _, id := range ids {
			for n := range 12 {
				s.addRelease(id, at(id, n), nil)
			}
		}
		scan := func(d *deployment, day int64, low int) {
			s.day = max(s.day, day)
			s.accepted++
			var list []installed
			for _, id := range ids {
				if v, runs := d.runs(id); runs && rng.IntN(3) == 0 {
					list = append(list, installed{id, v})
				} else if rng.IntN(8) > 0 {
					list = append(list, installed{id, at(id, min(11, low+rng.IntN(3)))})
				}
			}
			slices.SortFunc(list, func(a, b installed) int { return comparePackages(a.packageID, b.packageID) })
			s.scan(d, list, day)
		}
		for n := range 8 {
			d := newDeployment(fmt.Sprint("d", n), fmt.Sprint("t", n%3), settings{1, []int64{0}})
			s.deployments[d.ID], s.order = d, append(s.order, d)
			scan(d, 0, 0)
		}
		var plans []plannedDay
		for day := int64(1); day < 30; day++ {
			s.day = day
			for _, d := range s.order {
				if rng.IntN(5) == 0 {
					scan(d, max(0, day-int64(rng.IntN(2)*rng.IntN(14))), int(day)/4)
				}
			}
			got, want := s.trust(day), plainTrust(s, plans, day)
			if !slices.Equal(got, want) {
				t.Fatalf("seed %d, day %d: %v, want %v", seed, day, got, want)
			}
			for _, x := range got {
				doubts[x]++
			}
			if rng.IntN(5) == 0 {
				continue // no plan on this day
			}
			var upgrades []upgrade
			for _, d := range s.order {
				for _, p := range d.Packages {
					if v := at(p.packageID, min(11, int(day)/4+1+rng.IntN(2))); rng.IntN(3) == 0 && p.Version.compare(v) < 0 {
						upgrades = append(upgrades, upgrade{d.ID, p.packageID, v})
					}
				}
			}
			rng.Shuffle(len(upgrades), func(i, j int) { upgrades[i], upgrades[j] = upgrades[j], upgrades[i] })
			s.remember(day, upgrades)
			plans = append(plans, plannedDay{day, upgrades})
		}
	}
	if len(doubts) != idlePlans+2 {
		t.Errorf("only %v came up", doubts)
	}
}

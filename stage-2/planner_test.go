package main

import (
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
)

func (s *service) plan(day, slots int, upgrades string) {
	s.t.Helper()
	s.want(s.post("/plans", "O", fmt.Sprintf(`{"day":%d,"slots":%d}`, day, slots)), 201,
		fmt.Sprintf(`{"plan":{"day":%d,"slots":%d,"upgrades":%s}}`, day, slots, upgrades))
}

func TestPlanEdges(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0")
	s.scan("d1", 0, libz("1.0.0"))
	s.scan("d3", 0, libz("1.2.0"))
	s.advise("OPEN", 99, 0, `[{"introduced":null,"fixed":null}]`) // no version closes it
	s.plan(0, 9, `[]`)
	s.advise("A", 50, 1, z12)
	s.plan(1, 9, `[]`) // outside d1's windows
	s.plan(7, 0, `[]`)
	s.want(s.post("/plans", "O", `{"day":7,"slots":1}`), 409, "already_planned")
	s.plan(14, 9, `[{"deployment_id":"d1","package":"libz","version":"1.2.0"}]`)
	s.want(s.get("/deployments/d1", "O"), 200, "")
	if got := s.exposures("?deployment_id=d1"); got != "d1/A@1 d1/OPEN@0" {
		t.Errorf("a plan changed what runs: %s", got)
	}
	s.want(s.post("/deployments/d1/changes", "O", `{"day":15,"windows":[1]}`), 200, "")
	s.plan(15, 9, `[{"deployment_id":"d1","package":"libz","version":"1.2.0"}]`)
}

func TestNoVersionClosesEverything(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0")
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("A", 50, 0, `[{"introduced":"1.0.0","fixed":"1.1.0"},{"introduced":"1.2.0","fixed":null}]`)
	s.advise("B", 40, 0, `[{"introduced":"1.0.0","fixed":"1.2.0"}]`)
	s.plan(0, 9, `[{"deployment_id":"d3","package":"libz","version":"1.1.0"}]`)
}

// randomState makes a small fleet with awkward advisories: several ranges, gaps
// between them, open ends, and newer releases worse than older ones.
func randomState(rng *rand.Rand) *state {
	s := newState(nil)
	random := func() version {
		v, _ := parseVersion(plain, fmt.Sprintf("0.%d.%d", rng.IntN(3), rng.IntN(4)))
		return v
	}
	names := []string{"a", "b", "c"}
	for _, name := range names {
		for range 6 {
			if v := random(); !s.released(name, v) {
				s.addRelease(name, v)
			}
		}
	}
	for i := range 8 {
		d := &deployment{ID: fmt.Sprintf("d%d", i), Criticality: int64(1 + rng.IntN(5)), Windows: []int64{int64(rng.IntN(2)), 2}}
		s.deployments[d.ID], s.order = d, append(s.order, d)
		var packages []installed
		for _, name := range names {
			if rng.IntN(4) > 0 {
				packages = append(packages, installed{name, s.releases[name][rng.IntN(len(s.releases[name]))]})
			}
		}
		s.scan(d, packages, 0)
	}
	for i := range 12 {
		a := &advisory{ID: fmt.Sprintf("A%d", i), Package: names[rng.IntN(3)], Severity: int64(rng.IntN(101))}
		for range 1 + rng.IntN(2) {
			var r versionRange
			if v := random(); rng.IntN(3) > 0 {
				r.Introduced = &v
			}
			if v := random(); rng.IntN(3) > 0 && (r.Introduced == nil || r.Introduced.compare(v) < 0) {
				r.Fixed = &v
			}
			a.Ranges = append(a.Ranges, r)
		}
		s.addAdvisory(a)
	}
	return s
}

// Rules 3 and 4 of §1, checked from their text on random fleets.
func TestPlansKeepTheRules(t *testing.T) {
	short, worse := 0, 0 // plans with slots to spare, and upgrades that open something heavier
	for seed := range uint64(2000) {
		rng := rand.New(rand.NewPCG(seed, 1))
		s := randomState(rng)
		day, slots := int64(rng.IntN(4)), rng.IntN(30)
		upgrades := plan(s, day, slots)
		if len(upgrades) > slots {
			t.Fatalf("seed %d: %d upgrades in %d slots", seed, len(upgrades), slots)
		}
		used := map[string]bool{}
		for _, u := range upgrades {
			d := s.deployments[u.DeploymentID]
			running, runs := d.runs(u.Package)
			if !d.windowed(day) || !runs || u.Version.compare(running) <= 0 || !s.released(u.Package, u.Version) || used[d.ID+u.Package] {
				t.Fatalf("seed %d: %+v is not allowed", seed, u)
			}
			used[d.ID+u.Package] = true
		}
		if len(upgrades) == slots {
			continue
		}
		short++
		for _, u := range upgrades {
			d, before, after := s.deployments[u.DeploymentID], int64(0), int64(0)
			running, _ := d.runs(u.Package)
			for _, a := range s.byPackage[u.Package] {
				if a.covers(running) {
					before += a.Severity
				}
				if a.covers(u.Version) {
					after += a.Severity
				}
			}
			if after > before {
				worse++
			}
		}
		for _, d := range s.order {
			for _, e := range d.open {
				for _, v := range s.releases[e.advisory.Package] {
					if d.windowed(day) && !used[d.ID+e.advisory.Package] && v.compare(e.version) > 0 && !e.advisory.covers(v) {
						t.Fatalf("seed %d: %s %s to %s would close %s", seed, d.ID, e.advisory.Package, v, e.advisory.ID)
					}
				}
			}
		}
	}
	if short < 100 || worse < 10 {
		t.Errorf("the fleets are too easy: %d plans with slots to spare, %d upgrades for the worse", short, worse)
	}
}

func TestSameQuestionSamePlan(t *testing.T) {
	for seed := range uint64(50) {
		var first string
		for range 5 {
			rng := rand.New(rand.NewPCG(seed, 2))
			got := fmt.Sprint(plan(randomState(rng), 2, 5))
			if first == "" {
				first = got
			}
			if got != first {
				t.Fatalf("seed %d: %s, then %s", seed, first, got)
			}
		}
	}
}

func TestExpectedFactor(t *testing.T) {
	flagged := int64(3)
	near := func(got, want float64) {
		t.Helper()
		if math.Abs(got-want) > 1e-9 {
			t.Errorf("%v, want %v", got, want)
		}
	}
	near(expectedFactor(&advisory{ExploitedDay: &flagged}, 5, 0), 10)
	near(expectedFactor(&advisory{Likelihood: 0}, 5, 20), 1)
	certain := &advisory{Likelihood: 1000, PublishedDay: 5}
	near(expectedFactor(certain, 5, 0), 1)
	near(expectedFactor(certain, 5, 10), 1+9*(1-math.Exp(-1)))
	even := &advisory{Likelihood: 500}
	if expectedFactor(even, 0, 10) <= expectedFactor(even, 20, 10) {
		t.Error("an advisory that stays unexploited must become less of a threat")
	}
}

func TestThreatFromALateDay(t *testing.T) {
	var x threat
	for k := range horizon {
		x.before[k+1] = x.before[k] + 1
	}
	for _, c := range []struct {
		k, late int
		want    float64
	}{{0, horizon, horizon}, {0, 0, 5 * horizon}, {0, horizon - 2, horizon + 8}, {horizon - 3, horizon - 2, 3 + 8}, {horizon - 1, 0, 5}} {
		if got := x.from(c.k, c.late); got != c.want {
			t.Errorf("from %d, late %d: %v, want %v", c.k, c.late, got, c.want)
		}
	}
	for _, c := range []struct{ fixBy, day, want int64 }{{10, 11, 0}, {10, 10, 1}, {10, 9, 2}, {500, 0, horizon}, {0, 500, 0}} {
		if got := lateFrom(c.fixBy, c.day); got != int(c.want) {
			t.Errorf("fix by %d on day %d: %d, want %d", c.fixBy, c.day, got, c.want)
		}
	}
}

func TestTarget(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0")
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("OLD", 60, 0, `[{"introduced":null,"fixed":"1.1.0"}]`)
	s.plan(0, 1, `[{"deployment_id":"d3","package":"libz","version":"1.4.0"}]`) // all alike: the newest
	s.advise("NEW", 10, 1, `[{"introduced":"1.3.0","fixed":null}]`)
	s.plan(1, 1, `[{"deployment_id":"d3","package":"libz","version":"1.2.0"}]`) // short of the newer advisory
	s.advise("ALL", 100, 2, `[{"introduced":null,"fixed":"1.3.0"}]`)
	s.plan(2, 1, `[{"deployment_id":"d3","package":"libz","version":"1.4.0"}]`) // the lesser evil
}

func TestUpgradeForTheWorseOnlyFillsSlots(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0")
	s.scan("d2", 0, libz("1.0.0"))
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("A", 10, 0, `[{"introduced":null,"fixed":"1.1.0"}]`)
	s.advise("WORSE", 90, 0, `[{"introduced":"1.1.0","fixed":null}]`)
	s.release("libq", 0, "1.0.0", "1.1.0")
	s.want(s.post("/advisories", "F", `{"advisory_id":"Q","package":"libq","ranges":[{"introduced":null,"fixed":"1.1.0"}],"severity":1,"likelihood":0,"day":0}`), 201, "")
	s.scan("d3", 0, `[{"package":"libq","version":"1.0.0"},{"package":"libz","version":"1.0.0"}]`)
	const gain = `{"deployment_id":"d3","package":"libq","version":"1.1.0"}`
	s.plan(0, 1, `[`+gain+`]`)
	s.plan(7, 9, `[`+gain+`,{"deployment_id":"d2","package":"libz","version":"1.1.0"},{"deployment_id":"d3","package":"libz","version":"1.1.0"}]`)
}

// Two deployments gain the same, but only one can also be upgraded tomorrow.
func TestRareWindowGoesFirst(t *testing.T) {
	s := start(t)
	s.want(s.post("/deployments/d3/changes", "O", `{"day":0,"criticality":3}`), 200, "")
	s.release("libz", 0, "1.0.0", "1.2.0")
	s.scan("d1", 0, libz("1.0.0"))
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("A", 50, 0, z12)
	s.plan(0, 1, `[{"deployment_id":"d1","package":"libz","version":"1.2.0"}]`)
}

// Two jobs gain the same, but one will need a slot again for the fix its other
// advisory names.
func TestAwaitedFixWaits(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.2.0")
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("A", 50, 0, z12)
	s.advise("OPEN", 50, 0, `[{"introduced":null,"fixed":null}]`)
	loss := func(price float64) float64 {
		t.Helper()
		jobs := findJobs(s.v.state, map[string]*outlook{"libz": newOutlook(s.v.state, "libz", 0)}, 0)
		if len(jobs) != 1 {
			t.Fatalf("%d jobs, want 1", len(jobs))
		}
		prices := make([]float64, horizon)
		for k := range prices {
			prices[k] = price
		}
		return jobs[0].lossByWaiting(prices)
	}
	free, scarce := loss(0), loss(1000)
	s.advise("SOON", 50, 0, `[{"introduced":null,"fixed":"1.2.1"}]`)
	if got := loss(0); math.Abs(got-free) > 1e-6 {
		t.Errorf("with free slots a second upgrade costs nothing: loss %v, want %v", got, free)
	}
	if got := loss(1000); math.Abs(got-(scarce-1000)) > 1e-6 {
		t.Errorf("waiting saves the price of a slot: loss %v, want %v", got, scarce-1000)
	}
}

func TestFutureSlots(t *testing.T) {
	s := newState(nil)
	s.planned = map[int64]int64{6: 10, 8: 100, 9: 200, 13: 21}
	got := futureSlots(s, 14, 50)
	// Days 15, 16 and 20 go by the week before, every other weekday by today.
	for k, want := range map[int]int{0: 50, 1: 70, 2: 140, 3: 35, 6: 15, 7: 35, 8: 70, 9: 140, 27: 15} {
		if got[k] != want {
			t.Errorf("day %d: %d slots, want %d", k, got[k], want)
		}
	}
}

func TestDayPricesFitTheSlots(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 1))
	var jobs []job
	for range 400 {
		var j job
		first, rate := rng.IntN(7), 1+rng.Float64()*100
		for k := first; k < horizon; k += 7 {
			j.days = append(j.days, k)
			j.gain[k] = rate * float64(horizon-k)
		}
		jobs = append(jobs, j)
	}
	capacity := make([]int, horizon)
	for k := range capacity {
		capacity[k] = 10
	}
	price := dayPrices(jobs, capacity)
	demand := make([]int, horizon)
	for _, j := range jobs {
		best, day := 0.0, -1
		for _, k := range j.days {
			if net := j.gain[k] - price[k]; net > best {
				best, day = net, k
			}
		}
		if day >= 0 {
			demand[day]++
		}
	}
	for k, n := range demand {
		if n > 15 { // the search stops near the answer, not on it
			t.Errorf("day %d: %d jobs want 10 slots", k, n)
		}
		if k >= 7 && price[k] > price[k-7] {
			t.Errorf("a slot on day %d costs more than a week before", k)
		}
	}
	if price[0] == 0 {
		t.Error("400 jobs for 280 slots must give a price")
	}
	for k, p := range dayPrices(jobs[:5], capacity) {
		if p != 0 {
			t.Errorf("day %d costs %v with slots for all", k, p)
		}
	}
}

func TestNthLargest(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 3))
	for range 2000 {
		list := make([]float64, 1+rng.IntN(40))
		for i := range list {
			list[i] = float64(rng.IntN(20))
		}
		sorted := slices.Clone(list)
		slices.Sort(sorted)
		n := rng.IntN(len(list))
		if got, want := nthLargest(list, n), sorted[len(sorted)-1-n]; got != want {
			t.Fatalf("number %d of %v: %v, want %v", n, sorted, got, want)
		}
	}
}

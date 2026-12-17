package main

import (
	"fmt"
	"math"
	"math/rand/v2"
	"runtime"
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
	s.plan(14, 9, `[{"deployment_id":"d1","ecosystem":"plain","package":"libz","version":"1.2.0"}]`)
	s.want(s.get("/deployments/d1", "O"), 200, "")
	if got := s.exposures("?deployment_id=d1"); got != "d1/A@1 d1/OPEN@0" {
		t.Errorf("a plan changed what runs: %s", got)
	}
	s.want(s.post("/deployments/d1/changes", "O", `{"day":15,"windows":[1]}`), 200, "")
	s.plan(15, 9, `[{"deployment_id":"d1","ecosystem":"plain","package":"libz","version":"1.2.0"}]`)
}

func TestNoVersionClosesEverything(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0")
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("A", 50, 0, `[{"introduced":"1.0.0","fixed":"1.1.0"},{"introduced":"1.2.0","fixed":null}]`)
	s.advise("B", 40, 0, `[{"introduced":"1.0.0","fixed":"1.2.0"}]`)
	s.plan(0, 9, `[{"deployment_id":"d3","ecosystem":"plain","package":"libz","version":"1.1.0"}]`)
}

// randomState makes a small fleet with awkward advisories: several ranges, gaps
// between them, open ends, and newer releases worse than older ones. Two of its
// three packages are called alike, some releases are yanked and some
// deployments frozen.
func randomState(t *testing.T, rng *rand.Rand) *state {
	s := newState(nil)
	ids := []packageID{{plain, "a"}, {heron, "a"}, {crane, "b"}}
	random := func(id packageID) version {
		text := fmt.Sprintf("%d.%d", rng.IntN(3), rng.IntN(4))
		if id.Ecosystem == plain {
			text += ".0"
		} else if rng.IntN(3) == 0 {
			text = map[string]string{heron: text + ".0", crane: "0:" + text + "-0"}[id.Ecosystem] // the same version
		}
		return parsed(t, id.Ecosystem, text)
	}
	for _, id := range ids {
		for range 8 {
			if v := random(id); s.released(id, v) == nil {
				s.addRelease(id, v, nil)
				s.released(id, v).yanked = rng.IntN(4) == 0
			}
		}
	}
	for i := range 8 {
		d := &deployment{ID: fmt.Sprintf("d%d", i), settings: settings{int64(1 + rng.IntN(5)), []int64{int64(rng.IntN(2)), 2}}}
		if rng.IntN(4) == 0 {
			d.freezes = []freeze{{1, 2}, {2, 3}}
		}
		s.deployments[d.ID], s.order = d, append(s.order, d)
		var packages []installed
		for _, id := range ids {
			if rng.IntN(4) > 0 {
				v := random(id)
				if s.released(id, v) != nil {
					packages = append(packages, installed{id, v})
				}
			}
		}
		slices.SortFunc(packages, func(a, b installed) int { return comparePackages(a.packageID, b.packageID) })
		s.scan(d, packages, 0)
	}
	for i := range 12 {
		id := ids[rng.IntN(3)]
		a := &advisory{ID: fmt.Sprintf("A%d", i), packageID: id, Severity: int64(rng.IntN(101)), Likelihood: int64(rng.IntN(1001))}
		for range 1 + rng.IntN(2) {
			var r versionRange
			if v := random(id); rng.IntN(3) > 0 {
				r.Introduced = &v
			}
			if v := random(id); rng.IntN(3) > 0 && (r.Introduced == nil || r.Introduced.compare(v) < 0) {
				r.Fixed = &v
			}
			a.Ranges = append(a.Ranges, r)
		}
		s.addAdvisory(a)
	}
	return s
}

// slotsOf counts slots straight from the text of the spec.
func slotsOf(upgrades []upgrade) int {
	n := 0
	for i, u := range upgrades {
		first := !slices.ContainsFunc(upgrades[:i], func(w upgrade) bool {
			return w.packageID == u.packageID && w.Version.compare(u.Version) == 0
		})
		if u.Ecosystem == plain || first {
			n++
		}
	}
	return n
}

// Rules 3 and 4, checked from their text on random fleets.
func TestPlansKeepTheRules(t *testing.T) {
	spare, sharing := 0, 0 // plans with slots to spare, and plans that share slots
	for seed := range uint64(3000) {
		rng := rand.New(rand.NewPCG(seed, 1))
		s := randomState(t, rng)
		day, slots := int64(rng.IntN(5)), rng.IntN(12)
		upgrades := plan(s, day, slots)
		taken := slotsOf(upgrades)
		if taken > slots {
			t.Fatalf("seed %d: %d slots taken of %d", seed, taken, slots)
		}
		if taken < len(upgrades) {
			sharing++
		}
		frozen := func(d *deployment) bool { return len(d.freezes) > 0 && day >= 1 && day <= 3 }
		type place struct {
			d  string
			id packageID
		}
		used := map[place]bool{}
		for _, u := range upgrades {
			d := s.deployments[u.DeploymentID]
			running, runs := d.runs(u.packageID)
			release := s.released(u.packageID, u.Version)
			if !slices.Contains(d.Windows, day) || frozen(d) || !runs || u.Version.compare(running) <= 0 || release == nil ||
				release.yanked || release.version != u.Version || used[place{d.ID, u.packageID}] {
				t.Fatalf("seed %d: %+v is not allowed", seed, u)
			}
			used[place{d.ID, u.packageID}] = true
		}
		if taken == slots {
			continue
		}
		spare++
		for _, d := range s.order {
			for _, e := range d.open {
				id := e.advisory.packageID
				running, _ := d.runs(id)
				for _, r := range s.releases[id] {
					if slices.Contains(d.Windows, day) && !frozen(d) && !used[place{d.ID, id}] && !r.yanked &&
						r.version.compare(running) > 0 && !e.advisory.covers(r.version) {
						t.Fatalf("seed %d: %s %v to %s would close %s", seed, d.ID, id, r.version, e.advisory.ID)
					}
				}
			}
		}
	}
	if spare < 300 || sharing < 300 {
		t.Errorf("the fleets are too easy: %d plans with slots to spare, %d that share", spare, sharing)
	}
}

func TestSlotCount(t *testing.T) {
	c := newSlotCount()
	for _, step := range []struct {
		ecosystem, name, version string
		joins                    bool
		taken                    int
	}{
		{heron, "libz", "2.0", false, 1},
		{heron, "libz", "2.0.0", true, 1},
		{heron, "libz", "2.1", false, 2},
		{crane, "libz", "2.0", false, 3},
		{heron, "libq", "2.0", false, 4},
		{plain, "libz", "2.0.0", false, 5},
		{plain, "libz", "2.0.0", false, 6},
		{wren, "libz", "2.0.0", false, 7},
		{wren, "libz", "2.0.0+b", true, 7},
	} {
		id, v := packageID{step.ecosystem, step.name}, parsed(t, step.ecosystem, step.version)
		if got := c.joins(id, v); got != step.joins {
			t.Errorf("%v %s joins: %v", id, v, got)
		}
		if c.add(id, v); c.taken != step.taken {
			t.Errorf("%v %s: %d slots, want %d", id, v, c.taken, step.taken)
		}
	}
}

func TestSameQuestionSamePlan(t *testing.T) {
	for seed := range uint64(100) {
		var first string
		for range 5 {
			rng := rand.New(rand.NewPCG(seed, 2))
			got := fmt.Sprint(plan(randomState(t, rng), 2, 4))
			if first == "" {
				first = got
			}
			if got != first {
				t.Fatalf("seed %d: %s, then %s", seed, first, got)
			}
		}
	}
}

func TestOutlookCovers(t *testing.T) {
	waiting := 0
	for seed := range uint64(500) {
		s := randomState(t, rand.New(rand.NewPCG(seed, 3)))
		for id, releases := range s.releases {
			newest := releases[len(releases)-1].version
			for _, x := range newOutlook(s, id, 0).threats {
				lastClear := -1
				for j, r := range releases {
					if x.covers[j] != x.advisory.covers(r.version) {
						t.Fatalf("seed %d: %s covers %v %s: %v", seed, x.advisory.ID, id, r.version, x.covers[j])
					}
					if !x.covers[j] && !r.yanked {
						lastClear = j
					}
				}
				awaits := slices.ContainsFunc(x.advisory.Ranges, func(r versionRange) bool { return r.Fixed != nil && r.contains(newest) })
				if x.lastClear != lastClear || x.awaitsFix != awaits {
					t.Fatalf("seed %d: %s: last clear %d, awaits a fix %v", seed, x.advisory.ID, x.lastClear, x.awaitsFix)
				}
				if awaits {
					waiting++
				}
			}
		}
	}
	if waiting < 100 {
		t.Errorf("only %d advisories await a fix", waiting)
	}
}

// The work is split over the processors, and the plan must not show how.
func TestSamePlanOnAnyNumberOfProcessors(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	s := newState(nil)
	ids := []packageID{}
	for i := range 40 {
		id := packageID{ecosystems[i%4], fmt.Sprintf("lib%d", i)}
		ids = append(ids, id)
		for v := range 6 {
			s.addRelease(id, parsed(t, id.Ecosystem, fmt.Sprintf("1.%d.0", v)), nil)
		}
	}
	slices.SortFunc(ids, comparePackages)
	rng := rand.New(rand.NewPCG(4, 4))
	for i := range 100 {
		d := &deployment{ID: fmt.Sprintf("d%03d", i), settings: settings{int64(1 + rng.IntN(5)), []int64{int64(rng.IntN(7)), 3}}}
		s.deployments[d.ID], s.order = d, append(s.order, d)
		var packages []installed
		for _, id := range ids {
			if rng.IntN(2) == 0 {
				packages = append(packages, installed{id, s.releases[id][rng.IntN(5)].version})
			}
		}
		s.scan(d, packages, 0)
	}
	for i := range 120 {
		id := ids[i%40]
		s.addAdvisory(&advisory{ID: fmt.Sprintf("A%d", i), packageID: id, Severity: int64(rng.IntN(101)), Likelihood: int64(rng.IntN(1001)),
			Ranges: []versionRange{{Fixed: &s.releases[id][1+rng.IntN(5)].version}}})
	}
	var first string
	for _, n := range []int{1, 2, 3, 8, 8, 1} {
		runtime.GOMAXPROCS(n)
		got := fmt.Sprint(plan(s, 3, 40))
		if first == "" {
			first = got
		}
		if got != first || got == "[]" {
			t.Fatalf("on %d processors: %s, on 1: %s", n, got, first)
		}
	}
}

func TestInParallelDoesEachOnce(t *testing.T) {
	for _, n := range []int{0, 1, 15, 16, 17, 1000} {
		done := make([]int, n)
		inParallel(n, func(i int) { done[i]++ })
		for i, times := range done {
			if times != 1 {
				t.Fatalf("%d of %d was done %d times", i, n, times)
			}
		}
	}
}

func TestRoundsGoByTheWork(t *testing.T) {
	for _, c := range []struct{ jobs, days, want int }{
		{0, 0, priceRounds},
		{2000, 10, priceRounds},
		{4000, 10, 10},
		{9000, 10, minPriceRounds},
		{9000, 2, priceRounds},
	} {
		g := &group{}
		for range c.jobs {
			g.jobs = append(g.jobs, &job{days: make([]int, c.days)})
		}
		if got := rounds([]*group{g}); got != c.want {
			t.Errorf("%d jobs on %d days: %d rounds, want %d", c.jobs, c.days, got, c.want)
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
	for _, day := range []int64{7500, maxDay} { // so old that "not yet" rounds to a chance of 0
		near(expectedFactor(&advisory{Likelihood: 1000}, day, 10), 1+9*(1-math.Exp(-1)))
		near(expectedFactor(&advisory{Likelihood: 999}, day, 10), 1)
		near(expectedFactor(&advisory{Likelihood: 0}, day, 10), 1)
	}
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
	s.release("libz", 0, "1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0")
	s.scan("d3", 0, libz("1.0.0"))
	s.want(s.post("/yanks", "F", `{"package":"libz","version":"1.5.0","day":0}`), 200, "")
	s.advise("OLD", 60, 0, `[{"introduced":null,"fixed":"1.1.0"}]`)
	s.plan(0, 1, `[`+move("d3", plain, "libz", "1.4.0")+`]`) // all alike: the newest that is not yanked
	s.advise("NEW", 10, 1, `[{"introduced":"1.3.0","fixed":null}]`)
	s.plan(1, 1, `[`+move("d3", plain, "libz", "1.2.0")+`]`) // short of the newer advisory
	s.advise("ALL", 100, 2, `[{"introduced":null,"fixed":"1.3.0"}]`)
	s.plan(2, 1, `[`+move("d3", plain, "libz", "1.4.0")+`]`) // the lesser evil
}

func TestUpgradeForTheWorseOnlyFillsSlots(t *testing.T) {
	s := start(t)
	s.release("libz", 0, "1.0.0", "1.1.0")
	s.release("libq", 0, "1.0.0", "1.1.0")
	s.scan("d2", 0, libz("1.0.0"))
	s.scan("d3", 0, `[`+runs(plain, "libq", "1.0.0")+`,`+runs(plain, "libz", "1.0.0")+`]`)
	s.advise("A", 10, 0, `[{"introduced":null,"fixed":"1.1.0"}]`)
	s.advise("WORSE", 90, 0, `[{"introduced":"1.1.0","fixed":null}]`)
	s.adviseIn(plain, "libq", "Q", 1, 0, below("1.1.0"))
	gain := move("d3", plain, "libq", "1.1.0")
	s.plan(0, 1, `[`+gain+`]`)
	s.plan(7, 9, `[`+gain+`,`+move("d2", plain, "libz", "1.1.0")+`,`+move("d3", plain, "libz", "1.1.0")+`]`)
}

// Two deployments gain the same, but only one can also be upgraded tomorrow. A
// freeze takes days away just as windows do.
func TestRareDayGoesFirst(t *testing.T) {
	s := start(t)
	s.want(s.post("/deployments/d1/changes", "O", `{"day":0,"criticality":3,"windows":[0,1,2,3,4,5,6]}`), 200, "")
	s.want(s.post("/deployments/d3/changes", "O", `{"day":0,"criticality":3,"windows":[0]}`), 200, "")
	s.release("libz", 0, "1.0.0", "1.2.0")
	s.scan("d1", 0, libz("1.0.0"))
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("A", 50, 0, z12)
	s.plan(0, 1, `[`+move("d3", plain, "libz", "1.2.0")+`]`)
	s.want(s.post("/deployments/d3/changes", "O", `{"day":1,"windows":[0,1,2,3,4,5,6]}`), 200, "")
	s.want(s.post("/freezes", "O", `{"deployment_id":"d1","from":2,"until":30,"day":1}`), 201, "")
	s.plan(1, 1, `[`+move("d1", plain, "libz", "1.2.0")+`]`)
}

// One slot for three deployments beats the heaviest single upgrade.
func TestSharedSlotCountsEveryDeployment(t *testing.T) {
	s := start(t)
	for _, d := range []string{"d1", "d2", "d3"} {
		s.want(s.post("/deployments/"+d+"/changes", "O", `{"day":0,"criticality":2,"windows":[0]}`), 200, "")
	}
	s.release("libp", 0, "1.0.0", "1.1.0")
	s.releaseIn(heron, "libz", 0, "1.0", "1.1")
	s.scan("d1", 0, `[`+runs(heron, "libz", "1.0")+`]`)
	s.scan("d2", 0, `[`+runs(heron, "libz", "1.0")+`]`)
	s.scan("d3", 0, `[`+runs(heron, "libz", "1.0")+`,`+runs(plain, "libp", "1.0.0")+`]`)
	s.adviseIn(heron, "libz", "Z", 40, 0, below("1.1"))
	s.adviseIn(plain, "libp", "P", 60, 0, below("1.1.0"))
	all := move("d1", heron, "libz", "1.1") + `,` + move("d2", heron, "libz", "1.1") + `,` + move("d3", heron, "libz", "1.1")
	s.plan(0, 1, `[`+all+`]`)
}

// A package that its deployments can also share a slot for tomorrow gives way to
// one that has to be done today, although it weighs more.
func TestSharedPackageWaits(t *testing.T) {
	s := start(t)
	s.want(s.post("/deployments/d1/changes", "O", `{"day":0,"criticality":1,"windows":[0,1,2,3,4,5,6]}`), 200, "")
	s.want(s.post("/deployments/d2/changes", "O", `{"day":0,"criticality":1,"windows":[0]}`), 200, "")
	s.releaseIn(heron, "libz", 0, "1.0", "1.1")
	s.releaseIn(crane, "libq", 0, "1.0", "1.1")
	for _, d := range []string{"d1", "d3"} {
		s.scan(d, 0, `[`+runs(heron, "libz", "1.0")+`]`)
	}
	s.scan("d2", 0, `[`+runs(crane, "libq", "1.0")+`]`)
	s.adviseIn(heron, "libz", "Z", 60, 0, below("1.1"))
	s.adviseIn(crane, "libq", "Q", 60, 0, below("1.1"))
	s.plan(0, 1, `[`+move("d2", crane, "libq", "1.1")+`]`)
	s.plan(1, 1, `[`+move("d1", heron, "libz", "1.1")+`,`+move("d3", heron, "libz", "1.1")+`]`)
}

// A deployment that loses nothing by waiting still takes a slot that is bought
// for others, unless the release is worse for it than what it runs.
func TestFreeRiders(t *testing.T) {
	s := start(t)
	s.want(s.post("/deployments/d1/changes", "O", `{"day":0,"windows":[0]}`), 200, "")
	s.want(s.post("/deployments/d2/changes", "O", `{"day":0,"windows":[0]}`), 200, "")
	s.releaseIn(wren, "libz", 0, "1.0.0", "1.1.0", "1.2.0")
	s.scan("d1", 0, `[`+runs(wren, "libz", "1.0.0")+`]`)
	s.scan("d2", 0, `[`+runs(wren, "libz", "1.1.0")+`]`)
	s.adviseIn(wren, "libz", "A", 90, 0, below("1.1.0"))
	both := move("d1", wren, "libz", "1.2.0") + `,` + move("d2", wren, "libz", "1.2.0")
	s.plan(0, 1, `[`+both+`]`)
	s.adviseIn(wren, "libz", "NEW", 10, 1, `[{"introduced":"1.2.0","fixed":null}]`)
	s.want(s.post("/yanks", "F", `{`+in(wren, "libz")+`,"version":"1.1.0","day":1}`), 200, "")
	s.plan(7, 1, `[`+move("d1", wren, "libz", "1.2.0")+`]`)
}

// choiceOf makes a choice whose takers would save and lose the same amounts.
func choiceOf(id packageID, target int, amounts map[*job]float64, jobs ...*job) *choice {
	c := &choice{group: &group{id: id}, target: target}
	for _, j := range jobs {
		c.takers = append(c.takers, taker{j, amounts[j], amounts[j]})
	}
	return c
}

func TestPickChoices(t *testing.T) {
	a, b := &job{deployment: &deployment{ID: "a"}}, &job{deployment: &deployment{ID: "b"}}
	c := &job{deployment: &deployment{ID: "c"}}
	id := packageID{heron, "libz"}
	both := choiceOf(id, 1, map[*job]float64{a: 10, b: 10}, a, b)
	onlyA := choiceOf(id, 2, map[*job]float64{a: 15}, a)
	other := choiceOf(packageID{plain, "x"}, 1, map[*job]float64{c: 6}, c)
	never := choiceOf(packageID{plain, "y"}, 1, map[*job]float64{c: -1}, c)
	// With a served by the first choice, the second is worth 5 and not 15.
	got := pickChoices([]*choice{never, onlyA, other, both}, 2)
	if len(got) != 2 || got[0] != both || got[1] != other {
		t.Errorf("two slots: %v", got)
	}
	if got := pickChoices([]*choice{never, onlyA, other, both}, 9); len(got) != 3 || got[2] != onlyA {
		t.Errorf("slots for all: %v", got)
	}
	if got := pickChoices([]*choice{both}, 0); len(got) != 0 {
		t.Errorf("no slots: %v", got)
	}
}

// Of the releases that were bought, every deployment goes to the one that saves
// it most, and to the newest of equals.
func TestTakeBestOfBought(t *testing.T) {
	s, id := newState(nil), packageID{heron, "libz"}
	for _, text := range []string{"1.0", "1.1", "1.2"} {
		s.addRelease(id, parsed(t, heron, text), nil)
	}
	o := &outlook{releases: s.releases[id]}
	jobOf := func(name string) *job {
		d := &deployment{ID: name, running: running{Packages: []installed{{id, o.releases[0].version}}}}
		j := &job{deployment: d, outlook: o}
		j.bundle = &bundle{deployment: d, fit: d.fitOf(s.requirementTable()), jobs: []*job{j}}
		return j
	}
	a, b := jobOf("a"), jobOf("b")
	older := choiceOf(id, 1, map[*job]float64{a: 9, b: 5}, a, b)
	newer := choiceOf(id, 2, map[*job]float64{a: 9, b: 4}, a, b)
	for _, bought := range [][]*choice{{older, newer}, {newer, older}} {
		a.goes, b.goes, a.upgraded, b.upgraded = nil, nil, false, false
		a.bundle.to, b.bundle.to = []int{0}, []int{0}
		d := &draft{count: newSlotCount(), slots: 2, paid: make([]releaseSet, 1)}
		d.take(bought)
		got := map[string]string{}
		for _, u := range d.upgrades {
			got[u.DeploymentID] = u.Version.text
		}
		if len(d.upgrades) != 2 || got["a"] != "1.2" || got["b"] != "1.1" {
			t.Errorf("%v", got)
		}
	}
}

func TestChooseDays(t *testing.T) {
	on := func(gain float64, days ...int) *job {
		j := &job{days: days}
		for _, k := range days {
			j.gain[k] = gain - float64(k)
		}
		return j
	}
	// Two jobs can share day 3; the third cannot and is worth less than a slot.
	g := &group{id: packageID{heron, "libz"}, jobs: []*job{on(20, 1, 3), on(20, 3), on(8, 5)}}
	price := make([]float64, horizon)
	for k := range price {
		price[k] = 10
	}
	days := func(first int) (list []int) {
		for k, chosen := range g.chooseDays(price, first) {
			if chosen {
				list = append(list, k)
			}
		}
		return list
	}
	if got := days(0); !slices.Equal(got, []int{3}) {
		t.Errorf("days %v, want 3", got)
	}
	if got := g.bids(price); got[3] != 34 || got[1] != 2 || got[5] != 3 {
		t.Errorf("bids %v", got)
	}
	price[1], price[5] = 1, 1
	if got := days(0); !slices.Equal(got, []int{1, 3, 5}) {
		t.Errorf("days %v, want 1, 3 and 5", got)
	}
	if got := days(4); !slices.Equal(got, []int{5}) {
		t.Errorf("days %v from day 4, want 5", got)
	}
}

// An advisory that names a fix nobody has released yet makes waiting cheaper: a
// single slot will then do both.
func TestAwaitedFixWaits(t *testing.T) {
	s := start(t)
	s.want(s.post("/deployments/d3/changes", "O", `{"day":0,"windows":[0,1]}`), 200, "")
	s.release("libz", 0, "1.0.0", "1.2.0")
	s.scan("d3", 0, libz("1.0.0"))
	s.advise("A", 50, 0, z12)
	s.advise("OPEN", 50, 0, `[{"introduced":null,"fixed":null}]`)
	loss := func(price float64) float64 {
		t.Helper()
		prices := make([]float64, horizon)
		for k := range prices {
			prices[k] = price
		}
		groups, _ := findGroups(s.v.state, 0)
		choices := todaysChoices(groups, prices)
		if len(choices) != 1 || len(choices[0].takers) != 1 {
			t.Fatalf("%d choices, want 1 for 1 deployment", len(choices))
		}
		return choices[0].takers[0].loss
	}
	free, scarce := loss(0), loss(300)
	s.advise("SOON", 50, 0, `[{"introduced":null,"fixed":"1.2.1"}]`)
	if got := loss(0); math.Abs(got-free) > 1e-6 {
		t.Errorf("with free slots a second upgrade costs nothing: loss %v, want %v", got, free)
	}
	if got := loss(300); math.Abs(got-(scarce-300)) > 1e-6 {
		t.Errorf("waiting saves the price of a slot: loss %v, want %v", got, scarce-300)
	}
}

func TestFutureSlots(t *testing.T) {
	s := newState(nil)
	s.planned = map[int64]int64{6: 10, 8: 100, 9: 200, 13: 21}
	got := futureSlots(s, 14, 50)
	// Days 15, 16 and 20 go by the week before, every other weekday by today.
	for k, want := range map[int]int{0: 50, 1: 100, 2: 200, 3: 50, 6: 21, 7: 50, 8: 100, 9: 200} {
		if got[k] != want {
			t.Errorf("day %d: %d slots, want %d", k, got[k], want)
		}
	}
}

// Groups of one and of several deployments together want about as many slots as
// there are.
func TestDayPricesFitTheSlots(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 1))
	var groups []*group
	for i := range 300 {
		g := &group{id: packageID{[]string{plain, heron}[i%2], "a"}}
		for range 1 + i%2*rng.IntN(8) {
			j := &job{}
			first, rate := rng.IntN(7), 1+rng.Float64()*100
			for k := first; k < horizon; k += 7 {
				j.days = append(j.days, k)
				j.gain[k] = rate * float64(horizon-k)
			}
			g.jobs = append(g.jobs, j)
		}
		groups = append(groups, g)
	}
	capacity := make([]int, horizon)
	for k := range capacity {
		capacity[k] = 20
	}
	price := dayPrices(groups, capacity)
	demand := make([]int, horizon)
	for _, g := range groups {
		for k, chosen := range g.chooseDays(price, 0) {
			if chosen {
				demand[k]++
			}
		}
	}
	for k, n := range demand {
		if n > 28 || price[k] > 0 && n < 12 { // the search stops near the answer, not on it
			t.Errorf("day %d: %d groups want 20 slots at %v", k, n, price[k])
		}
	}
	if price[0] == 0 {
		t.Error("300 groups for 200 slots must give a price")
	}
	for k, p := range dayPrices(groups[:10], capacity) {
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

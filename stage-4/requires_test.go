package main

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"testing"
)

// The example of the stage-3 spec.
func TestPlanMovesABundle(t *testing.T) {
	for _, ecosystem := range []string{wren, plain} {
		s := start(t)
		for _, v := range []string{"1.0.0", "1.1.0", "2.0.0"} {
			s.releaseOf(ecosystem, "libz", v, 0)
		}
		for _, name := range []string{"api", "worker"} {
			s.releaseOf(ecosystem, name, "1.0.0", 0, "libz - 1.1.0")
		}
		s.releaseOf(ecosystem, "api", "2.0.0", 0, "libz 1.1.0 -")
		s.releaseOf(ecosystem, "worker", "2.0.0", 0, "libz 1.1.0 2.0.0")
		s.adviseIn(ecosystem, "libz", "A", 80, 0, below("1.1.0"))
		s.scan("d3", 0, `[`+runs(ecosystem, "api", "1.0.0")+`,`+runs(ecosystem, "libz", "1.0.0")+`,`+runs(ecosystem, "worker", "1.0.0")+`]`)
		s.plan(0, 2, `[]`)
		for day := 1; day <= 2; day++ {
			got := s.post("/plans", "O", fmt.Sprintf(`{"day":%d,"slots":%d}`, day, 2+day))
			s.want(got, 201, "")
			for _, want := range []string{move("d3", ecosystem, "api", "2.0.0"), move("d3", ecosystem, "libz", "1.1.0"), move("d3", ecosystem, "worker", "2.0.0")} {
				if !contains(t, got.raw, want) {
					t.Errorf("%s: %s does not have %s", ecosystem, got.raw, want)
				}
			}
		}
	}
}

func contains(t *testing.T, plan, upgrade string) bool {
	t.Helper()
	var answer struct {
		Plan struct{ Upgrades []json.RawMessage }
	}
	if err := json.Unmarshal([]byte(plan), &answer); err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(answer.Plan.Upgrades, func(u json.RawMessage) bool { return normal(t, string(u)) == normal(t, upgrade) })
}

// demandingState makes a small fleet whose releases require versions of each
// other: in chains, in cycles, of packages that several share, of packages that
// do not run, with ranges that nothing meets and some that are broken already.
func demandingState(t *testing.T, rng *rand.Rand) *state {
	s := newState(nil)
	ecosystem := []string{plain, heron, heron}[rng.IntN(3)]
	text := func(n int) string {
		if ecosystem == plain {
			return fmt.Sprintf("%d.0.0", n)
		}
		return fmt.Sprintf("%d%s", n, []string{"", ".0"}[rng.IntN(2)])
	}
	names := []string{"a", "b", "c", "d"}
	if rng.IntN(3) > 0 {
		names = names[:3]
	}
	versions := 2 + rng.IntN(3)
	demand := rng.IntN(4)
	for _, name := range names {
		for v := range versions {
			var requires []requirement
			for _, other := range names {
				if other == name || rng.IntN(5) >= demand {
					continue
				}
				var r versionRange
				low := rng.IntN(versions + 1)
				if from := parsed(t, ecosystem, text(low)); rng.IntN(2) == 0 {
					r.Introduced = &from
				} else {
					low = -1
				}
				if to := parsed(t, ecosystem, text(low+1+rng.IntN(versions))); rng.IntN(2) == 0 {
					r.Fixed = &to
				}
				requires = append(requires, requirement{other, r})
			}
			if rng.IntN(12) == 0 {
				requires = append(requires, requirement{"never-released", versionRange{}})
			}
			id := packageID{ecosystem, name}
			s.addRelease(id, parsed(t, ecosystem, text(v)), requires)
			if rng.IntN(8) == 0 {
				s.yank(id, parsed(t, ecosystem, text(v)))
			}
		}
	}
	for i := range 1 + rng.IntN(3) {
		d := newDeployment(fmt.Sprintf("d%d", i), "", settings{int64(1 + rng.IntN(5)), []int64{int64(rng.IntN(2)), 2}})
		if rng.IntN(5) == 0 {
			d.freezes = []freeze{{1, 2}}
		}
		s.deployments[d.ID], s.order = d, append(s.order, d)
		var packages []installed
		for _, name := range names {
			if rng.IntN(8) > 0 {
				packages = append(packages, installed{packageID{ecosystem, name}, parsed(t, ecosystem, text(rng.IntN(1+rng.IntN(versions))))})
			}
		}
		s.scan(d, packages, 0)
	}
	for i := range 1 + rng.IntN(5) {
		a := &advisory{ID: fmt.Sprintf("A%d", i), packageID: packageID{ecosystem, names[rng.IntN(len(names))]},
			Severity: int64(rng.IntN(101)), Likelihood: int64(rng.IntN(1001))}
		to := parsed(t, ecosystem, text(1+rng.IntN(versions)))
		a.Ranges = []versionRange{{Fixed: &to}}
		if from := parsed(t, ecosystem, text(rng.IntN(versions))); from.compare(to) < 0 && rng.IntN(2) == 0 {
			a.Ranges[0].Introduced = &from
		}
		s.addAdvisory(a)
	}
	return s
}

// rule3 checks a deployment's upgrades straight from the text of the spec.
func rule3(s *state, d *deployment, day int64, upgrades []upgrade) bool {
	after := map[packageID]version{}
	for _, p := range d.Packages {
		after[p.packageID] = p.Version
	}
	moved := map[packageID]bool{}
	for _, u := range upgrades {
		from, runs := after[u.packageID]
		r := s.released(u.packageID, u.Version)
		if moved[u.packageID] || !runs || u.Version.compare(from) <= 0 || r == nil || r.yanked {
			return false
		}
		after[u.packageID], moved[u.packageID] = u.Version, true
	}
	if len(upgrades) > 0 && !d.plannable(day) {
		return false
	}
	for id, v := range after {
		for _, one := range s.released(id, v).requires {
			other := packageID{id.Ecosystem, one.Name}
			w, runs := after[other]
			if (moved[id] || moved[other]) && !(runs && one.Range.contains(w)) {
				return false
			}
		}
	}
	return true
}

// closers tries every set of upgrades of a deployment, and returns the packages
// on which some set that can be added to a plan closes an open exposure.
func closers(s *state, d *deployment, day int64, planned []upgrade, slots int) map[packageID]bool {
	closed := map[packageID]bool{}
	var own []upgrade
	for _, u := range planned {
		if u.DeploymentID == d.ID {
			own = append(own, u)
		}
	}
	var extra []upgrade
	var walk func(i int)
	walk = func(i int) {
		if i < len(d.Packages) {
			walk(i + 1)
			id := d.Packages[i].packageID
			for _, r := range s.releases[id] {
				extra = append(extra, upgrade{d.ID, id, r.version})
				walk(i + 1)
				extra = extra[:len(extra)-1]
			}
			return
		}
		if len(extra) == 0 || !rule3(s, d, day, slices.Concat(own, extra)) || slotsOf(slices.Concat(planned, extra)) > slots {
			return
		}
		for _, e := range counted(d, day) {
			for _, u := range extra {
				if u.packageID == e.advisory.packageID && !e.advisory.covers(u.Version) {
					closed[u.packageID] = true
				}
			}
		}
	}
	walk(0)
	return closed
}

// single returns an upgrade of a deployment that rule 3 allows next to a plan and
// that closes an open exposure, or nil.
func single(s *state, d *deployment, day int64, planned []upgrade) *upgrade {
	var own []upgrade
	for _, u := range planned {
		if u.DeploymentID == d.ID {
			own = append(own, u)
		}
	}
	for _, e := range counted(d, day) {
		id := e.advisory.packageID
		if slices.ContainsFunc(own, func(u upgrade) bool { return u.packageID == id }) {
			continue
		}
		for _, r := range s.releases[id] {
			u := upgrade{d.ID, id, r.version}
			if !e.advisory.covers(r.version) && rule3(s, d, day, append(slices.Clip(own), u)) {
				return &u
			}
		}
	}
	return nil
}

// A fleet of the Checker's, with dense requirements, on which the searches run out
// of work long before the slots do. Upgrades that need no search must not be left
// out then (rule 4).
func TestNoSingleUpgradeIsLeftOut(t *testing.T) {
	file, err := os.Open("testdata/hard-fleet.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	unzipped, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Packages   []string
		Releases   [][]int // package, version, and for each requirement a package and the two ends
		Advisories [][]any // id, package, the version that fixes it, severity
		Runs       [][][2]int
	}
	if err := json.NewDecoder(unzipped).Decode(&f); err != nil {
		t.Fatal(err)
	}
	s := newState(nil)
	id := func(p int) packageID { return packageID{wren, f.Packages[p]} }
	end := func(v int) *version { // 0 is an open end
		if v == 0 {
			return nil
		}
		x := parsed(t, wren, fmt.Sprintf("%d.0.0", v))
		return &x
	}
	for _, r := range f.Releases {
		var requires []requirement
		for i := 2; i < len(r); i += 3 {
			requires = append(requires, requirement{f.Packages[r[i]], versionRange{end(r[i+1]), end(r[i+2])}})
		}
		s.addRelease(id(r[0]), *end(r[1]), requires)
	}
	for _, a := range f.Advisories {
		s.addAdvisory(&advisory{ID: a[0].(string), packageID: id(int(a[1].(float64))),
			Ranges: []versionRange{{Fixed: end(int(a[2].(float64)))}}, Severity: int64(a[3].(float64)), Likelihood: 100})
	}
	for i, runs := range f.Runs {
		d := newDeployment(fmt.Sprintf("d%03d", i), "", settings{int64(1 + i%5), []int64{0, 1, 2, 3, 4, 5, 6}})
		s.deployments[d.ID], s.order = d, append(s.order, d)
		var list []installed
		for _, r := range runs {
			list = append(list, installed{id(r[0]), *end(r[1])})
		}
		s.scan(d, list, 0)
	}
	d := newDraft(s, 0, 1000)
	if d.end != unsettled || d.count.taken >= 1000 {
		t.Fatalf("it ends as %d with %d slots, so this shows nothing", d.end, d.count.taken)
	}
	for _, e := range s.order {
		if u := single(s, e, 0, d.upgrades); u != nil {
			t.Errorf("%v is left out of %d upgrades", *u, len(d.upgrades))
		}
		var own []upgrade
		for _, u := range d.upgrades {
			if u.DeploymentID == e.ID {
				own = append(own, u)
			}
		}
		if !rule3(s, e, 0, own) {
			t.Errorf("rule 3 does not allow %v", own)
		}
	}
}

// Rules 3 and 4 with requirements, checked by trying everything.
func TestPlansKeepRequirements(t *testing.T) {
	defer func(e effort) { efforts = e }(efforts)
	usual, endings := efforts, [unsettled + 1]int{}
	spare, bundles, blocked, shared := 0, 0, 0, 0
	for seed := range uint64(26000) {
		rng := rand.New(rand.NewPCG(seed, 5))
		s := demandingState(t, rng)
		if seed%8 > 5 {
			revise(s, seed)
		}
		// Half of the plans may do next to nothing before they give up a search.
		efforts = usual
		if seed%2 == 1 {
			efforts = effort{rng.IntN(30), rng.IntN(15), rng.IntN(60), 1 + rng.IntN(4), rng.IntN(20) - 1}
		}
		// What earlier plans found out must not mislead a later one.
		for range rng.IntN(3) {
			plan(s, int64(rng.IntN(4)), rng.IntN(8))
		}
		day, slots := int64(rng.IntN(4)), rng.IntN(8)
		d := newDraft(s, day, slots)
		upgrades := d.upgrades
		endings[d.end]++
		if d.end != settled && seed%2 == 0 {
			t.Fatalf("seed %d: ends as %d on a small fleet", seed, d.end)
		}
		taken := slotsOf(upgrades)
		if taken > slots {
			t.Fatalf("seed %d: %d slots taken of %d", seed, taken, slots)
		}
		if taken < len(upgrades) {
			shared++
		}
		for _, e := range s.order {
			var own []upgrade
			for _, u := range upgrades {
				if u.DeploymentID == e.ID {
					if slices.ContainsFunc(own, func(o upgrade) bool { return o.packageID == u.packageID }) {
						t.Fatalf("seed %d: %s of %s is upgraded twice", seed, u.Name, e.ID)
					}
					own = append(own, u)
				}
			}
			if !rule3(s, e, day, own) {
				t.Fatalf("seed %d: rule 3 does not allow %v", seed, own)
			}
			for i := range own {
				if !rule3(s, e, day, own[i:i+1]) {
					bundles++
					break
				}
			}
			if taken < slots && d.end == unsettled {
				if u := single(s, e, day, upgrades); u != nil {
					t.Fatalf("seed %d: %d of %d slots taken, and %v alone would close an exposure", seed, taken, slots, *u)
				}
			}
			if taken == slots || d.end == unsettled && len(e.Packages) > atHand {
				continue // closeAtHand only promises the small sets
			}
			spare++
			if closed := closers(s, e, day, upgrades, slots); len(closed) > 0 {
				t.Fatalf("seed %d: %d of %d slots taken, and %s could still close %v", seed, taken, slots, e.ID, closed)
			}
			if e.plannable(day) && len(counted(e, day)) > len(own) {
				blocked++
			}
		}
	}
	if slices.Min(endings[:]) < 50 {
		t.Errorf("some endings are too rare: %v", endings)
	}
	if spare < 1000 || bundles < 500 || blocked < 500 || shared < 100 {
		t.Errorf("the fleets are too easy: %d with slots to spare, %d bundles, %d blocked, %d share", spare, bundles, blocked, shared)
	}
}

// The search on its own: whatever is in the plan and paid for already, it finds
// upgrades that take a package to a goal exactly when there are some, and what
// it finds is allowed and fits. allows agrees with the text of rule 3.
func TestSearchIsExact(t *testing.T) {
	found, none := 0, 0
	for seed := range uint64(6000) {
		rng := rand.New(rand.NewPCG(seed, 6))
		s := demandingState(t, rng)
		for _, d := range s.order {
			d.settings.Windows, d.freezes = []int64{0, 1, 2, 3, 4, 5, 6}, nil
		}
		d := s.order[0]
		f := d.fitOf(s.requirementTable())
		if len(d.Packages) == 0 {
			continue
		}
		upgradesTo := func(to []int) (list []upgrade) {
			for i, release := range to {
				if release != f.running[i] {
					list = append(list, upgrade{d.ID, d.Packages[i].packageID, f.table.releases[f.number[i]][release].version})
				}
			}
			return list
		}
		random := func() []int {
			to := slices.Clone(f.running)
			for i := range to {
				if rng.IntN(2) == 0 {
					to[i] += rng.IntN(len(f.table.releases[f.number[i]]) - to[i])
				}
			}
			return to
		}
		// Something that is in the plan for this deployment, and slots that
		// others take.
		b := &bundle{deployment: d, fit: f, to: slices.Clone(f.running), sets: slices.Clone(f.root), search: newSearch(f)}
		for range 20 {
			to := random()
			if got, want := f.allows(to), rule3(s, d, 0, upgradesTo(to)); got != want {
				t.Fatalf("seed %d: allows %v: %v, want %v", seed, upgradesTo(to), got, want)
			} else if got && rng.IntN(2) == 0 {
				b.to = to
			}
		}
		planned := upgradesTo(b.to)
		var others []upgrade
		for range rng.IntN(5) {
			p := rng.IntN(len(d.Packages))
			releases := f.table.releases[f.number[p]]
			others = append(others, upgrade{"other", d.Packages[p].packageID, releases[rng.IntN(len(releases))].version})
		}
		planned = append(planned, others...)
		b.pin()
		paid := make([]releaseSet, len(f.table.releases))
		for i, p := range d.Packages {
			set := make(releaseSet, 1)
			for _, u := range planned {
				if u.packageID == p.packageID && u.Ecosystem != plain {
					n, _ := findRelease(s.releases[u.packageID], u.Version)
					set.add(n)
				}
			}
			paid[f.number[i]] = set
		}
		b.search.paid = paid
		b.search.order = func(i int, set releaseSet) []int { return slices.Collect(set.each) }
		slots := slotsOf(planned) + rng.IntN(4)
		for i, p := range d.Packages {
			if b.to[i] != f.running[i] {
				continue
			}
			for goal, r := range s.releases[p.packageID] {
				if goal <= f.running[i] {
					continue
				}
				goals := make(releaseSet, 1)
				goals.add(goal)
				to := b.search.find(b.sets, i, goals, slots-slotsOf(planned))
				want := anySet(s, d, planned, slots, upgrade{d.ID, p.packageID, r.version})
				if (to != nil) != want {
					t.Fatalf("seed %d: found %v for %s %s, want %v", seed, to, p.Name, r.version, want)
				}
				if to == nil {
					none++
					continue
				}
				found++
				got := upgradesTo(to)
				if to[i] != goal || !rule3(s, d, 0, got) || slotsOf(append(slices.Clone(others), got...)) > slots {
					t.Fatalf("seed %d: found %v", seed, got)
				}
				for i := range to {
					if b.to[i] != f.running[i] && to[i] != b.to[i] {
						t.Fatalf("seed %d: %v undoes the plan", seed, got)
					}
				}
			}
		}
	}
	if found < 1000 || none < 1000 {
		t.Errorf("found %d, none %d", found, none)
	}
}

// anySet tries every set of upgrades that has goal and can be added to a plan.
func anySet(s *state, d *deployment, planned []upgrade, slots int, goal upgrade) bool {
	var own []upgrade
	for _, u := range planned {
		if u.DeploymentID == d.ID {
			own = append(own, u)
		}
	}
	extra := []upgrade{goal}
	var walk func(i int) bool
	walk = func(i int) bool {
		if i == len(d.Packages) {
			return rule3(s, d, 0, slices.Concat(own, extra)) && slotsOf(slices.Concat(planned, extra)) <= slots
		}
		if walk(i + 1) {
			return true
		}
		id := d.Packages[i].packageID
		if id == goal.packageID {
			return false
		}
		for _, r := range s.releases[id] {
			extra = append(extra, upgrade{d.ID, id, r.version})
			if walk(i + 1) {
				return true
			}
			extra = extra[:len(extra)-1]
		}
		return false
	}
	return walk(0)
}

func TestReleaseSets(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 7))
	for range 3000 {
		n := 1 + rng.IntN(200)
		set, in := make(releaseSet, wordsFor(n)), make([]bool, n)
		for range rng.IntN(6) {
			i := rng.IntN(n)
			set.add(i)
			in[i] = true
		}
		first := rng.IntN(n + 1)
		s := span{int32(first), int32(max(0, first-3) + rng.IntN(n+4-max(0, first-3)))}
		var all []int
		for i, has := range in {
			if has {
				all = append(all, i)
			}
		}
		if set.count() != len(all) || !slices.Equal(slices.Collect(set.each), all) {
			t.Fatalf("%v is %v", slices.Collect(set.each), all)
		}
		for i := range set {
			for bit := range 64 {
				in := int(s.first) <= 64*i+bit && 64*i+bit < int(s.end)
				if s.word(i)>>bit&1 == 1 != in {
					t.Fatalf("%v has %d: %v, want %v", s, 64*i+bit, !in, in)
				}
			}
		}
	}
}

// knottyState has deployments that all run the same packages, whose newer
// releases each require a few others at narrow ranges above what runs. Upgrades
// go together there in large sets that are hard to find, if there are any.
func knottyState(t *testing.T, seed uint64) *state {
	rng := rand.New(rand.NewPCG(seed, 7))
	s := newState(nil)
	const packages, versions, old = 12, 14, 3
	id := func(p int) packageID { return packageID{heron, fmt.Sprintf("p%02d", p)} }
	at := func(v int) version { return parsed(t, heron, fmt.Sprintf("1.%d", v)) }
	wide, needs := 1+rng.IntN(6), 1+rng.IntN(7)
	for p := range packages {
		for v := range versions {
			var requires []requirement
			for _, other := range rng.Perm(packages)[:min(1+rng.IntN(needs), 1+rng.IntN(needs))] {
				if other != p && v >= old {
					low := old + rng.IntN(versions-old-wide+1)
					from, to := at(low), at(low+wide)
					requires = append(requires, requirement{id(other).Name, versionRange{&from, &to}})
				}
			}
			s.addRelease(id(p), at(v), requires)
		}
		fixed := at(old + rng.IntN(3))
		s.addAdvisory(&advisory{ID: fmt.Sprintf("A%02d", p), packageID: id(p), Ranges: []versionRange{{Fixed: &fixed}},
			Severity: int64(1 + rng.IntN(100)), Likelihood: int64(rng.IntN(1001))})
	}
	for i := range 5 {
		d := newDeployment(fmt.Sprintf("d%d", i), "", settings{int64(1 + rng.IntN(5)), []int64{0, 1, 2, 3, 4, 5, 6}})
		s.deployments[d.ID], s.order = d, append(s.order, d)
		var runs []installed
		for p := range packages {
			runs = append(runs, installed{id(p), at(rng.IntN(old))})
		}
		s.scan(d, runs, 0)
	}
	return s
}

// Here b 3 needs x, y and z to be all different, with two releases to choose from, so
// it is out of reach. That takes a search to find out, and a plan that has seen
// it must still choose between b and c, for the sake of a, as a new one does.
func TestPlanDoesNotLeanOnWhatItRuledOut(t *testing.T) {
	at := func(v int) version { return parsed(t, heron, fmt.Sprintf("1.%d", v)) }
	plans := [2][]upgrade{}
	for i := range plans {
		s := newState(nil)
		release := func(name string, v int, requires ...any) {
			var list []requirement
			for n := 0; n < len(requires); n += 2 {
				low, high := at(requires[n+1].(int)), at(requires[n+1].(int)+1)
				r := versionRange{Introduced: &low, Fixed: &high}
				if v != 2 && requires[n+1] == 1 {
					r.Fixed = nil // 1 or newer
				}
				list = append(list, requirement{requires[n].(string), r})
			}
			s.addRelease(packageID{heron, name}, at(v), list)
		}
		advise := func(name string, fixed int, severity int64) {
			to := at(fixed)
			s.addAdvisory(&advisory{ID: "A-" + name, packageID: packageID{heron, name}, Ranges: []versionRange{{Fixed: &to}}, Severity: severity, Likelihood: 100})
		}
		var runs []installed
		for _, name := range []string{"a", "b", "c", "x", "y", "z"} {
			release(name, 0)
			runs = append(runs, installed{packageID{heron, name}, at(0)})
		}
		release("a", 1, "b", 1, "c", 1)
		release("b", 1, "c", 2)
		release("b", 2, "c", 1)
		release("b", 3, "x", 1, "y", 1, "z", 1)
		release("c", 1)
		release("c", 2)
		for n, name := range []string{"x", "y", "z"} {
			next := []string{"y", "z", "x"}[n]
			release(name, 1, next, 2)
			release(name, 2, next, 1)
		}
		d := newDeployment("d", "", settings{3, []int64{0, 1, 2, 3, 4, 5, 6}})
		s.deployments[d.ID], s.order = d, append(s.order, d)
		s.scan(d, runs, 0)
		advise("b", 3, 10)
		if i == 1 {
			if got := plan(s, 1, 100); len(got) > 0 {
				t.Fatalf("b cannot move: %v", got)
			}
		}
		advise("a", 1, 100)
		if plans[i] = plan(s, 1, 8); len(plans[i]) != 3 {
			t.Fatalf("a moves with b and c: %v", plans[i])
		}
	}
	if !slices.Equal(plans[0], plans[1]) {
		t.Errorf("%v on its own, %v after another plan", plans[0], plans[1])
	}
}

// What a service remembers of earlier plans may save time but never change a plan,
// as a restart forgets it.
func TestPlanDoesNotDependOnEarlierOnes(t *testing.T) {
	defer func(e effort) { efforts = e }(efforts)
	bundles, stuck := 0, 0
	for seed := range uint64(400) {
		rng := rand.New(rand.NewPCG(seed, 8))
		day, slots := int64(rng.IntN(5)), 1+rng.IntN(40)
		efforts.alone = []int{-1, 100_000}[seed%2]
		s := knottyState(t, seed)
		want := plan(s, day, slots)
		for _, d := range s.order {
			var own []upgrade
			for _, u := range want {
				if u.DeploymentID == d.ID {
					own = append(own, u)
				}
			}
			if slices.ContainsFunc(own, func(u upgrade) bool { return !rule3(s, d, day, []upgrade{u}) }) {
				bundles++
			}
			if len(own) < len(counted(d, day)) && slotsOf(want) < slots {
				stuck++
			}
		}
		s = knottyState(t, seed)
		plan(s, int64(rng.IntN(5)), 1+rng.IntN(20))
		if got := plan(s, day, slots); !slices.Equal(got, want) {
			t.Fatalf("seed %d, day %d, %d slots:\n%v after other plans\n%v on its own", seed, day, slots, got, want)
		}
	}
	if bundles < 500 || stuck < 100 {
		t.Errorf("the fleets are too easy: %d bundles, %d deployments that stay exposed", bundles, stuck)
	}
}

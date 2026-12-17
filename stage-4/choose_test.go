package main

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// The fewest upgrades for each release, against trying every set. What it finds
// is allowed, and finding it again gives the same.
func TestSmallest(t *testing.T) {
	found, none := [5]int{}, 0
	for seed := range uint64(3000) {
		s := demandingState(t, rand.New(rand.NewPCG(seed, 11)))
		for _, d := range s.order {
			f := d.fitOf(s.requirementTable())
			fewest := map[step]int{} // by brute force
			var walk func(i, moved int, to []int)
			walk = func(i, moved int, to []int) {
				if i < len(to) {
					for release := f.running[i]; release < len(f.table.releases[f.number[i]]); release++ {
						to[i] = release
						walk(i+1, moved+min(release-f.running[i], 1), to)
					}
					to[i] = f.running[i]
					return
				}
				if !f.allows(to) {
					return
				}
				for n, release := range to {
					if at := (step{n, release}); release != f.running[n] && (fewest[at] == 0 || moved < fewest[at]) {
						fewest[at] = moved
					}
				}
			}
			walk(0, 0, slices.Clone(f.running))
			for i := range f.number {
				for release := f.running[i] + 1; release < len(f.table.releases[f.number[i]]); release++ {
					small := f.smallest(i, release)
					if len(small.to) != fewest[step{i, release}] {
						t.Fatalf("seed %d: %v for %d of package %d, want %d upgrades", seed, small.to, release, i, fewest[step{i, release}])
					}
					if small.to == nil {
						none++
						continue
					}
					found[len(small.to)]++
					if small.to[0] != (step{i, release}) || !f.allows((&offer{steps: small.to}).over(f.running)) {
						t.Fatalf("seed %d: %v is not allowed", seed, small.to)
					}
					if again := f.smallest(i, release); again != small {
						t.Fatal("it must remember")
					}
				}
			}
		}
	}
	if found[1] < 1000 || found[2] < 1000 || found[3] < 300 || none < 1000 {
		t.Errorf("the fleets are too easy: %v by size, %d without", found, none)
	}
}

// trio releases three packages: an upgrade of libz wants api and worker along.
func trio(s *service) {
	for _, v := range []string{"1.0.0", "2.0.0"} {
		s.releaseOf(wren, "libz", v, 0)
	}
	for _, name := range []string{"api", "worker"} {
		s.releaseOf(wren, name, "1.0.0", 0, "libz - 2.0.0")
		s.releaseOf(wren, name, "2.0.0", 0, "libz 2.0.0 -")
	}
	s.adviseIn(wren, "libz", "A", 80, 0, below("2.0.0"))
}

func running1(names ...string) string {
	list := ""
	for _, name := range names {
		list += "," + runs(wren, name, "1.0.0")
	}
	return "[" + list[1:] + "]"
}

func (s *service) planned(day, slots int) string {
	s.t.Helper()
	got := s.post("/plans", "O", fmt.Sprintf(`{"day":%d,"slots":%d}`, day, slots))
	s.want(got, 201, "")
	return got.raw
}

// The slots of a set serve every deployment that can take it, also one that could
// as well wait, and one that needs only a part of it.
func TestSetIsShared(t *testing.T) {
	s := start(t)
	trio(s)
	s.want(s.post("/deployments/d1/changes", "O", `{"day":0,"windows":[0],"criticality":5}`), 200, "")
	s.want(s.post("/deployments/d2/changes", "O", `{"day":0,"windows":[0,1,2,3,4,5,6],"criticality":1}`), 200, "")
	s.want(s.post("/deployments/d3/changes", "O", `{"day":0,"windows":[0,1,2,3,4,5,6],"criticality":1}`), 200, "")
	s.scan("d1", 0, running1("api", "libz", "worker"))
	s.scan("d2", 0, running1("api", "libz", "worker"))
	s.scan("d3", 0, running1("api", "libz"))
	got := s.planned(0, 3)
	for _, want := range []string{
		move("d1", wren, "api", "2.0.0"), move("d1", wren, "libz", "2.0.0"), move("d1", wren, "worker", "2.0.0"),
		move("d2", wren, "api", "2.0.0"), move("d2", wren, "libz", "2.0.0"), move("d2", wren, "worker", "2.0.0"),
		move("d3", wren, "api", "2.0.0"), move("d3", wren, "libz", "2.0.0"),
	} {
		if !contains(t, got, want) {
			t.Errorf("%s does not have %s", got, want)
		}
	}
}

// What a choice is worth: all deployments that it helps, those that need only
// some of its slots as well; and less where a deployment has it already.
func TestWorthOfAChoice(t *testing.T) {
	s := start(t)
	trio(s)
	for _, d := range []string{"d1", "d2", "d3"} {
		s.want(s.post("/deployments/"+d+"/changes", "O", `{"day":0,"windows":[0],"criticality":2}`), 200, "")
	}
	s.scan("d1", 0, running1("api", "libz", "worker"))
	s.scan("d2", 0, running1("api", "libz"))
	s.scan("d3", 0, running1("libz"))
	groups, bundles := findGroups(s.v.state, 0)
	d := &draft{bundles: bundles, count: newSlotCount(), slots: 9, paid: make([]releaseSet, len(s.v.state.requirementTable().releases))}
	m := d.newMarket(groups, make([]float64, horizon))
	if len(m.choices) != 3 {
		t.Fatalf("%d choices, want 3", len(m.choices))
	}
	byslots := map[int]*choice{}
	for _, c := range m.choices {
		byslots[len(c.slots)] = c
	}
	one := m.worth(byslots[1], nil)
	if one <= 0 || m.worth(byslots[2], nil) != 2*one || m.worth(byslots[3], nil) != 3*one {
		t.Errorf("worth %v, %v and %v, want one, two and three times the same", one, m.worth(byslots[2], nil), m.worth(byslots[3], nil))
	}
	var taken []*offer
	m.worth(byslots[2], &taken)
	for _, o := range taken {
		o.bundle.to = o.over(o.bundle.to)
	}
	if got := m.worth(byslots[3], nil); len(taken) != 2 || got != one {
		t.Errorf("%d took the smaller one and the larger is worth %v more, want 2 and %v", len(taken), got, one)
	}
}

func TestScoreIsForTheSlots(t *testing.T) {
	if scoreOf(10, 1) != 10 || scoreOf(10, 2) >= 10 || scoreOf(10, 2) <= 5 || scoreOf(10, 3) >= scoreOf(10, 2) || scoreOf(0, 0) != 0 || scoreOf(1, 0) <= 1e9 {
		t.Error("more slots have to be worth more, but less than in proportion")
	}
}

// Of the releases that were bought, every deployment goes to the one that saves
// it most, and to the newest of equals, whichever came first.
func TestDeliverBestOfBought(t *testing.T) {
	for _, newerIsWorse := range []bool{false, true} {
		s := start(t)
		s.releaseIn(heron, "libz", 0, "1.0", "1.1", "1.2")
		s.adviseIn(heron, "libz", "A", 80, 0, below("1.1"))
		want := "1.2"
		if newerIsWorse {
			s.adviseIn(heron, "libz", "B", 20, 0, `[{"introduced":"1.2","fixed":null}]`)
			want = "1.1"
		}
		for _, d := range []string{"d1", "d2"} {
			s.want(s.post("/deployments/"+d+"/changes", "O", `{"day":0,"windows":[0]}`), 200, "")
			s.scan(d, 0, `[`+runs(heron, "libz", "1.0")+`]`)
		}
		_, bundles := findGroups(s.v.state, 0)
		d := &draft{bundles: bundles, count: newSlotCount(), slots: 2, paid: make([]releaseSet, 1)}
		bundles[0].to[0], bundles[1].to[0] = 1, 2
		(&market{draft: d, takers: []*job{bundles[0].jobs[0], bundles[1].jobs[0]}}).deliver()
		if len(d.upgrades) != 2 || d.upgrades[0].Version.text != want || d.upgrades[1].Version.text != want || d.count.taken != 1 {
			t.Errorf("%v in %d slots, want both to %s in 1", d.upgrades, d.count.taken, want)
		}
	}
}

// A service that has run for long and one that has just been started give the
// same plans, also when the searches give up (R21).
func TestSamePlansAfterRestartOnAHardFleet(t *testing.T) {
	defer func(e effort) { efforts = e }(efforts)
	efforts = effort{2000, 6000, 12000, 1000, 500}
	hard := 0
	for seed := range uint64(6) {
		rng := rand.New(rand.NewPCG(seed, 12))
		long, fresh := start(t), start(t)
		both := func(do func(s *service)) { do(long); do(fresh) }
		const packages, versions = 10, 8
		for p := range packages {
			for v := range versions {
				var requires []string
				for _, other := range rng.Perm(packages)[:3] {
					if low := 2 + rng.IntN(versions-4); other != p && v >= 2 {
						requires = append(requires, fmt.Sprintf("p%d 1.%d.0 1.%d.0", other, low, low+3))
					}
				}
				both(func(s *service) { s.releaseOf(wren, fmt.Sprintf("p%d", p), fmt.Sprintf("1.%d.0", v), 0, requires...) })
			}
			both(func(s *service) {
				s.adviseIn(wren, fmt.Sprintf("p%d", p), fmt.Sprintf("A%d", p), 10*p+5, 0, below("1.2.0"))
			})
		}
		for _, d := range []string{"d1", "d2", "d3"} {
			list := ""
			for p := range packages {
				list += "," + runs(wren, fmt.Sprintf("p%d", p), fmt.Sprintf("1.%d.0", rng.IntN(2)))
			}
			both(func(s *service) {
				s.want(s.post("/deployments/"+d+"/changes", "O", `{"day":0,"windows":[0,1,2,3,4,5,6]}`), 200, "")
				s.scan(d, 0, "["+list[1:]+"]")
			})
		}
		for day := range 6 {
			slots := 3 + rng.IntN(12)
			if newDraft(long.v.state, int64(day), slots).end != settled {
				hard++
			}
			fresh.restart()
			if a, b := long.planned(day, slots), fresh.planned(day, slots); a != b {
				t.Fatalf("seed %d, day %d, %d slots:\n%s\nafter a restart\n%s", seed, day, slots, a, b)
			}
		}
	}
	if hard < 5 {
		t.Errorf("only %d hard plans", hard)
	}
}

// The same for a set that only the slots left over buy.
func TestLeftOverSlotsAreShared(t *testing.T) {
	s := start(t)
	trio(s)
	for _, d := range []string{"d1", "d2", "d3"} {
		s.want(s.post("/deployments/"+d+"/changes", "O", `{"day":0,"windows":[0]}`), 200, "")
		s.scan(d, 0, running1("api", "libz", "worker"))
	}
	groups, bundles := findGroups(s.v.state, 0)
	d := &draft{bundles: bundles, count: newSlotCount(), slots: 3, paid: make([]releaseSet, len(s.v.state.requirementTable().releases))}
	d.closeRest(groups)
	if d.count.taken != 3 || len(d.upgrades) != 3 {
		t.Fatalf("%v, want the set of one deployment", d.upgrades)
	}
	if left := d.ride(groups, efforts.ride); len(d.upgrades) != 9 || left >= efforts.ride {
		t.Errorf("%v, want it for all three", d.upgrades)
	}
}

// Whatever has a slot, those who take it keep rule 3, pay nothing, have each
// package upgraded once, and do not expect to be worse off.
func TestRide(t *testing.T) {
	sets := 0
	for seed := range uint64(20000) {
		rng := rand.New(rand.NewPCG(seed, 13))
		s := demandingState(t, rng)
		groups, bundles := findGroups(s, 0)
		d := &draft{bundles: bundles, count: newSlotCount(), paid: make([]releaseSet, len(s.requirementTable().releases))}
		for i, releases := range s.requirementTable().releases {
			d.paid[i] = make(releaseSet, wordsFor(len(releases)))
			for n, r := range releases {
				if rng.IntN(2) == 0 && r.Ecosystem != plain {
					d.paid[i].add(n)
					d.count.add(r.packageID, r.version)
				}
			}
		}
		paid := d.count.taken
		d.ride(groups, efforts.ride)
		if d.count.taken != paid {
			t.Fatalf("seed %d: %d slots were paid for, and it took %d", seed, paid, d.count.taken)
		}
		own := map[string][]upgrade{}
		for _, u := range d.upgrades {
			if slices.ContainsFunc(own[u.DeploymentID], func(o upgrade) bool { return o.packageID == u.packageID }) {
				t.Fatalf("seed %d: %s of %s is upgraded twice", seed, u.Name, u.DeploymentID)
			}
			own[u.DeploymentID] = append(own[u.DeploymentID], u)
		}
		for _, b := range bundles {
			if !b.fit.allows(b.to) {
				t.Fatalf("seed %d: rule 3 does not allow %v", seed, b.to)
			}
			saves, alone := 0.0, true
			for i, release := range b.to {
				if release != b.fit.running[i] {
					saves += b.jobs[i].saves(release)
					alone = alone && b.fit.goes(i, release, b.fit.running)
				}
			}
			if saves < -tiny {
				t.Fatalf("seed %d: it costs %v", seed, -saves)
			}
			if !alone {
				sets++
			}
		}
	}
	if sets < 300 {
		t.Errorf("only %d sets", sets)
	}
}

// Looking at what an offer upgrades has to give the same as looking at everything.
func TestOfferGoesWith(t *testing.T) {
	seen := map[bool]int{}
	for seed := range uint64(4000) {
		s := demandingState(t, rand.New(rand.NewPCG(seed, 14)))
		_, bundles := findGroups(s, 0)
		for _, b := range bundles {
			var offers []*offer
			for _, j := range b.jobs {
				if j != nil {
					offers = append(offers, j.offers...)
				}
			}
			for _, first := range offers {
				to := first.over(b.fit.running)
				before := slices.Clone(to)
				for _, o := range offers {
					if slices.ContainsFunc(o.steps, func(s step) bool { return to[s.place] != b.fit.running[s.place] && to[s.place] != s.release }) {
						continue // adds leaves these out
					}
					ok := o.goesWith(to)
					if ok != b.fit.allows(o.over(to)) || !slices.Equal(to, before) {
						t.Fatalf("seed %d: %v with %v: %v", seed, o.steps, to, ok)
					}
					seen[ok]++
				}
			}
		}
	}
	if seen[true] < 1000 || seen[false] < 100 {
		t.Errorf("the fleets are too easy: %v", seen)
	}
}

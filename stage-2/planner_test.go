package main

import (
	"fmt"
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
				s.addRelease(id, v)
				s.released(id, v).yanked = rng.IntN(4) == 0
			}
		}
	}
	for i := range 8 {
		d := &deployment{ID: fmt.Sprintf("d%d", i), Criticality: int64(1 + rng.IntN(5)), Windows: []int64{int64(rng.IntN(2)), 2}}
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
				for _, r := range s.releases[id] {
					if slices.Contains(d.Windows, day) && !frozen(d) && !used[place{d.ID, id}] && !r.yanked &&
						r.version.compare(e.version) > 0 && !e.advisory.covers(r.version) {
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

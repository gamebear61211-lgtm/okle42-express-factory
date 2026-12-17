package main

import (
	"fmt"
	"math/rand/v2"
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

// Rules 3 and 4 of §1, checked from their text on random fleets.
func TestPlansKeepTheRules(t *testing.T) {
	for seed := range uint64(300) {
		rng := rand.New(rand.NewPCG(seed, 1))
		s := newState(nil)
		random := func() version { return version{0, uint32(rng.IntN(3)), uint32(rng.IntN(4))} }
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
		day, slots := int64(rng.IntN(4)), rng.IntN(16)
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
}

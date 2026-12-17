package main

import (
	"cmp"
	"slices"
	"strings"
)

type upgrade struct {
	DeploymentID string  `json:"deployment_id"`
	Package      string  `json:"package"`
	Version      version `json:"version"`
}

// plan chooses the upgrades of a day with the starting policy of §14: the
// heaviest open exposures first, each closed by the oldest newer release that
// closes it.
func plan(s *state, day int64, slots int) []upgrade {
	type candidate struct {
		deployment *deployment
		exposure   exposure
		weight     int64
		target     version
	}
	type question struct {
		advisory *advisory
		version  version
	}
	type result struct {
		target version
		found  bool
	}
	known := map[question]result{}
	var candidates []candidate
	for _, d := range s.order {
		if !d.windowed(day) {
			continue
		}
		for _, e := range d.open {
			q := question{e.advisory, e.version}
			r, ok := known[q]
			if !ok {
				r.target, r.found = s.oldestClosing(e)
				known[q] = r
			}
			if r.found {
				candidates = append(candidates, candidate{d, e, e.weight(d.Criticality, day), r.target})
			}
		}
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(b.weight, a.weight),
			strings.Compare(a.deployment.ID, b.deployment.ID),
			strings.Compare(a.exposure.advisory.ID, b.exposure.advisory.ID))
	})

	upgrades := []upgrade{}
	type place struct{ deployment, name string }
	used := map[place]bool{}
	for _, c := range candidates {
		if len(upgrades) == slots {
			break
		}
		p := place{c.deployment.ID, c.exposure.advisory.Package}
		if !used[p] {
			used[p] = true
			upgrades = append(upgrades, upgrade{p.deployment, p.name, c.target})
		}
	}
	return upgrades
}

// oldestClosing finds the oldest release newer than the running version that
// closes an exposure.
func (s *state) oldestClosing(e exposure) (version, bool) {
	for _, v := range s.releases[e.advisory.Package] {
		if v.compare(e.version) > 0 && !e.advisory.covers(v) {
			return v, true
		}
	}
	return version{}, false
}

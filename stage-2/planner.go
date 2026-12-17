package main

import (
	"cmp"
	"slices"
	"strings"
)

type upgrade struct {
	DeploymentID string `json:"deployment_id"`
	packageID
	Version version `json:"version"`
}

// slotCount counts the slots that upgrades take. The upgrades of one package to
// the same version share one, except in plain, where each takes its own.
type slotCount struct {
	taken  int
	shared map[slotGroup]bool
}

type slotGroup struct {
	id  packageID
	key string // the version's, so that every way of writing it is one group
}

func newSlotCount() *slotCount { return &slotCount{shared: map[slotGroup]bool{}} }

// joins reports whether an upgrade would share a slot that is already taken.
func (c *slotCount) joins(id packageID, v version) bool {
	return id.Ecosystem != plain && c.shared[slotGroup{id, v.key}]
}

func (c *slotCount) add(id packageID, v version) {
	if !c.joins(id, v) {
		c.taken++
		c.shared[slotGroup{id, v.key}] = true
	}
}

// upgradesFrom lists the releases a plan may upgrade a running version to,
// oldest first: the newer ones that are not yanked.
func upgradesFrom(releases []release, running version) []version {
	i, found := findRelease(releases, running)
	if found {
		i++
	}
	var targets []version
	for _, r := range releases[i:] {
		if !r.yanked {
			targets = append(targets, r.version)
		}
	}
	return targets
}

// plan chooses the upgrades of a day with the starting policy of stage 2: the
// heaviest open exposures first, each closed by the oldest release that closes
// it and for which there is a slot.
func plan(s *state, day int64, slots int) []upgrade {
	type candidate struct {
		deployment *deployment
		exposure   exposure
		weight     int64
	}
	var candidates []candidate
	for _, d := range s.order {
		if d.plannable(day) {
			for _, e := range d.open {
				candidates = append(candidates, candidate{d, e, e.weight(d.Criticality, day)})
			}
		}
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(b.weight, a.weight),
			strings.Compare(a.deployment.ID, b.deployment.ID),
			strings.Compare(a.exposure.advisory.ID, b.exposure.advisory.ID))
	})

	type question struct {
		advisory *advisory
		key      string
	}
	closing := map[question][]version{} // the targets that close an exposure
	type place struct {
		deployment string
		id         packageID
	}
	used := map[place]bool{}
	count := newSlotCount()
	upgrades := []upgrade{}
	for _, c := range candidates {
		id := c.exposure.advisory.packageID
		p := place{c.deployment.ID, id}
		if used[p] {
			continue
		}
		q := question{c.exposure.advisory, c.exposure.version.key}
		targets, known := closing[q]
		if !known {
			targets = slices.DeleteFunc(upgradesFrom(s.releases[id], c.exposure.version), c.exposure.advisory.covers)
			closing[q] = targets
		}
		for _, v := range targets {
			if count.taken < slots || count.joins(id, v) {
				count.add(id, v)
				used[p] = true
				upgrades = append(upgrades, upgrade{p.deployment, id, v})
				break
			}
		}
	}
	return upgrades
}

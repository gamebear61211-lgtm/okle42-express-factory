package main

import (
	"encoding/json"
	"fmt"
)

// What became of earlier plans. A team may fail to carry out an upgrade, and a
// scan may arrive late, so an upgrade that no scan shows is either still to do or
// done already. In both cases a slot of today does more for a deployment without
// such a doubt. The planner multiplies what its upgrades are worth by a trust.

const (
	// unseenTrust is for a deployment with a planned upgrade that no scan of a
	// later day has told about yet. It may have failed, or the report is late and
	// an upgrade would change nothing. Values from 0.15 to 0.55 plan about equally
	// well.
	unseenTrust = 0.35
	// When nothing shows of what a team was to do on the last day it had a plan,
	// and that was at least teamUpgrades upgrades, the team is probably not
	// working at all. Its trust is idleTrust at the next plan and grows evenly with
	// each one after, to be whole again after idlePlans of them.
	idleTrust    = 0.2
	idlePlans    = 3
	teamUpgrades = 2
)

// madePlan is what a plan asked for.
type madePlan struct {
	day   int64
	parts []planPart // one for each deployment
}

// planPart is the upgrades of one deployment in a plan. They are all newer than
// what it ran at that time, so nothing shows of them while its last scan is the
// one that the plan went by. That spares most of the looking: a plan can have
// thousands of upgrades, and many can follow without a scan in between.
type planPart struct {
	*deployment
	upgrades []*upgrade
	scan     *int64 // its LastScanDay then, which each scan replaces
}

// remember keeps a plan for as long as a later one can ask about it.
func (s *state) remember(day int64, upgrades []upgrade) {
	p := madePlan{day: day}
	place := map[string]int{} // in parts, by deployment
	for n := range upgrades {
		u := &upgrades[n]
		i, known := place[u.DeploymentID]
		if !known {
			i = len(p.parts)
			place[u.DeploymentID] = i
			d := s.deployments[u.DeploymentID]
			p.parts = append(p.parts, planPart{deployment: d, scan: d.LastScanDay})
		}
		p.parts[i].upgrades = append(p.parts[i].upgrades, u)
	}
	s.made = append(s.made, p)
	for len(s.made) > idlePlans && s.made[0].day < day-maxLag {
		s.made = s.made[1:]
	}
}

// shown counts the upgrades that are known to be done: the deployment runs what
// they lead to, or something newer.
func (p *planPart) shown() int {
	if p.scan == p.LastScanDay {
		return 0
	}
	n := 0
	for _, u := range p.upgrades {
		if v, runs := p.runs(u.packageID); runs && v.compare(u.Version) >= 0 {
			n++
		}
	}
	return n
}

// trust is what an upgrade today is worth, as a share of what it would be if it
// were certain to be needed and carried out, for each deployment in order.
func (s *state) trust(day int64) []float64 {
	idle := map[string]float64{} // by team, 1 when it works
	for back := 1; back <= min(idlePlans, len(s.made)); back++ {
		asked, done := map[string]int{}, map[string]int{}
		parts := s.made[len(s.made)-back].parts
		for i := range parts {
			p := &parts[i]
			if _, known := idle[p.TeamID]; !known {
				asked[p.TeamID] += len(p.upgrades)
				done[p.TeamID] += p.shown()
			}
		}
		for team, n := range asked {
			if done[team] > 0 {
				idle[team] = 1
			} else if n >= teamUpgrades {
				idle[team] = idleTrust + (1-idleTrust)*float64(back-1)/idlePlans
			}
		}
	}
	unseen := map[*deployment]bool{}
	for _, made := range s.made {
		if made.day < day-maxLag {
			continue
		}
		for i := range made.parts {
			p := &made.parts[i]
			if last := p.LastScanDay; (last == nil || *last <= made.day) && !unseen[p.deployment] && p.shown() < len(p.upgrades) {
				unseen[p.deployment] = true
			}
		}
	}
	trust := make([]float64, len(s.order))
	for i, d := range s.order {
		trust[i] = 1
		if t, known := idle[d.TeamID]; known && t < 1 {
			trust[i] = t
		} else if unseen[d] {
			trust[i] = unseenTrust
		}
	}
	return trust
}

// recall reads the upgrades of a plan from its recorded answer, which the service
// of any stage may have given.
func (r *planRequest) recall(response []byte) error {
	var answer struct {
		Plan struct {
			Upgrades []struct {
				DeploymentID string `json:"deployment_id"`
				Ecosystem    string
				Package      string
				Version      string
			}
		}
	}
	if err := json.Unmarshal(response, &answer); err != nil {
		return err
	}
	for _, u := range answer.Plan.Upgrades {
		if u.Ecosystem == "" { // in stage 1 all are
			u.Ecosystem = plain
		}
		v, ok := parseVersion(u.Ecosystem, u.Version)
		if !ok {
			return fmt.Errorf("a plan has the version %q", u.Version)
		}
		r.upgrades = append(r.upgrades, upgrade{u.DeploymentID, packageID{u.Ecosystem, u.Package}, v})
	}
	return nil
}

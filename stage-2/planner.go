package main

import (
	"cmp"
	"math"
	"slices"
	"strings"
)

// The planner schedules upgrades over the coming weeks and makes today's share
// of that schedule the plan.
//
//  1. Every package a deployment runs is a job when a newer release is expected
//     to weigh less. What a release weighs is the sum, over the days of the
//     horizon, of the expected weights of the advisories that cover it.
//  2. Doing a job on one of the deployment's window days saves the difference
//     from that day on.
//  3. Every day gets a price for a slot, at which the jobs that want the day
//     just fit its slots.
//  4. Today goes to the jobs that lose most by waiting for a later day.
//  5. Slots that are left go to whatever else would close an open exposure
//     (rule 4 of §1).

const (
	// horizon is how many days ahead the planner weighs. Four weeks give every
	// deployment, whatever its windows, at least four chances.
	horizon = 28
	// futureShare is the part of a later day's slots the schedule may use. The
	// rest is for advisories and exploits that nobody knows of yet.
	futureShare = 0.7
	// meanDaysToExploit is how long after publication an advisory that will be
	// exploited is taken to be flagged, on average.
	meanDaysToExploit = 10.0
	// exploitedFactor and overdueFactor are the factors of §11.
	exploitedFactor = 10
	overdueFactor   = 5
	// priceRounds bounds the search for prices. It usually settles sooner.
	priceRounds = 60
	// maxTargets is how many releases the planner compares for one job, the
	// most promising first. It keeps a package with thousands of them cheap.
	maxTargets = 32
)

type upgrade struct {
	DeploymentID string  `json:"deployment_id"`
	Package      string  `json:"package"`
	Version      version `json:"version"`
}

// plan chooses the upgrades of a day. It depends on the state, the day and the
// slots only, and goes through everything in a fixed order, so the same
// question always has the same answer.
func plan(s *state, day int64, slots int) []upgrade {
	outlooks := map[string]*outlook{}
	for name := range s.releases {
		outlooks[name] = newOutlook(s, name, day)
	}
	jobs := findJobs(s, outlooks, day)
	upgrades := pickToday(jobs, dayPrices(jobs, futureSlots(s, day, slots)), slots)
	return closeRest(s, outlooks, upgrades, day, slots)
}

// threat is what an advisory is expected to do over the horizon.
type threat struct {
	advisory *advisory
	// before[k] is the expected weight of the first k days, for criticality 1
	// and never overdue.
	before [horizon + 1]float64
	covers []bool // by release
	// lastClear is the newest release it does not cover, or -1.
	lastClear int
	// awaitsFix: it covers the newest release but names a version that fixes
	// it, so that version is probably about to be released.
	awaitsFix bool
}

// expectedFactor is the expected exploit factor of an advisory on a day k days
// from now. likelihood says whether it will ever be exploited; the longer it
// has not been, the less likely it still will.
func expectedFactor(a *advisory, day int64, k int) float64 {
	if a.ExploitedDay != nil {
		return exploitedFactor
	}
	ever := float64(a.Likelihood) / 1000
	notYet := math.Exp(-float64(day-a.PublishedDay) / meanDaysToExploit)
	byThen := ever * notYet * (1 - math.Exp(-float64(k)/meanDaysToExploit)) / (1 - ever + ever*notYet)
	return 1 + (exploitedFactor-1)*byThen
}

// from is the expected weight from day k on of an exposure that is overdue
// from day late on.
func (t *threat) from(k, late int) float64 {
	return t.before[horizon] - t.before[k] +
		(overdueFactor-1)*(t.before[horizon]-t.before[max(k, late)])
}

// lateFrom is the first day of the horizon on which an exposure with a fix-by
// day is overdue, or horizon when none is.
func lateFrom(fixBy, day int64) int {
	return int(min(max(fixBy+1-day, 0), horizon))
}

// outlook is what the planner expects of one package.
type outlook struct {
	releases []version
	threats  []threat
	// promising orders the releases by what they would weigh if every exposure
	// to them were new, lightest first and then newest.
	promising []int
}

func newOutlook(s *state, name string, day int64) *outlook {
	o := &outlook{releases: s.releases[name], threats: make([]threat, len(s.byPackage[name]))}
	newest := len(o.releases) - 1
	asNew := make([]float64, len(o.releases))
	for i, a := range s.byPackage[name] {
		t := &o.threats[i]
		*t = threat{advisory: a, covers: make([]bool, len(o.releases)), lastClear: -1}
		for k := range horizon {
			t.before[k+1] = t.before[k] + float64(a.Severity)*expectedFactor(a, day, k)
		}
		weight := t.from(0, lateFrom(day+daysToFix(a.Severity), day))
		for j, v := range o.releases {
			if t.covers[j] = a.covers(v); t.covers[j] {
				asNew[j] += weight
			} else {
				t.lastClear = j
			}
		}
		t.awaitsFix = slices.ContainsFunc(a.Ranges, func(r versionRange) bool {
			return r.Fixed != nil && r.contains(o.releases[newest])
		})
	}
	for j := range o.releases {
		o.promising = append(o.promising, j)
	}
	slices.SortFunc(o.promising, func(a, b int) int {
		return cmp.Or(cmp.Compare(asNew[a], asNew[b]), cmp.Compare(b, a))
	})
	return o
}

func (o *outlook) index(v version) int {
	i, _ := slices.BinarySearchFunc(o.releases, v, version.compare) // only releases are run
	return i
}

// lateness is lateFrom for a deployment's exposure to each threat: the open
// one, or the one that an upgrade today would open.
func (o *outlook) lateness(d *deployment, day int64) []int {
	late := make([]int, len(o.threats))
	for i := range o.threats {
		a := o.threats[i].advisory
		fixBy := day + daysToFix(a.Severity)
		if j, open := d.openAdvisory(a.ID); open {
			fixBy = d.open[j].fixBy
		}
		late[i] = lateFrom(fixBy, day)
	}
	return late
}

// weight is what running a release from day k on is expected to weigh, for
// criticality 1.
func (o *outlook) weight(release, k int, late []int) float64 {
	sum := 0.0
	for i := range o.threats {
		if o.threats[i].covers[release] {
			sum += o.threats[i].from(k, late[i])
		}
	}
	return sum
}

// lightest finds the release newer than the running one that is expected to
// weigh least, among those allowed, or -1. On a tie it is the newest, which the
// next advisory is least likely to cover.
func (o *outlook) lightest(running int, late []int, allowed func(release int) bool) int {
	best, bestWeight, compared := -1, 0.0, 0
	for _, j := range o.promising {
		if j <= running || !allowed(j) {
			continue
		}
		w := o.weight(j, 0, late)
		if best < 0 || w < bestWeight || w == bestWeight && j > best {
			best, bestWeight = j, w
		}
		if compared++; compared == maxTargets {
			break
		}
	}
	return best
}

// job is an upgrade worth making at some time.
type job struct {
	upgrade
	days []int // the days of the horizon in the deployment's windows
	// gain[k] is the expected weight saved by doing it on day k.
	gain [horizon]float64
	// followUp[k] is what upgrading on day k to a fix that is still awaited is
	// expected to save on top, for k of 1 and more.
	followUp [horizon]float64
}

func findJobs(s *state, outlooks map[string]*outlook, day int64) []job {
	var jobs []job
	for _, d := range s.order {
		var days []int
		for k := range horizon {
			if d.windowed(day + int64(k)) {
				days = append(days, k)
			}
		}
		for _, p := range d.Packages {
			o := outlooks[p.Package]
			running := o.index(p.Version)
			if running == len(o.releases)-1 {
				continue
			}
			late := o.lateness(d, day)
			target := o.lightest(running, late, func(int) bool { return true })
			if o.weight(running, 0, late) <= o.weight(target, 0, late) {
				continue
			}
			j := job{upgrade: upgrade{d.ID, p.Package, o.releases[target]}, days: days}
			criticality := float64(d.Criticality)
			for _, k := range days {
				j.gain[k] = criticality * (o.weight(running, k, late) - o.weight(target, k, late))
				for i := range o.threats {
					if t := &o.threats[i]; k > 0 && t.awaitsFix && t.covers[running] {
						j.followUp[k] += criticality * t.from(k, late[i])
					}
				}
			}
			jobs = append(jobs, j)
		}
	}
	return jobs
}

// futureSlots is how many upgrades each day of the horizon is taken to allow.
// A later day is expected to have the slots its weekday had last.
func futureSlots(s *state, day int64, slots int) []int {
	capacity := make([]int, horizon)
	capacity[0] = slots
	for k := 1; k < horizon; k++ {
		expected := int64(slots)
		for past := day + int64(k%7) - 7; k%7 != 0 && past >= 0 && past >= day-horizon; past -= 7 {
			if n, planned := s.planned[past]; planned {
				expected = n
				break
			}
		}
		capacity[k] = int(math.Ceil(futureShare * float64(expected)))
	}
	return capacity
}

// dayPrices finds a price for a slot on each day at which the jobs that gain
// most by taking that day, rather than their best other day, just fit it.
func dayPrices(jobs []job, capacity []int) []float64 {
	price := make([]float64, horizon)
	bids := make([][]float64, horizon)
	largest := 0.0
	for i := range jobs {
		if j := &jobs[i]; len(j.days) > 0 {
			largest = max(largest, j.gain[j.days[0]])
		}
	}
	for range priceRounds {
		for k := range bids {
			bids[k] = bids[k][:0]
		}
		for i := range jobs {
			j := &jobs[i]
			best, second, bestDay := 0.0, 0.0, -1
			for _, k := range j.days {
				if net := j.gain[k] - price[k]; net > best {
					best, second, bestDay = net, best, k
				} else if net > second {
					second = net
				}
			}
			for _, k := range j.days {
				other := best
				if k == bestDay {
					other = second
				}
				if j.gain[k] > other {
					bids[k] = append(bids[k], j.gain[k]-other)
				}
			}
		}
		settled := true
		for k, b := range bids {
			clearing := 0.0
			if len(b) > capacity[k] {
				clearing = nthLargest(b, capacity[k])
			}
			// Going half the way keeps days from trading places for ever.
			step := (clearing - price[k]) / 2
			price[k] += step
			settled = settled && math.Abs(step) <= largest/2000
		}
		if settled {
			break
		}
	}
	return price
}

// nthLargest returns the number that n others in the list come before when it
// is sorted from the largest down. It reorders the list, and takes a fraction of
// the time of sorting it.
func nthLargest(list []float64, n int) float64 {
	low, high := 0, len(list)-1
	for low < high {
		pivot := list[(low+high)/2]
		i, j := low, high
		for i <= j {
			for list[i] > pivot {
				i++
			}
			for list[j] < pivot {
				j--
			}
			if i <= j {
				list[i], list[j] = list[j], list[i]
				i++
				j--
			}
		}
		if n <= j {
			high = j
		} else if n >= i {
			low = i
		} else {
			break
		}
	}
	return list[n]
}

// lossByWaiting is what a job loses when it is not done today but on its best
// later day. For a package whose fix is still awaited, doing it today takes a
// second slot for the fix, while waiting lets one slot do both.
func (j *job) lossByWaiting(price []float64) float64 {
	second, wait := 0.0, 0.0
	for _, k := range j.days[1:] {
		second = max(second, j.followUp[k]-price[k])
		wait = max(wait, j.gain[k]+j.followUp[k]-price[k])
	}
	return j.gain[0] + second - wait
}

func pickToday(jobs []job, price []float64, slots int) []upgrade {
	type choice struct {
		upgrade upgrade
		loss    float64
	}
	var choices []choice
	for i := range jobs {
		if j := &jobs[i]; len(j.days) > 0 && j.days[0] == 0 {
			choices = append(choices, choice{j.upgrade, j.lossByWaiting(price)})
		}
	}
	slices.SortFunc(choices, func(a, b choice) int {
		return cmp.Or(cmp.Compare(b.loss, a.loss),
			strings.Compare(a.upgrade.DeploymentID, b.upgrade.DeploymentID),
			strings.Compare(a.upgrade.Package, b.upgrade.Package))
	})
	upgrades := []upgrade{}
	for _, c := range choices[:min(slots, len(choices))] {
		upgrades = append(upgrades, c.upgrade)
	}
	return upgrades
}

// closeRest fills the slots that are left with upgrades that close an open
// exposure although nothing is expected to be gained. Rule 4 of §1 wants them.
func closeRest(s *state, outlooks map[string]*outlook, upgrades []upgrade, day int64, slots int) []upgrade {
	type place struct{ deployment, name string }
	used := map[place]bool{}
	for _, u := range upgrades {
		used[place{u.DeploymentID, u.Package}] = true
	}
	for _, d := range s.order {
		if !d.windowed(day) {
			continue
		}
		for _, p := range d.Packages {
			if len(upgrades) == slots {
				return upgrades
			}
			if used[place{d.ID, p.Package}] {
				continue
			}
			o := outlooks[p.Package]
			running := o.index(p.Version)
			var closable []*threat // the open exposures that some newer release closes
			for i := range o.threats {
				if t := &o.threats[i]; t.covers[running] && t.lastClear > running {
					closable = append(closable, t)
				}
			}
			if len(closable) == 0 {
				continue
			}
			target := o.lightest(running, o.lateness(d, day), func(release int) bool {
				return slices.ContainsFunc(closable, func(t *threat) bool { return !t.covers[release] })
			})
			upgrades = append(upgrades, upgrade{d.ID, p.Package, o.releases[target]})
		}
	}
	return upgrades
}

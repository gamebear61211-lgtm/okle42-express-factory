package main

import (
	"cmp"
	"container/heap"
	"math"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

// The planner schedules upgrades over the coming days and makes today's share
// of that schedule the plan. What a slot buys is a choice: one upgrade in plain,
// or one release of a shared package for every deployment that can take it.
//
//  1. Every package a deployment runs is a job when newer releases exist. What a
//     release weighs is the sum, over the days of the horizon, of the expected
//     weights of the advisories that cover it. Doing the job on one of the
//     deployment's days saves the difference from that day on.
//  2. The jobs of a shared package are one group, which needs one slot on each
//     day it uses. A job in plain is a group of its own.
//  3. Every day gets a price for a slot, at which the groups that want the day
//     just fit its slots.
//  4. Today goes to the choices whose jobs together lose most by waiting for
//     the later days their group would use.
//  5. Whoever can take a choice that was bought takes it, unless it is expected
//     to weigh more than what runs. When requirements rule out what a deployment
//     would take, each of its upgrades brings the others it needs, or is dropped.
//  6. Slots that are left go to whatever else would close an open exposure, with
//     the upgrades that it needs (rule 4 of §1).

const (
	// horizon is how many days ahead the planner weighs. It is more than a week,
	// so that every deployment, whatever its windows, has a later chance.
	horizon = 10
	// meanDaysToExploit is how long after publication an advisory that will be
	// exploited is taken to be flagged, on average.
	meanDaysToExploit = 10.0
	// exploitedFactor and overdueFactor are the factors of §11.
	exploitedFactor = 10
	overdueFactor   = 5
	// The search for prices takes priceRounds rounds, and fewer when there is so
	// much to plan that they would go through more than priceWork days of jobs.
	// It takes minPriceRounds in any case.
	priceRounds    = 20
	minPriceRounds = 6
	priceWork      = 400_000
	// maxTargets is how many releases the planner compares for one job, the
	// most promising first. It keeps a package with thousands of them cheap.
	maxTargets = 8
)

// maxFound is how many sets of upgrades a pool keeps for its other bundles.
const maxFound = 100

// effort is how much work the searches of a plan may do. Looking for upgrades
// that go together can take for ever on a fleet that is made to be hard.
type effort struct {
	take  int // in all for the upgrades the plan wants
	close int // in all for closing exposures with the slots that are left
	last  int // in all for the same, when those slots cannot be filled otherwise
	first int // one search, before the others have had a look
	// alone is how much the searches do without finding anything before they ask
	// the pools first.
	alone int
}

// efforts is a variable for the tests.
var efforts = effort{take: 10_000_000, close: 20_000_000, last: 60_000_000, first: 300_000, alone: 100_000}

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
	if c.joins(id, v) {
		return
	}
	c.taken++
	if id.Ecosystem != plain {
		c.shared[slotGroup{id, v.key}] = true
	}
}

// plan chooses the upgrades of a day. It depends on the state, the day and the
// slots only, and goes through everything in a fixed order, so the same
// question always has the same answer.
func plan(s *state, day int64, slots int) []upgrade { return newDraft(s, day, slots).upgrades }

func newDraft(s *state, day int64, slots int) *draft {
	groups, bundles := findGroups(s, day)
	price := dayPrices(groups, futureSlots(s, day, slots))
	d := &draft{bundles: bundles, upgrades: []upgrade{}, count: newSlotCount(), slots: slots, paid: make([]releaseSet, len(s.requirementTable().releases))}
	d.take(pickChoices(todaysChoices(groups, price), slots))
	d.closeRest(groups)
	return d
}

// threat is what an advisory is expected to do over the horizon.
type threat struct {
	advisory *advisory
	// before[k] is the expected weight of the first k days, for criticality 1
	// and never overdue.
	before [horizon + 1]float64
	covers []bool // by release
	// lastClear is the newest release it does not cover and a plan may use, or -1.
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
	byThen := 1 - math.Exp(-float64(k)/meanDaysToExploit)
	if ever < 1 { // one that is certain to be exploited stays so however old it gets
		byThen = ever * notYet * byThen / (1 - ever + ever*notYet)
	}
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
	releases []release
	threats  []threat
	// promising orders the releases a plan may use by what they would weigh if
	// every exposure to them were new, lightest first and then newest.
	promising []int
}

func newOutlook(s *state, id packageID, day int64) *outlook {
	o := &outlook{releases: s.releases[id], threats: make([]threat, len(s.byPackage[id]))}
	newest := len(o.releases) - 1
	asNew := make([]float64, len(o.releases))
	for i, a := range s.byPackage[id] {
		t := &o.threats[i]
		*t = threat{advisory: a, covers: make([]bool, len(o.releases)), lastClear: -1}
		for _, r := range a.Ranges { // the releases are in order, so a range is a run of them
			first, end := 0, len(o.releases)
			if r.Introduced != nil {
				first, _ = findRelease(o.releases, *r.Introduced)
			}
			if r.Fixed != nil {
				end, _ = findRelease(o.releases, *r.Fixed)
				t.awaitsFix = t.awaitsFix || first <= newest && end > newest
			}
			for j := first; j < end; j++ {
				t.covers[j] = true
			}
		}
		for k := range horizon {
			t.before[k+1] = t.before[k] + float64(a.Severity)*expectedFactor(a, day, k)
		}
		weight := t.from(0, lateFrom(day+daysToFix(a.Severity), day))
		for j, r := range o.releases {
			if t.covers[j] {
				asNew[j] += weight
			} else if !r.yanked {
				t.lastClear = j
			}
		}
	}
	for j, r := range o.releases {
		if !r.yanked {
			o.promising = append(o.promising, j)
		}
	}
	slices.SortFunc(o.promising, func(a, b int) int {
		return cmp.Or(cmp.Compare(asNew[a], asNew[b]), cmp.Compare(b, a))
	})
	return o
}

func (o *outlook) index(v version) int {
	i, _ := findRelease(o.releases, v) // only releases are run
	return i
}

// fixDays lists the fix-by days of a deployment's open exposures by the number
// of their advisory, with 0, which is nobody's fix-by day, for the others.
func fixDays(d *deployment, advisories int) []int64 {
	days := make([]int64, advisories)
	for _, e := range d.open {
		days[e.advisory.number] = e.fixBy
	}
	return days
}

// lateness is lateFrom for a deployment's exposure to each threat: the open
// one, or the one that an upgrade today would open.
func (o *outlook) lateness(fixDays []int64, day int64) []int {
	late := make([]int, len(o.threats))
	for i := range o.threats {
		a := o.threats[i].advisory
		fixBy := fixDays[a.number]
		if fixBy == 0 {
			fixBy = day + daysToFix(a.Severity)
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

// targets lists the releases to compare for a job: those newer than the running
// one, the most promising first.
func (o *outlook) targets(running int) []int {
	targets := make([]int, 0, maxTargets)
	for _, j := range o.promising {
		if j > running {
			if targets = append(targets, j); len(targets) == maxTargets {
				break
			}
		}
	}
	return targets
}

// bundle is the jobs of one deployment, whose upgrades have to go together.
type bundle struct {
	deployment *deployment
	fit        *fit
	jobs       []*job // by package, nil when there is nothing to upgrade to

	// What the plan has for the deployment so far.
	to     []int      // the release each package ends up on
	sets   releaseSet // what can still be added to that, when search is not nil
	search *search
	pool   *pool
	seen   int     // how many of the sets found in the pool it has looked at
	copies [][]int // those that it could take too
}

// pool is the bundles of the deployments that run the same packages, while the
// plan has nothing for them.
type pool struct {
	fits    []*fit
	found   [][]int    // where the upgrades that searches found take a deployment
	sets    releaseSet // what the plan can still add to some of them
	reached releaseSet // what the search found upgrades for
	gaveUp  []int      // by package: how far the search looked without an answer
	search  *search    // nil until it is asked
}

// job is a package of a deployment that has newer releases to go to.
type job struct {
	deployment *deployment
	bundle     *bundle
	place      int // in the bundle
	outlook    *outlook
	running    int
	late       []int
	days       []int // the days of the horizon on which a plan may upgrade it
	targets    []int
	// saved[i] is the expected weight saved by going to targets[i] today.
	saved []float64
	best  int // of targets, the one that saves most
	// gain[k] is the weight saved by going to the best target on day k.
	gain [horizon]float64
	// followUp[k] is what upgrading on day k to a fix that is still awaited is
	// expected to save on top, for k of 1 and more.
	followUp [horizon]float64

	// What the choices bought for today give the job: pickChoices and take keep
	// this, to see quickly what a job has.
	have     float64 // the greatest loss that they spare it
	goes     *choice // the one it takes, if any
	saves    float64 // the weight that this saves
	upgraded bool
}

func (j *job) today() bool { return j.days[0] == 0 }

// group is the jobs that can share a slot: those of one package, or a single
// one in plain.
type group struct {
	id      packageID
	outlook *outlook
	jobs    []*job
}

func (g *group) shared() bool { return g.id.Ecosystem != plain }

// inParallel does n things on all processors. Which one does what must not
// matter: each result has a place of its own.
func inParallel(n int, do func(i int)) {
	const batch = 16 // a single thing can be too little work to hand out
	var taken atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for {
				end := int(taken.Add(batch))
				for i := end - batch; i < min(end, n); i++ {
					do(i)
				}
				if end >= n {
					return
				}
			}
		})
	}
	wg.Wait()
}

// findGroups makes the groups, in the order of their first deployment.
func findGroups(s *state, day int64) ([]*group, []*bundle) {
	known := map[packageID]int{} // where a package's outlook is
	var ids []packageID
	for _, d := range s.order {
		for _, p := range d.Packages {
			if _, found := known[p.packageID]; !found {
				known[p.packageID] = len(ids)
				ids = append(ids, p.packageID)
			}
		}
	}
	outlooks := make([]*outlook, len(ids))
	inParallel(len(ids), func(i int) { outlooks[i] = newOutlook(s, ids[i], day) })

	table := s.requirementTable()
	bundles := make([]*bundle, len(s.order))
	inParallel(len(s.order), func(i int) {
		d := s.order[i]
		var days []int
		for k := range horizon {
			if d.plannable(day + int64(k)) {
				days = append(days, k)
			}
		}
		if len(days) == 0 {
			return
		}
		fixDays := fixDays(d, len(s.advisories))
		b := &bundle{deployment: d, fit: d.fitOf(table), jobs: make([]*job, len(d.Packages))}
		b.to = slices.Clone(b.fit.running)
		bundles[i] = b
		for n, p := range d.Packages {
			if j := newJob(outlooks[known[p.packageID]], d, p.Version, fixDays, days, day); j != nil {
				j.bundle, j.place = b, n
				b.jobs[n] = j
			}
		}
	})

	var groups []*group
	sharing := make([]*group, len(ids))
	for i, d := range s.order {
		if bundles[i] == nil {
			continue
		}
		for n, j := range bundles[i].jobs {
			if j == nil {
				continue
			}
			id := d.Packages[n].packageID
			at := known[id]
			g := sharing[at]
			if g == nil {
				g = &group{id: id, outlook: outlooks[at]}
				groups = append(groups, g)
				if g.shared() {
					sharing[at] = g
				}
			}
			g.jobs = append(g.jobs, j)
		}
	}
	return groups, slices.DeleteFunc(bundles, func(b *bundle) bool { return b == nil })
}

// newJob returns nil when there is nothing to upgrade to.
func newJob(o *outlook, d *deployment, runs version, fixDays []int64, days []int, day int64) *job {
	j := &job{deployment: d, outlook: o, running: o.index(runs), days: days}
	j.targets = o.targets(j.running)
	if len(j.targets) == 0 {
		return nil
	}
	j.late = o.lateness(fixDays, day)
	criticality := float64(d.Criticality)
	now := o.weight(j.running, 0, j.late)
	j.saved = make([]float64, len(j.targets))
	for i, target := range j.targets {
		j.saved[i] = criticality * (now - o.weight(target, 0, j.late))
		if j.saved[i] > j.saved[j.best] {
			j.best = i
		}
	}
	target := j.targets[j.best]
	var stay, move [horizon]float64 // the weights from day k on of not going and of going
	for i := range o.threats {
		t := &o.threats[i]
		if !t.covers[j.running] && !t.covers[target] {
			continue
		}
		for _, k := range days {
			weight := t.from(k, j.late[i])
			if t.covers[j.running] {
				stay[k] += weight
				if t.awaitsFix && k > 0 {
					j.followUp[k] += criticality * weight
				}
			}
			if t.covers[target] {
				move[k] += weight
			}
		}
	}
	for _, k := range days {
		j.gain[k] = criticality * (stay[k] - move[k])
	}
	return j
}

// futureSlots is how many slots each day of the horizon is taken to have: a
// later one as many as its weekday had last.
func futureSlots(s *state, day int64, slots int) []int {
	capacity := make([]int, horizon)
	capacity[0] = slots
	for k := 1; k < horizon; k++ {
		capacity[k] = slots
		for past := day + int64(k%7) - 7; k%7 != 0 && past >= 0 && past >= day-28; past -= 7 {
			if n, planned := s.planned[past]; planned {
				capacity[k] = int(n)
				break
			}
		}
	}
	return capacity
}

// dayPrices finds a price for a slot on each day at which the groups that would
// lose most without that day just fit it.
func dayPrices(groups []*group, capacity []int) []float64 {
	price := make([]float64, horizon)
	bids := make([][]float64, horizon)
	parts := make([][horizon]float64, len(groups))
	for range rounds(groups) {
		inParallel(len(groups), func(i int) { parts[i] = groups[i].bids(price) })
		for k := range bids {
			bids[k] = bids[k][:0]
			for i := range parts {
				if bid := parts[i][k]; bid > 0 {
					bids[k] = append(bids[k], bid)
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
			settled = settled && math.Abs(step) <= price[k]/1000
		}
		if settled {
			break
		}
	}
	return price
}

// rounds is how many rounds the search for prices takes. It goes by the size of
// the question and not by a clock, so that the same question has one answer.
func rounds(groups []*group) int {
	work := 0
	for _, g := range groups {
		for _, j := range g.jobs {
			work += len(j.days)
		}
	}
	return max(minPriceRounds, min(priceRounds, priceWork/max(work, 1)))
}

// bids is what the group would pay for a slot on each day: what its jobs would
// lose without it.
func (g *group) bids(price []float64) (bids [horizon]float64) {
	var chosen [horizon]bool
	shared := g.shared()
	if shared {
		chosen = g.chooseDays(price, 0)
	}
	for _, j := range g.jobs {
		// The best day and the second best, among the days that the job may use.
		best, second, bestDay := 0.0, 0.0, -1
		for _, k := range j.days {
			net := j.gain[k]
			if !shared {
				net -= price[k]
			} else if !chosen[k] {
				continue
			}
			if net > best {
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
			bids[k] += max(0, j.gain[k]-other)
		}
	}
	return bids
}

// chooseDays picks the days, from a first one on, on which the group is worth a
// slot. It keeps adding the day whose jobs gain most above its price, each job
// using the best of the days.
func (g *group) chooseDays(price []float64, first int) (chosen [horizon]bool) {
	have := make([]float64, len(g.jobs))
	for {
		var more [horizon]float64
		for i, j := range g.jobs {
			for _, k := range j.days {
				more[k] += max(0, j.gain[k]-have[i])
			}
		}
		best := -1
		for k := first; k < horizon; k++ {
			if more[k] > price[k] && (best < 0 || more[k]-price[k] > more[best]-price[best]) {
				best = k
			}
		}
		if best < 0 {
			return chosen
		}
		chosen[best] = true
		for i, j := range g.jobs {
			if slices.Contains(j.days, best) {
				have[i] = max(have[i], j.gain[best])
			}
		}
	}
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

// choice is what a slot of today can buy: a release of a package, for the jobs
// of a group.
type choice struct {
	group  *group
	target int
	takers []taker
	worth  float64
}

type taker struct {
	job   *job
	saved float64
	// loss is what the job loses when it does not go to this target today but
	// waits for its best later day.
	loss float64
}

func todaysChoices(groups []*group, price []float64) []*choice {
	parts := make([][]*choice, len(groups))
	inParallel(len(groups), func(i int) { parts[i] = groups[i].choices(price) })
	return slices.Concat(parts...)
}

func (g *group) choices(price []float64) []*choice {
	if !g.shared() {
		return g.jobs[0].choices(g, price)
	}
	later := g.chooseDays(price, 1)
	var choices []*choice
	byTarget := make([]*choice, len(g.outlook.releases))
	for _, j := range g.jobs {
		if !j.today() {
			continue
		}
		wait := 0.0
		for _, k := range j.days {
			if later[k] {
				wait = max(wait, j.gain[k])
			}
		}
		for i, target := range j.targets {
			c := byTarget[target]
			if c == nil {
				c = &choice{group: g, target: target, takers: make([]taker, 0, len(g.jobs))}
				byTarget[target] = c
				choices = append(choices, c)
			}
			c.takers = append(c.takers, taker{j, j.saved[i], j.saved[i] - wait})
		}
	}
	return choices
}

// choices is the only choice worth comparing for a job in plain: a slot of its
// own is best spent on the best target.
func (j *job) choices(g *group, price []float64) []*choice {
	if !j.today() {
		return nil
	}
	// For a package whose fix is still awaited, doing it today takes a second
	// slot for the fix, while waiting lets one slot do both.
	second, wait := 0.0, 0.0
	for _, k := range j.days[1:] {
		second = max(second, j.followUp[k]-price[k])
		wait = max(wait, j.gain[k]+j.followUp[k]-price[k])
	}
	saved := j.saved[j.best]
	return []*choice{{group: g, target: j.targets[j.best], takers: []taker{{j, saved, saved - (wait - second)}}}}
}

// pickChoices buys one choice after another, always the one that is worth most
// to the jobs beyond what they already have. Each job uses the best it can.
func pickChoices(choices []*choice, slots int) []*choice {
	for _, c := range choices {
		for _, t := range c.takers {
			t.job.have = 0
		}
	}
	worth := func(c *choice) float64 {
		sum := 0.0
		for _, t := range c.takers {
			sum += max(0, t.loss-t.job.have)
		}
		return sum
	}
	queue := make(choiceQueue, 0, len(choices))
	for _, c := range choices {
		if c.worth = worth(c); c.worth > 0 {
			queue = append(queue, c)
		}
	}
	heap.Init(&queue)
	var bought []*choice
	for len(queue) > 0 && len(bought) < slots {
		// Buying only ever lowers what the other choices are worth, so the first
		// is the best once its worth is up to date.
		c := queue[0]
		if now := worth(c); now < c.worth {
			if c.worth = now; now > 0 {
				heap.Fix(&queue, 0)
			} else {
				heap.Pop(&queue)
			}
			continue
		}
		heap.Pop(&queue)
		bought = append(bought, c)
		for _, t := range c.takers {
			t.job.have = max(t.job.have, t.loss)
		}
	}
	return bought
}

// choiceQueue has the choice that is worth most on top. Equal ones go by
// package, then the newest release, then the deployment.
type choiceQueue []*choice

func (q choiceQueue) Len() int { return len(q) }
func (q choiceQueue) Less(i, j int) bool {
	a, b := q[i], q[j]
	return cmp.Or(cmp.Compare(b.worth, a.worth), comparePackages(a.group.id, b.group.id),
		cmp.Compare(b.target, a.target),
		strings.Compare(a.takers[0].job.deployment.ID, b.takers[0].job.deployment.ID)) < 0
}
func (q choiceQueue) Swap(i, j int) { q[i], q[j] = q[j], q[i] }
func (q *choiceQueue) Push(x any)   { *q = append(*q, x.(*choice)) }
func (q *choiceQueue) Pop() any {
	last := len(*q) - 1
	c := (*q)[last]
	*q = (*q)[:last]
	return c
}

// ending is how a plan came to meet rule 4 of §1.
type ending int

const (
	settled     ending = iota // everything open that could be closed is
	filled                    // some searches went too far, and the slots are all used instead
	settledLate               // as settled, with the work that is kept for the last
	unsettled                 // not known to meet it
)

// draft is a plan in the making.
type draft struct {
	bundles  []*bundle
	upgrades []upgrade
	count    *slotCount
	slots    int
	// paid is the releases of shared packages that have a slot, by the package's
	// number in the requirement table.
	paid []releaseSet
	// work is what the searches may still do, and vain is what they did without
	// finding anything.
	work, vain int
	// end tells how the slots that were left went.
	end ending
}

func (d *draft) add(j *job, target int) {
	release := &j.outlook.releases[target]
	d.upgrades = append(d.upgrades, upgrade{j.deployment.ID, release.packageID, release.version})
	d.count.add(release.packageID, release.version)
	if release.Ecosystem != plain {
		paid := &d.paid[j.bundle.fit.number[j.place]]
		if *paid == nil {
			*paid = make(releaseSet, wordsFor(len(j.outlook.releases)))
		}
		paid.add(target)
	}
	j.upgraded = true
	j.bundle.to[j.place] = target
}

// take gives every job the best of the choices that were bought, the newest of
// equals, but none that is expected to weigh more than what runs.
func (d *draft) take(bought []*choice) {
	var bundles []*bundle // of the takers, each once
	seen := map[*bundle]bool{}
	for _, c := range bought {
		for _, t := range c.takers {
			if t.saved >= 0 && (t.job.goes == nil || t.saved > t.job.saves || t.saved == t.job.saves && c.target > t.job.goes.target) {
				t.job.goes, t.job.saves = c, t.saved
			}
			if !seen[t.job.bundle] {
				seen[t.job.bundle] = true
				bundles = append(bundles, t.job.bundle)
			}
		}
	}
	d.work = efforts.take
	whole := map[*bundle]bool{} // those that can take all they want
	for _, b := range bundles {
		to := slices.Clone(b.fit.running)
		for i, j := range b.jobs {
			if j != nil && j.goes != nil {
				to[i] = j.goes.target
			}
		}
		whole[b] = b.fit.allows(to)
	}
	for _, c := range bought {
		for _, t := range c.takers {
			if t.job.goes == c && whole[t.job.bundle] {
				d.add(t.job, c.target)
			}
		}
	}
	var open []question
	for _, c := range bought {
		for _, t := range c.takers {
			if t.job.goes == c && !t.job.upgraded {
				goal := make(releaseSet, wordsFor(len(t.job.outlook.releases)))
				goal.add(c.target)
				open = append(open, question{t.job, goal, nil})
			}
		}
	}
	d.settle(open, efforts.first, false)
}

// addWith upgrades a job to one of the releases in goals, together with the
// other upgrades of the deployment that requirements want with it, when there
// are such upgrades and the slots for them. It tries the goals in order. It
// reports whether that is settled: a search that comes to more work than depth
// leaves it open.
func (d *draft) addWith(j *job, goals releaseSet, order []int, depth int) bool {
	b := j.bundle
	if b.search == nil {
		b.search = newSearch(b.fit)
		b.sets = slices.Clone(b.fit.root)
		b.pin()
	}
	d.look(b.search)
	b.search.order = func(i int, set releaseSet) []int {
		if i == j.place && order != nil {
			return slices.DeleteFunc(slices.Clone(order), func(r int) bool { return !set.has(r) })
		}
		return d.order(b.jobs[i], set)
	}
	to, known := d.search(b, j.place, goals, depth)
	if !known {
		return d.copySet(j, goals)
	}
	if to == nil {
		// Nothing that this plan still adds can change that, as closeRest says, so
		// no later search has to look at these releases.
		b.search.ruleOut(b.sets, j.place, goals)
		return true
	}
	d.upgradeTo(j, to)
	if p := d.poolOf(b); len(p.found) < maxFound {
		p.found = append(p.found, to)
	}
	return true
}

// upgradeTo adds the upgrades that take the deployment of a job to the releases
// in to, beginning with the job's.
func (d *draft) upgradeTo(j *job, to []int) {
	b := j.bundle
	d.add(j, to[j.place])
	for i, release := range to {
		if release != b.to[i] {
			d.add(b.jobs[i], release)
		}
	}
	if b.search != nil {
		b.pin()
	}
}

// copySet is for a job whose search has no answer yet, when the plan has nothing
// for its deployment. It tries what other deployments with the same packages end
// up with, and reports whether that takes the job to one of the goals.
func (d *draft) copySet(j *job, goals releaseSet) bool {
	b := j.bundle
	if !slices.Equal(b.to, b.fit.running) {
		return false
	}
	found := d.poolOf(b).found
	for ; b.seen < len(found); b.seen++ {
		to := slices.Clone(b.to)
		for i, release := range found[b.seen] {
			to[i] = max(to[i], release)
		}
		if b.fit.allows(to) {
			b.copies = append(b.copies, to)
		}
	}
	for _, to := range b.copies {
		if goals.has(to[j.place]) && d.cost(b, to) <= d.slots-d.count.taken {
			d.upgradeTo(j, to)
			return true
		}
	}
	return false
}

// cost is how many slots more it takes to take a deployment to the releases in to.
func (d *draft) cost(b *bundle, to []int) int {
	slots := 0
	for i, release := range to {
		if paid := d.paid[b.fit.number[i]]; release != b.to[i] && (paid == nil || !paid.has(release)) {
			slots++
		}
	}
	return slots
}

// search finds upgrades for addWith: nil when there are none, and not known when
// that is too much work. Once searches have done much in vain, it asks the pool
// first, which may know for all its bundles.
func (d *draft) search(b *bundle, i int, goals releaseSet, depth int) (to []int, known bool) {
	slots := d.slots - d.count.taken
	fresh := slices.Equal(b.to, b.fit.running) // the plan has nothing for it yet
	for {
		pooled := fresh && d.vain > efforts.alone
		if pooled && d.poolOf(b).rulesOut(d, i, goals, slots, depth) {
			return nil, true
		}
		b.search.limit = max(0, min(depth, d.work))
		if fresh && !pooled {
			b.search.limit = min(b.search.limit, efforts.alone-d.vain)
		}
		to := b.search.find(b.sets, i, goals, slots)
		d.work -= b.search.work
		if to == nil {
			d.vain += b.search.work
		}
		if !b.search.gaveUp() {
			return to, true
		}
		if pooled || !fresh || d.vain <= efforts.alone {
			return nil, false
		}
	}
}

// look gives a search the slots that are taken so far.
func (d *draft) look(w *search) {
	if w.paid == nil {
		w.paid = make([]releaseSet, len(w.fit.number))
	}
	for i, number := range w.fit.number {
		w.paid[i] = d.paid[number]
	}
}

// poolOf returns the pool of a bundle, and makes it for all its bundles when it
// is the first to ask.
func (d *draft) poolOf(b *bundle) *pool {
	if b.pool == nil {
		p := &pool{}
		for _, other := range d.bundles {
			if slices.Equal(other.fit.number, b.fit.number) {
				other.pool = p
				p.fits = append(p.fits, other.fit)
			}
		}
	}
	return b.pool
}

// start makes the search of a pool.
func (p *pool) start() {
	p.search = newSearch(poolFits(p.fits))
	p.search.done = make([]bool, len(p.fits[0].number))
	p.search.order = func(_ int, set releaseSet) []int { return slices.Collect(set.each) }
	p.sets = slices.Clone(p.search.fit.root)
	p.reached = make(releaseSet, len(p.sets))
	p.gaveUp = make([]int, len(p.fits[0].number))
}

// rulesOut reports whether no bundle of the pool can go to one of the goals, as
// far as the pool can tell. No question is searched twice as far as depth.
func (p *pool) rulesOut(d *draft, i int, goals releaseSet, slots, depth int) bool {
	if len(p.fits) == 1 {
		return false // it knows no more than the bundle
	}
	if p.search == nil {
		p.start()
	}
	set, reached := p.search.fit.part(p.sets, i), p.search.fit.part(p.reached, i)
	wide := make(releaseSet, len(set)) // the running release can take a word more
	copy(wide, goals)
	open := false
	for n := range wide {
		open = open || set[n]&wide[n] != 0
		if reached[n]&wide[n] != 0 {
			return false
		}
	}
	if !open {
		return true
	}
	if depth <= p.gaveUp[i] || d.work <= 0 {
		return false
	}
	d.look(p.search)
	p.search.limit = min(depth, d.work)
	to := p.search.find(p.sets, i, wide, slots)
	d.work -= p.search.work
	switch {
	case to != nil:
		reached.add(to[i])
	case p.search.gaveUp():
		p.gaveUp[i] = p.search.limit
	default:
		p.search.ruleOut(p.sets, i, wide)
		return true
	}
	return false
}

// pin takes what the plan has for the deployment as given in its sets.
func (b *bundle) pin() {
	b.search.done = make([]bool, len(b.to))
	for i, release := range b.to {
		if release != b.fit.running[i] {
			b.search.done[i] = true
			set := b.fit.part(b.sets, i)
			if set.count() > 1 {
				clear(set)
				set.add(release)
				b.search.changed(i)
			}
		}
	}
	b.search.settle(b.sets) // never fails: rule 3 allows what is in the plan
}

// order lists the releases of a set for a job that has to move along: first the
// one it goes to anyway, then those that have a slot, then the most promising.
func (d *draft) order(j *job, set releaseSet) []int {
	paid := d.paid[j.bundle.fit.number[j.place]]
	rank := func(release int) int {
		switch {
		case j.goes != nil && j.goes.target == release:
			return 0
		case paid != nil && paid.has(release):
			return 1
		}
		return 2
	}
	var list []int
	for _, release := range j.outlook.promising {
		if set.has(release) {
			list = append(list, release)
		}
	}
	slices.SortStableFunc(list, func(a, b int) int { return cmp.Compare(rank(a), rank(b)) })
	return list
}

// closeRest fills the slots that are left with upgrades that close an open
// exposure although today is not the day for them. Rule 4 of §1 wants them.
//
// One answer for each job is enough: whatever the plan adds later, for the same
// deployment or another, takes at least as many slots as it can spare a set of
// upgrades that did not fit now, and a set that goes with later upgrades of the
// deployment could have been added together with them now.
//
// Where the answers take too much work the plan uses all its slots for something
// else, which meets rule 4 as well, and only if that fails it works on.
func (d *draft) closeRest(groups []*group) {
	if d.count.taken == d.slots {
		return
	}
	var open []question
	for _, g := range groups {
		for _, j := range g.jobs {
			if j.today() && !j.upgraded {
				if goals, order := g.outlook.closing(j); goals != nil {
					open = append(open, question{j, goals, order})
				}
			}
		}
	}
	d.work = efforts.close
	open, depth := d.settle(open, efforts.first, true)
	if len(open) == 0 {
		return
	}
	if d.end = filled; d.fill(groups) {
		return
	}
	d.work = efforts.last
	d.end = settledLate
	if open, _ = d.settle(open, depth, true); len(open) > 0 && !d.fill(groups) {
		d.end = unsettled
	}
}

// question is what addWith is asked.
type question struct {
	*job
	goals releaseSet
	order []int
}

// settle asks each question, and those that stay open again and again, looking
// further each time, until none is open or there is no work left. When untilFull
// it also stops once the slots are used, although upgrades that share one could
// still be added. It returns what is still open and how far to look next.
//
// Where one question about a deployment is hard, so are most, and for those that
// run the same packages too. The others then wait, and have their turn first when
// it looks further, as one answer often helps with the next.
func (d *draft) settle(open []question, depth int, untilFull bool) ([]question, int) {
	for {
		var waiting, failed []question
		hard := map[*pool]bool{}
		for _, q := range open {
			switch {
			case untilFull && d.count.taken == d.slots:
				return nil, depth
			case q.upgraded:
			case len(hard) > 0 && hard[d.poolOf(q.bundle)]:
				if !d.copySet(q.job, q.goals) {
					waiting = append(waiting, q)
				}
			case !d.addWith(q.job, q.goals, q.order, depth):
				failed = append(failed, q)
				hard[d.poolOf(q.bundle)] = true
			}
		}
		open = append(waiting, failed...)
		if len(open) == 0 || d.work <= 0 {
			return open, depth
		}
		depth *= 2
	}
}

// fill uses all the slots that are left for single upgrades, whether or not they
// close anything, beginning with those that lower the deployment's weight most or
// raise it least. Those that lower it also join others for free. When there are not enough of them it adds none, as a plan with
// slots to spare gains nothing from them.
func (d *draft) fill(groups []*group) bool {
	type filler struct {
		job    *job
		target int
		raises float64
	}
	var fillers []filler
	for _, g := range groups {
		for _, j := range g.jobs {
			if !j.today() || j.upgraded {
				continue
			}
			now := g.outlook.weight(j.running, 0, j.late)
			for target := j.running + 1; target < len(g.outlook.releases); target++ {
				if j.bundle.fit.goes(j.place, target, j.bundle.to) {
					raises := float64(j.deployment.Criticality) * (g.outlook.weight(target, 0, j.late) - now)
					fillers = append(fillers, filler{j, target, raises})
				}
			}
		}
	}
	slices.SortStableFunc(fillers, func(a, b filler) int { return cmp.Compare(a.raises, b.raises) })
	type slot struct {
		packageID
		release int
	}
	var chosen []filler
	left := d.slots - d.count.taken
	taken := map[slot]bool{}
	to := map[*bundle][]int{}
	for _, f := range fillers {
		if left == 0 && f.raises >= 0 {
			break
		}
		b, i := f.job.bundle, f.job.place
		if to[b] == nil {
			to[b] = slices.Clone(b.to)
		}
		if to[b][i] != b.to[i] || !b.fit.goes(i, f.target, to[b]) {
			continue
		}
		one := slot{f.job.outlook.releases[f.target].packageID, f.target}
		paid := d.paid[b.fit.number[i]]
		free := one.Ecosystem != plain && (taken[one] || paid != nil && paid.has(f.target))
		if free && f.raises >= 0 || !free && left == 0 {
			continue
		}
		if !free {
			left--
			taken[one] = true
		}
		to[b][i] = f.target
		chosen = append(chosen, f)
	}
	if left > 0 {
		return false
	}
	for _, f := range chosen {
		d.add(f.job, f.target)
	}
	return true
}

// closing finds the releases that close an open exposure of the job, or nil. In
// order are first the one that is expected to weigh least among the most
// promising, then the others.
func (o *outlook) closing(j *job) (goals releaseSet, order []int) {
	var closable []*threat // the open exposures that some newer release closes
	for i := range o.threats {
		if t := &o.threats[i]; t.covers[j.running] && t.lastClear > j.running {
			closable = append(closable, t)
		}
	}
	if len(closable) == 0 {
		return nil, nil
	}
	goals = make(releaseSet, wordsFor(len(o.releases)))
	best, bestWeight := 0, 0.0
	for _, target := range o.promising {
		if target <= j.running || !slices.ContainsFunc(closable, func(t *threat) bool { return !t.covers[target] }) {
			continue
		}
		if len(order) < maxTargets {
			if w := o.weight(target, 0, j.late); len(order) == 0 || w < bestWeight {
				best, bestWeight = len(order), w
			}
		}
		goals.add(target)
		order = append(order, target)
	}
	first := order[best]
	copy(order[1:], order[:best])
	order[0] = first
	return goals, order
}

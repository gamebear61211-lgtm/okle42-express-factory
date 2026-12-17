package main

import (
	"cmp"
	"math"
	"math/bits"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
)

// The planner schedules upgrades over the coming days and makes today's share
// of that schedule the plan.
//
//  1. Every package a deployment runs is a job when newer releases exist. What a
//     release weighs is the sum, over the days of the horizon, of the expected
//     weights of the advisories that cover it. Doing the job on one of the
//     deployment's days saves the difference from that day on.
//  2. For the best releases of an exposed package the planner finds the fewest
//     upgrades that rule 3 of §1 wants to go together: the offers of the job.
//  3. The jobs of a shared package are one group, which needs one slot on each
//     day it uses. A job in plain is a group of its own. A job whose best offer
//     has n upgrades takes n slots.
//  4. Every day gets a price for a slot, at which the groups that want the day
//     just fit its slots.
//  5. Offers that need the same slots are one choice, whichever deployments they
//     are for. Today's slots go to the choices that are worth most for what they
//     take, where the worth is what all deployments together lose by waiting for
//     the later days their groups would use (choose.go). It counts less where an
//     earlier plan has not shown up in a scan yet (trust.go).
//  6. Whoever can take upgrades that are paid for takes them, unless they are
//     expected to weigh more than what runs.
//  7. Slots that are left go to whatever else would close an open exposure, with
//     the upgrades that it needs (rule 4 of §1), and then 6 once more.

const (
	// horizon is how many days ahead the planner weighs. It is more than a week,
	// so that every deployment, whatever its windows, has a later chance.
	horizon = 8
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
	ride  int // in all for sets of upgrades to releases that have a slot
	close int // in all for closing exposures with the slots that are left
	last  int // in all for the same, when those slots cannot be filled otherwise
	first int // one search, before the others have had a look
	// alone is how much the searches do without finding anything before they ask
	// the pools first.
	alone int
}

// efforts is a variable for the tests.
var efforts = effort{ride: 10_000_000, close: 20_000_000, last: 40_000_000, first: 300_000, alone: 100_000}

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
	m := d.newMarket(groups, price)
	m.buy()
	m.deliver()
	left, bought := d.ride(groups, efforts.ride), d.count.taken
	if d.closeRest(groups); d.count.taken > bought {
		d.ride(groups, left)
	}
	if d.end == unsettled && d.closeAtHand() {
		d.ride(groups, left)
	}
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

// phases are the days of the horizon on which an exposure changes its weight: it
// weighs nothing before free, as it is accepted until then, and is overdue from
// late on.
type phases struct{ free, late int }

// from is the expected weight of an exposure from day k on.
func (t *threat) from(k int, p phases) float64 {
	k = max(k, p.free)
	return t.before[horizon] - t.before[k] +
		(overdueFactor-1)*(t.before[horizon]-t.before[max(k, p.late)])
}

// lateFrom is the first day of the horizon on which an exposure with a fix-by
// day is overdue, or horizon when none is.
func lateFrom(fixBy, day int64) int {
	return int(min(max(fixBy+1-day, 0), horizon))
}

// outlook is what the planner expects of one package.
type outlook struct {
	plain    bool
	day      int64 // the plan's
	releases []release
	threats  []threat
	// promising orders the releases a plan may use by what they would weigh if
	// every exposure to them were new, lightest first and then newest.
	promising []int
}

func newOutlook(s *state, id packageID, day int64) *outlook {
	var standing []*advisory
	for _, a := range s.byPackage[id] {
		if a.WithdrawnDay == nil {
			standing = append(standing, a)
		}
	}
	o := &outlook{plain: id.Ecosystem == plain, day: day, releases: s.releases[id], threats: make([]threat, len(standing))}
	newest := len(o.releases) - 1
	asNew := make([]float64, len(o.releases))
	for i, a := range standing {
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
		weight := t.from(0, phases{late: lateFrom(day+daysToFix(a.Severity), day)})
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
func fixDays(d *deployment, day int64, advisories int) []int64 {
	days := make([]int64, advisories)
	for e := range d.exposures(day, forever, "") {
		days[e.advisory.number] = e.fixBy
	}
	return days
}

// phases gives those of a deployment's exposure to each threat: the open one, or
// the one that an upgrade today would open.
func (o *outlook) phases(d *deployment, fixDays []int64) []phases {
	all := make([]phases, len(o.threats))
	for i := range o.threats {
		a := o.threats[i].advisory
		fixBy := fixDays[a.number]
		if fixBy == 0 {
			fixBy = o.day + daysToFix(a.Severity)
		}
		all[i].late = lateFrom(fixBy, o.day)
		if until := d.acceptedUntil(a, o.day); until != nil {
			all[i].free = int(min(*until+1-o.day, horizon))
		}
	}
	return all
}

// weight is what running a release from day k on is expected to weigh, for
// criticality 1.
func (o *outlook) weight(release, k int, p []phases) float64 {
	sum := 0.0
	for i := range o.threats {
		if o.threats[i].covers[release] {
			sum += o.threats[i].from(k, p[i])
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
	days       []int // as in job
	trust      float64
	fit        *fit
	jobs       []*job // by package, nil when there is nothing to upgrade to

	// What the plan has for the deployment so far.
	to     []int      // the release each package ends up on
	sets   releaseSet // what can still be added to that, when search is not nil
	search *search
	pool   *pool
	seen   int     // how many of the sets found in the pool it has looked at
	copies [][]int // those that it could take too

	// What a market looks at in one round.
	round  int
	offers []valued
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
	phases     []phases // by threat
	now        float64  // what the running release weighs, for criticality 1
	days       []int    // the days of the horizon on which a plan may upgrade it
	targets    []int
	// saved[i] is the expected weight saved by going to targets[i] today.
	saved  []float64
	ranked []int    // the targets that save anything, the one that saves most first
	offers []*offer // how to get to the best of them that requirements allow
	best   int      // of targets, the one of the first offer
	// gain[k] is the weight saved by going to the best target on day k.
	gain [horizon]float64
	// followUp[k] is what upgrading on day k to a fix that is still awaited is
	// expected to save on top, for k of 1 and more.
	followUp [horizon]float64

	// wait is what the job can still save by going on its best later day instead of
	// today, and second what a second upgrade, to the fix that is awaited, would
	// save after one today.
	wait, second float64

	upgraded bool
}

func (j *job) today() bool { return j.days[0] == 0 }

// saves is the expected weight saved by going to a release today.
func (j *job) saves(release int) float64 {
	if i := slices.Index(j.targets, release); i >= 0 {
		return j.saved[i]
	}
	return float64(j.deployment.Criticality) * (j.now - j.outlook.weight(release, 0, j.phases))
}

// loss is what the job loses when it does not go to a release today but waits for
// its best later day.
func (j *job) loss(release int) float64 { return j.saves(release) - (j.wait - j.second) }

// group is the jobs that can share a slot: those of one package, or a single
// one in plain.
type group struct {
	id      packageID
	outlook *outlook
	jobs    []*job
	wanting []*job // those with an offer
	size    int    // how many slots one of those takes, with what has to go along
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

	table, trust := s.requirementTable(), s.trust(day)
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
		fixDays := fixDays(d, day, len(s.advisories))
		b := &bundle{deployment: d, days: days, trust: trust[i], fit: d.fitOf(table), jobs: make([]*job, len(d.Packages))}
		b.to = slices.Clone(b.fit.running)
		bundles[i] = b
		work := 0
		for n, p := range d.Packages {
			if j := newJob(outlooks[known[p.packageID]], d, p.Version, fixDays, days); j != nil {
				j.bundle, j.place = b, n
				b.jobs[n] = j
				b.findOffers(j, &work)
				j.setGains()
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
	inParallel(len(groups), func(i int) { groups[i].setSize() })
	return groups, slices.DeleteFunc(bundles, func(b *bundle) bool { return b == nil })
}

// setSize fills in wanting and size, the middle one of their sizes.
func (g *group) setSize() {
	var sizes []int
	for _, j := range g.jobs {
		if len(j.offers) > 0 {
			g.wanting = append(g.wanting, j)
			sizes = append(sizes, j.size())
		}
	}
	if len(sizes) > 0 {
		slices.Sort(sizes)
		g.size = sizes[len(sizes)/2]
	}
}

// newJob returns nil when there is nothing to upgrade to.
func newJob(o *outlook, d *deployment, runs version, fixDays []int64, days []int) *job {
	j := &job{deployment: d, outlook: o, running: o.index(runs), days: days}
	j.targets = o.targets(j.running)
	if len(j.targets) == 0 {
		return nil
	}
	j.phases = o.phases(d, fixDays)
	criticality := float64(d.Criticality)
	j.now = o.weight(j.running, 0, j.phases)
	j.saved = make([]float64, len(j.targets))
	for i, target := range j.targets {
		j.saved[i] = criticality * (j.now - o.weight(target, 0, j.phases))
		if j.saved[i] > tiny {
			j.ranked = append(j.ranked, i)
		}
	}
	slices.SortStableFunc(j.ranked, func(a, b int) int { return cmp.Compare(j.saved[b], j.saved[a]) })
	return j
}

// setGains fills in gain and followUp, for a job that has an offer.
func (j *job) setGains() {
	if len(j.offers) == 0 {
		return
	}
	o, days, criticality := j.outlook, j.days, float64(j.deployment.Criticality)
	target := j.targets[j.best]
	var stay, move [horizon]float64 // the weights from day k on of not going and of going
	for i := range o.threats {
		t := &o.threats[i]
		if !t.covers[j.running] && !t.covers[target] {
			continue
		}
		for _, k := range days {
			weight := t.from(k, j.phases[i])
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
					for range groups[i].size {
						bids[k] = append(bids[k], bid/float64(groups[i].size))
					}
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
		for _, j := range g.wanting {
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
	for _, j := range g.wanting {
		// The best day and the second best, among the days that the job may use.
		best, second, bestDay := 0.0, 0.0, -1
		for _, k := range j.days {
			net := j.gain[k]
			if !shared {
				net -= float64(g.size) * price[k]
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
	have := make([]float64, len(g.wanting))
	for {
		var more [horizon]float64
		for i, j := range g.wanting {
			for _, k := range j.days {
				more[k] += max(0, j.gain[k]-have[i])
			}
		}
		best, most := -1, 0.0
		for k := first; k < horizon; k++ {
			if net := more[k] - float64(g.size)*price[k]; net > most {
				best, most = k, net
			}
		}
		if best < 0 {
			return chosen
		}
		chosen[best] = true
		for i, j := range g.wanting {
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

// setWaits fills in wait and second for the jobs of the group.
func (g *group) setWaits(price []float64) {
	if g.shared() {
		later := g.chooseDays(price, 1)
		for _, j := range g.wanting {
			for _, k := range j.days {
				if later[k] {
					j.wait = max(j.wait, j.gain[k])
				}
			}
		}
		return
	}
	// For a package whose fix is still awaited, doing it today takes a second
	// slot for the fix, while waiting lets one slot do both.
	for _, j := range g.wanting {
		for _, k := range j.days {
			if k > 0 {
				j.second = max(j.second, j.followUp[k]-price[k])
				j.wait = max(j.wait, j.gain[k]+j.followUp[k]-price[k])
			}
		}
	}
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
	// end tells how the slots that were left went, and open is what is left to
	// close when that is unsettled.
	end  ending
	open []question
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

// addWith upgrades a job to one of the releases in goals, together with the
// other upgrades of the deployment that requirements want with it, when there
// are such upgrades and the slots for them. It tries the goals in order. It
// reports whether that is settled: a search that comes to more work than depth
// leaves it open.
func (d *draft) addWith(j *job, goals releaseSet, order []int, depth int) bool {
	b := j.bundle
	d.prepare(j, order)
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

// prepare readies the search of a job's deployment, with the releases of the job
// in the order to try them.
func (d *draft) prepare(j *job, order []int) {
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
// ones that have a slot, then the most promising.
func (d *draft) order(j *job, set releaseSet) []int {
	paid := d.paid[j.bundle.fit.number[j.place]]
	rank := func(release int) int {
		if paid != nil && paid.has(release) {
			return 0
		}
		return 1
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
// else, which meets rule 4 as well, and only if that fails it works on. What is
// still open after that is left to closeAtHand.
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
	open, depth := d.settle(open, efforts.first)
	if len(open) == 0 {
		return
	}
	if d.end = filled; d.fill(groups) {
		return
	}
	d.work = efforts.last
	d.end = settledLate
	if open, _ = d.settle(open, depth); len(open) > 0 && !d.fill(groups) {
		d.end = unsettled
		d.open = open
	}
}

// atHand is how many upgrades closeAtHand tries together.
const atHand = 3

// closeAtHand is for what the searches left open when they ran out of work. It
// tries every set of up to atHand upgrades, the smaller ones first, which is
// little enough to do in any case, and goes round until nothing is added, as one
// upgrade can make way for another. It comes last, so that nothing can make way
// for more, unless it uses up the slots, which it reports.
func (d *draft) closeAtHand() bool {
	added := map[*bundle]bool{}
	for again := d.open; len(again) > 0; {
		clear(added)
		for size := 1; size <= atHand; size++ {
			for _, q := range again {
				if q.upgraded {
					continue
				}
				f, fresh := q.bundle.fit, !q.bundle.touched()
				for _, release := range q.order {
					if fresh && bits.OnesCount64(f.moves[q.place][release]) >= size {
						continue // too many others cannot stay
					}
					if to := d.few(q.bundle, []step{{q.place, release}}, size); to != nil {
						d.upgradeTo(q.job, to)
						if d.count.taken == d.slots {
							d.end = filled
							return true
						}
						added[q.bundle] = true
						break
					}
				}
			}
		}
		// What was bought helps others only when they have to look at the slots.
		again = nil
		for _, q := range d.open {
			if !q.upgraded && len(added) > 0 && (added[q.bundle] || d.slots-d.count.taken < atHand) {
				again = append(again, q)
			}
		}
	}
	return false
}

// few returns where a deployment ends up with the steps and what they make
// necessary, when that is at most size upgrades, there are slots for them and
// rule 3 allows them next to the plan. It returns nil when there is no such set.
func (d *draft) few(b *bundle, steps []step, size int) []int {
	f := b.fit
	end := func(i int) (release int, given bool) {
		for _, s := range steps {
			if s.place == i {
				return s.release, true
			}
		}
		return b.to[i], b.to[i] != f.running[i]
	}
	// The packages that clash with the steps have to move as well.
	var along [atHand]int
	n := 0
	for _, s := range steps {
		if !f.part(f.root, s.place).has(s.release) {
			return nil
		}
		for _, a := range f.arcs[s.place] {
			release, given := end(a.to)
			if a.match.of(s.release).has(release) || slices.Contains(along[:n], a.to) {
				continue
			}
			if given || len(steps)+n == size {
				return nil
			}
			along[n] = a.to
			n++
		}
	}
	if n == 0 {
		to := (&offer{steps: steps}).over(b.to)
		if d.cost(b, to) > d.slots-d.count.taken {
			return nil
		}
		return to
	}
	for release := range f.part(f.root, along[0]).each {
		if release == f.running[along[0]] {
			continue
		}
		if to := d.few(b, append(slices.Clip(steps), step{along[0], release}), size); to != nil {
			return to
		}
	}
	return nil
}

// question is what addWith is asked.
type question struct {
	*job
	goals releaseSet
	order []int
}

// settle asks each question, and those that stay open again and again, looking
// further each time, until none is open, there is no work left, or the slots are
// used. It returns what is still open and how far to look next.
//
// Where one question about a deployment is hard, so are most, and for those that
// run the same packages too. The others then wait, and have their turn first when
// it looks further, as one answer often helps with the next.
func (d *draft) settle(open []question, depth int) ([]question, int) {
	for {
		var waiting, failed []question
		hard := map[*pool]bool{}
		for _, q := range open {
			switch {
			case d.count.taken == d.slots:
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
// raise it least. Those that lower it also join others for free. When there are
// not enough of them it adds none, as a plan with slots to spare gains nothing
// from them.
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
			now := g.outlook.weight(j.running, 0, j.phases)
			for target := j.running + 1; target < len(g.outlook.releases); target++ {
				if j.bundle.fit.goes(j.place, target, j.bundle.to) {
					raises := float64(j.deployment.Criticality) * (g.outlook.weight(target, 0, j.phases) - now)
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

// closing finds the releases that close an open exposure of the job that is not
// accepted on the plan's day, or nil. In
// order are first the one that is expected to weigh least among the most
// promising, then the others.
func (o *outlook) closing(j *job) (goals releaseSet, order []int) {
	var closable []*threat // the open exposures that some newer release closes
	for i := range o.threats {
		if t := &o.threats[i]; t.covers[j.running] && t.lastClear > j.running && j.phases[i].free == 0 {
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
			if w := o.weight(target, 0, j.phases); len(order) == 0 || w < bestWeight {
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

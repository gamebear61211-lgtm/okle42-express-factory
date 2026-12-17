package main

import (
	"cmp"
	"container/heap"
	"math"
	"slices"
)

// What today's slots buy. An upgrade that requirements want others with comes as
// an offer: a small set of upgrades of one deployment that rule 3 of §1 allows.
// A choice is the slots that an offer needs, for all deployments whose offers
// need just those.

const (
	// maxOffer is how many upgrades an offer has at most, and offersPerJob how
	// many an exposed package gets, each to another release.
	maxOffer     = 6
	offersPerJob = 3
	// offerWork and bundleWork are how much work the search for one offer and
	// for all those of a deployment may take, counted as in effort.
	offerWork  = 20_000
	bundleWork = 100_000
	// slotPower: a choice that takes n slots has to be worth as much as
	// n^slotPower that take one. It is less than 1 as other choices often need
	// some of the same slots, which then cost them nothing.
	slotPower = 0.6
	// tiny is less than any difference in weight that matters.
	tiny = 1e-9
)

// smallSet is the fewest upgrades that take a package to a release.
type smallSet struct {
	known bool
	to    []step // nil when there are none, too many, or they are too hard to find
	work  int    // what finding that out takes, whenever it was done
}

// step is one upgrade of a deployment: where its package is, and the release.
type step struct{ place, release int }

// smallest returns the fewest upgrades, with the one that takes package i to a
// release among them, that rule 3 allows together. It goes by the fit alone, so
// what it finds holds for as long as the fit does.
func (f *fit) smallest(i, release int) *smallSet {
	if f.small == nil {
		f.small = make([][]smallSet, len(f.number))
	}
	if f.small[i] == nil {
		f.small[i] = make([]smallSet, len(f.table.releases[f.number[i]]))
	}
	s := &f.small[i][release]
	if s.known {
		return s
	}
	s.known = true
	if !f.part(f.root, i).has(release) {
		return s
	}
	if f.goes(i, release, f.running) {
		s.to = []step{{i, release}}
		return s
	}
	if f.search == nil {
		f.search = newSearch(f)
		f.search.done = make([]bool, len(f.number))
		f.search.paid = make([]releaseSet, len(f.number))
		f.search.order = func(_ int, set releaseSet) []int { // the newest first
			list := slices.Collect(set.each)
			slices.Reverse(list)
			return list
		}
	}
	goal := make(releaseSet, len(f.part(f.root, i)))
	goal.add(release)
	for size := 2; size <= maxOffer && s.work < offerWork; size++ {
		f.search.limit = offerWork - s.work
		to := f.search.find(f.root, i, goal, size)
		s.work += f.search.work
		if to == nil {
			if !f.search.short {
				break // more upgrades would not help
			}
			continue
		}
		s.to = append(s.to, step{i, release})
		for n, r := range to {
			if n != i && r != f.running[n] {
				s.to = append(s.to, step{n, r})
			}
		}
		break
	}
	return s
}

// offer is upgrades that take an exposed package to a better release.
type offer struct {
	bundle *bundle
	steps  []step
	loss   []float64 // by step, what waiting for a later day loses, as job.loss
	choice *choice
}

// slot is what one slot of today buys: a release of a shared package, or of a
// package of one deployment in plain.
type slot struct {
	paid    bool
	choices []*choice // that need it
}

// choice is slots that some offers need.
type choice struct {
	slots  []*slot
	offers []*offer // one of each deployment at most
	number int
	score  float64
	at     int // in the queue, from 1 on
	round  int // the last one that looked at it
	after  int // how many slots were spent when its score was last raised
}

func (c *choice) unpaid() int {
	n := 0
	for _, s := range c.slots {
		if !s.paid {
			n++
		}
	}
	return n
}

// findOffers fills in the offers of a job and its best target, the one of the
// first offer. A job without any has nothing to wait for and no gain.
func (b *bundle) findOffers(j *job, work *int) {
	for _, at := range j.ranked {
		if *work >= bundleWork || len(j.offers) == offersPerJob {
			return
		}
		small := b.fit.smallest(j.place, j.targets[at])
		*work += small.work
		if small.to == nil {
			continue
		}
		if len(j.offers) == 0 {
			j.best = at
		}
		j.offers = append(j.offers, &offer{bundle: b, steps: small.to})
	}
}

// size is how many upgrades the best offer of a job takes.
func (j *job) size() int { return len(j.offers[0].steps) }

// market is today's slots and who wants them.
type market struct {
	draft   *draft
	price   []float64
	choices []*choice
	queue   choiceQueue
	spent   int    // slots
	takers  []*job // of what was bought, in that order
	round   int
}

// newMarket makes the choices out of the offers of all jobs, after setting what
// each job can expect of a later day.
func (d *draft) newMarket(groups []*group, price []float64) *market {
	m := &market{draft: d, price: price}
	inParallel(len(groups), func(i int) { groups[i].setWaits(price) })
	inParallel(len(d.bundles), func(i int) {
		for _, j := range d.bundles[i].jobs {
			if j == nil || !j.today() {
				continue
			}
			for _, o := range j.offers {
				o.loss = make([]float64, len(o.steps))
				for n, s := range o.steps {
					o.loss[n] = o.bundle.jobs[s.place].loss(s.release)
				}
			}
		}
	})
	shared := make([][]*slot, len(d.paid)) // by package and release
	single := map[*slot]*choice{}
	several := map[[maxOffer]int]*choice{}
	number := map[*slot]int{}
	for _, b := range d.bundles {
		if b.days[0] != 0 {
			continue
		}
		own := map[step]*slot{}
		for _, j := range b.jobs {
			if j == nil {
				continue
			}
			for _, o := range j.offers {
				slots := make([]*slot, len(o.steps))
				for n, s := range o.steps {
					at := &slots[n]
					if b.jobs[s.place].outlook.plain {
						if *at = own[s]; *at == nil {
							*at = &slot{}
							own[s] = *at
						}
					} else {
						p := b.fit.number[s.place]
						if shared[p] == nil {
							shared[p] = make([]*slot, len(b.fit.table.releases[p]))
						}
						if *at = shared[p][s.release]; *at == nil {
							*at = &slot{}
							shared[p][s.release] = *at
						}
					}
				}
				var c *choice
				var key [maxOffer]int
				if len(slots) == 1 {
					c = single[slots[0]]
				} else {
					for n, s := range slots {
						if number[s] == 0 {
							number[s] = len(number) + 1
						}
						key[n] = number[s]
					}
					slices.Sort(key[:])
					c = several[key]
				}
				if c == nil {
					c = &choice{slots: slots, number: len(m.choices)}
					m.choices = append(m.choices, c)
					if len(slots) == 1 {
						single[slots[0]] = c
					} else {
						several[key] = c
					}
					for _, s := range slots {
						s.choices = append(s.choices, c)
					}
				}
				if last := len(c.offers) - 1; last < 0 || c.offers[last].bundle != b {
					o.choice = c
					c.offers = append(c.offers, o)
				}
			}
		}
	}
	return m
}

// worth is what the deployments lose if a choice is not bought today, with what
// is bought already. It counts every offer that the slots of the choice make
// complete, and adds those that are taken to the list when there is one.
func (m *market) worth(c *choice, taken *[]*offer) float64 {
	m.round++
	sum := 0.0
	var several []*bundle // those with more than one offer
	visit := func(c *choice) {
		for _, o := range c.offers {
			b := o.bundle
			loss, ok := m.adds(o, b.to)
			if !ok || loss <= tiny {
				continue
			}
			if b.touched() && !o.goesWith(b.to) {
				continue
			}
			if b.round != m.round {
				b.round, b.offers = m.round, b.offers[:0]
				several = append(several, b)
			}
			b.offers = append(b.offers, valued{o, loss})
		}
	}
	if len(c.slots) == 1 && len(c.slots[0].choices) == 1 {
		visit(c)
	} else {
		c.round = m.round
		visit(c)
		for _, s := range c.slots {
			if s.paid {
				continue
			}
			for _, other := range s.choices {
				if other.round != m.round {
					other.round = m.round
					if !slices.ContainsFunc(other.slots, func(s *slot) bool { return !s.paid && !slices.Contains(c.slots, s) }) {
						visit(other)
					}
				}
			}
		}
	}
	for _, b := range several {
		if len(b.offers) == 1 {
			sum += b.offers[0].loss
			if taken != nil {
				*taken = append(*taken, b.offers[0].offer)
			}
			continue
		}
		slices.SortStableFunc(b.offers, func(x, y valued) int { return cmp.Compare(y.loss, x.loss) })
		to := b.to
		for n, o := range b.offers {
			loss, ok := m.adds(o.offer, to)
			if !ok || loss <= tiny {
				continue
			}
			if n > 0 && !o.goesWith(to) {
				continue
			}
			to = o.over(to)
			sum += loss
			if taken != nil {
				*taken = append(*taken, o.offer)
			}
		}
	}
	return sum
}

type valued struct {
	*offer
	loss float64
}

func (b *bundle) touched() bool { return !slices.Equal(b.to, b.fit.running) }

// over returns the releases in to with the upgrades of the offer.
func (o *offer) over(to []int) []int {
	to = slices.Clone(to)
	for _, s := range o.steps {
		to[s.place] = s.release
	}
	return to
}

// goesWith reports whether rule 3 allows the offer next to the upgrades in to,
// which it allows. Only requirements of and on what the offer upgrades can fail.
func (o *offer) goesWith(to []int) bool {
	var before [maxOffer]int
	for n, s := range o.steps {
		before[n] = to[s.place]
		to[s.place] = s.release
	}
	ok := !slices.ContainsFunc(o.steps, func(s step) bool { return !o.bundle.fit.goes(s.place, s.release, to) })
	for n, s := range o.steps {
		to[s.place] = before[n]
	}
	return ok
}

// adds is what the deployment loses if the offer waits, when it ends up as in to
// without it. It is not ok when that has an upgrade to another release already.
func (m *market) adds(o *offer, to []int) (loss float64, ok bool) {
	b, steps, extra := o.bundle, 0, 0.0
	var path [horizon]float64
	isPlain := b.jobs[o.steps[0].place].outlook.plain
	for n, s := range o.steps {
		switch to[s.place] {
		case s.release:
			continue
		case b.fit.running[s.place]:
		default:
			return 0, false
		}
		steps++
		if !isPlain || len(o.steps) == 1 {
			loss += o.loss[n]
			continue
		}
		// In plain the upgrades of an offer take a slot each whenever they go, so
		// the whole offer is compared with the whole of it on a later day.
		j := b.jobs[s.place]
		loss += j.saves(s.release)
		if len(j.offers) > 0 {
			extra += j.second
			for _, k := range j.days[1:] {
				path[k] += j.gain[k] + j.followUp[k]
			}
		}
	}
	if isPlain && len(o.steps) > 1 {
		wait := 0.0
		for _, k := range b.days[1:] {
			wait = max(wait, path[k]-float64(steps)*m.price[k])
		}
		loss += extra - wait
	}
	return b.trust * loss, true
}

// buy spends the slots on one choice after another, always the one that is worth
// most for its slots.
func (m *market) buy() {
	for _, c := range m.choices {
		if m.rate(c); c.score > 0 {
			c.at = len(m.queue) + 1
			m.queue = append(m.queue, c)
		}
	}
	heap.Init(&m.queue)
	var taken []*offer
	for len(m.queue) > 0 {
		c := m.queue[0]
		before := c.score
		taken = taken[:0]
		m.rateFor(c, &taken)
		if c.score <= 0 || c.unpaid() > m.draft.slots-m.spent {
			heap.Pop(&m.queue)
			continue
		}
		if c.score < before {
			if heap.Fix(&m.queue, 0); m.queue[0] != c {
				continue
			}
		}
		heap.Pop(&m.queue)
		var bought []*slot // those that the upgrades use
		for _, o := range taken {
			for _, s := range o.steps {
				if o.bundle.to[s.place] != s.release {
					o.bundle.to[s.place] = s.release
					m.takers = append(m.takers, o.bundle.jobs[s.place])
				}
			}
			for _, s := range o.choice.slots {
				if !s.paid {
					m.spent++
					bought = append(bought, s)
					s.paid = true
				}
			}
		}
		// What needs some of the same slots has become cheaper.
		c.after = m.spent
		for _, s := range bought {
			for _, other := range s.choices {
				if other.after == m.spent || len(other.slots) == 1 {
					continue
				}
				other.after = m.spent
				m.rate(other)
				switch {
				case other.at > 0:
					heap.Fix(&m.queue, other.at-1)
				case other.score > 0:
					heap.Push(&m.queue, other)
				}
			}
		}
	}
}

// deliver adds to the plan what the deployments are to get. Each upgrade goes to
// the release that saves most among those that were bought, the newest of equals,
// as a later choice may have brought a better one.
func (m *market) deliver() {
	d := m.draft
	bought := make([]releaseSet, len(d.paid))
	for _, j := range m.takers {
		if fit := j.bundle.fit; !j.outlook.plain {
			p := fit.number[j.place]
			if bought[p] == nil {
				bought[p] = make(releaseSet, wordsFor(len(fit.table.releases[p])))
			}
			bought[p].add(j.bundle.to[j.place])
		}
	}
	for _, j := range m.takers {
		b, best := j.bundle, j.bundle.to[j.place]
		if !j.outlook.plain {
			for release := range bought[b.fit.number[j.place]].each {
				if release > j.running && b.fit.goes(j.place, release, b.to) &&
					(j.saves(release) > j.saves(best) || j.saves(release) == j.saves(best) && release > best) {
					best = release
				}
			}
		}
		d.add(j, best)
	}
}

func (m *market) rate(c *choice) { m.rateFor(c, nil) }

// rateFor sets the score of a choice: what it is worth for the slots it takes.
func (m *market) rateFor(c *choice, taken *[]*offer) {
	c.score = scoreOf(m.worth(c, taken), c.unpaid())
}

func scoreOf(worth float64, slots int) float64 {
	switch {
	case worth <= tiny:
		return 0
	case slots == 0:
		return math.MaxFloat64 // it costs nothing
	case slots == 1:
		return worth
	}
	return worth / math.Pow(float64(slots), slotPower)
}

// choiceQueue has the choice with the highest score on top, and of equal ones
// the first.
type choiceQueue []*choice

func (q choiceQueue) Len() int { return len(q) }
func (q choiceQueue) Less(i, j int) bool {
	return cmp.Or(cmp.Compare(q[j].score, q[i].score), cmp.Compare(q[i].number, q[j].number)) < 0
}
func (q choiceQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	q[i].at, q[j].at = i+1, j+1
}
func (q *choiceQueue) Push(x any) {
	c := x.(*choice)
	c.at = len(*q) + 1
	*q = append(*q, c)
}
func (q *choiceQueue) Pop() any {
	last := len(*q) - 1
	c := (*q)[last]
	c.at = 0
	*q = (*q)[:last]
	return c
}

// ride gives out what is paid for already: each upgrade, or set of upgrades that
// go together, to releases that have a slot, unless it is expected to weigh more
// than what runs. It returns how much of the work it may do is left.
func (d *draft) ride(groups []*group, work int) int {
	d.work = work
	for _, g := range groups {
		if !g.shared() {
			continue
		}
		for _, j := range g.jobs {
			paid := d.paid[j.bundle.fit.number[j.place]]
			if paid == nil {
				break
			}
			if j.today() && !j.upgraded && !d.rideAlone(j, paid) && len(j.offers) > 0 {
				d.rideTogether(j, paid)
			}
		}
	}
	return d.work
}

// rideAlone upgrades a job to the paid release that saves most, the newest of
// equals.
func (d *draft) rideAlone(j *job, paid releaseSet) bool {
	best, saves := -1, 0.0
	for release := range paid.each {
		if release > j.running && j.bundle.fit.goes(j.place, release, j.bundle.to) {
			if x := j.saves(release); x >= saves {
				best, saves = release, x
			}
		}
	}
	if best < 0 {
		return false
	}
	d.add(j, best)
	if j.bundle.search != nil {
		j.bundle.pin()
	}
	return true
}

// rideTogether does the same with others of the deployment that have to go along.
func (d *draft) rideTogether(j *job, paid releaseSet) {
	goals, any := make(releaseSet, len(paid)), false
	for _, at := range j.ranked {
		if release := j.targets[at]; paid.has(release) {
			goals.add(release)
			any = true
		}
	}
	if !any || d.work <= 0 {
		return
	}
	b := j.bundle
	d.prepare(j, nil)
	b.search.limit = min(efforts.first, d.work)
	to := b.search.find(b.sets, j.place, goals, 0)
	d.work -= b.search.work
	if to == nil {
		return
	}
	saves := 0.0
	for i, release := range to {
		if release != b.to[i] {
			saves += b.jobs[i].saves(release)
		}
	}
	if saves >= 0 {
		d.upgradeTo(j, to)
	}
}

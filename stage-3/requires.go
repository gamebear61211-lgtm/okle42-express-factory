package main

import (
	"math"
	"math/bits"
	"slices"
)

// What requirements allow a plan to do with one deployment. Rule 3 of §1 wants
// every requirement of and on an upgraded package to hold once the deployment's
// upgrades are carried out together.
//
// Each package a deployment runs stays at its release or moves to a newer one.
// A requirement then is a rule about two packages: when either moves, the
// required one ends up inside the range. Releases are numbered in their order,
// so a range is a run of numbers. That makes a search possible that is exact and
// still fast: it keeps, for every package, the set of releases that can still be
// part of an answer, and takes out those that no release of another package goes
// with, before it has to try any.

// span is a run of release numbers, from first up to but not including end.
type span struct{ first, end int32 }

// releaseSet is a set of release numbers.
type releaseSet []uint64

func wordsFor(n int) int { return (n + 63) / 64 }

func (s releaseSet) has(i int) bool { return s[i/64]&(1<<(i%64)) != 0 }
func (s releaseSet) add(i int)      { s[i/64] |= 1 << (i % 64) }
func (s releaseSet) remove(i int)   { s[i/64] &^= 1 << (i % 64) }

func (s releaseSet) count() int {
	n := 0
	for _, word := range s {
		n += bits.OnesCount64(word)
	}
	return n
}

// word is the part of a span that lies in word i of a set.
func (s span) word(i int) uint64 {
	from, to := max(int(s.first)-64*i, 0), min(int(s.end)-64*i, 64)
	if from >= to {
		return 0
	}
	return ^uint64(0) >> (64 - (to - from)) << from
}

// each gives the releases of a set, oldest first.
func (s releaseSet) each(yield func(int) bool) {
	for i, word := range s {
		for ; word != 0; word &= word - 1 {
			if !yield(64*i + bits.TrailingZeros64(word)) {
				return
			}
		}
	}
}

// matches lists for every release of one package the set of releases of another
// that requirements let it run with, one set after the other.
type matches struct {
	words int // of a set
	bits  releaseSet
}

func allMatch(releases, others int) matches {
	m := matches{words: wordsFor(others)}
	m.bits = make(releaseSet, releases*m.words)
	every := span{0, int32(others)}
	for i := range m.bits {
		m.bits[i] = every.word(i % m.words)
	}
	return m
}

func (m matches) of(release int) releaseSet { return m.bits[release*m.words : (release+1)*m.words] }

// link is what the releases of one package require of another.
type link struct {
	to       int        // the required package
	names    releaseSet // the releases that require it at all
	accepts  matches    // by release of the requiring package
	accepted matches    // the same by release of the required one
}

// requirementTable holds the requirements of all releases, by number. It is
// the same until there is another release or yank.
type requirementTable struct {
	number   map[packageID]int
	releases [][]release // by package
	links    [][]link    // by package
	unusable []releaseSet
}

// requirementTable returns the table for the releases there are now.
func (s *state) requirementTable() *requirementTable {
	if s.table != nil {
		return s.table
	}
	t := &requirementTable{number: make(map[packageID]int, len(s.releases))}
	for id, releases := range s.releases {
		t.number[id] = len(t.releases)
		t.releases = append(t.releases, releases)
	}
	t.links = make([][]link, len(t.releases))
	t.unusable = make([]releaseSet, len(t.releases))
	inParallel(len(t.releases), t.read)
	s.table = t
	return t
}

// read fills in one package.
func (t *requirementTable) read(i int) {
	releases := t.releases[i]
	t.unusable[i] = make(releaseSet, wordsFor(len(releases)))
	at := map[string]int{}
	for n, r := range releases {
		if r.yanked {
			t.unusable[i].add(n)
		}
		for _, one := range r.requires {
			to, released := t.number[packageID{r.Ecosystem, one.Name}]
			if !released { // so nobody runs it
				t.unusable[i].add(n)
				continue
			}
			k, known := at[one.Name]
			if !known {
				k = len(t.links[i])
				at[one.Name] = k
				others := len(t.releases[to])
				t.links[i] = append(t.links[i], link{to, make(releaseSet, wordsFor(len(releases))),
					allMatch(len(releases), others), allMatch(others, len(releases))})
			}
			l := &t.links[i][k]
			l.names.add(n)
			inside := releaseSpan(t.releases[to], one.Range)
			accepts := l.accepts.of(n)
			for w := range accepts {
				accepts[w] = inside.word(w)
			}
			for other := range t.releases[to] {
				if !accepts.has(other) {
					l.accepted.of(other).remove(n)
				}
			}
		}
	}
}

// releaseSpan is the releases inside a range.
func releaseSpan(releases []release, r versionRange) span {
	s := span{0, int32(len(releases))}
	if r.Introduced != nil {
		first, _ := findRelease(releases, *r.Introduced)
		s.first = int32(first)
	}
	if r.Fixed != nil {
		end, _ := findRelease(releases, *r.Fixed)
		s.end = int32(end)
	}
	return s
}

// arc leads from a package of a deployment to another that it requires, or that
// requires it, with the releases of the other that each of its own goes with.
// The two running releases may stay together whether or not they match.
type arc struct {
	to    int
	match matches
}

// fit is what requirements alone allow on a deployment. It is the same until
// the deployment is scanned or the table changes.
type fit struct {
	table   *requirementTable
	number  []int   // of each package
	running []int   // its release
	start   []int   // where its set is in a releaseSet of the whole deployment
	arcs    [][]arc // from each package
	// root is the releases each package can end up on, the running one among them.
	root releaseSet
	// reach is the root without what plans have found to be out of reach whatever
	// the slots. It may answer a question without a search. It must not be what a
	// search starts from: that could lead to other upgrades than a plan finds that
	// comes first after a restart.
	reach releaseSet
	// moves lists, for each package and release of it, which other packages
	// cannot stay when it goes there, as a bit for each of the first 64. most is
	// the greatest number of those for each package.
	moves [][]uint64
	most  []int
}

func (f *fit) part(all releaseSet, i int) releaseSet { return all[f.start[i]:f.start[i+1]] }

// fitOf returns the fit of a deployment for a table.
func (d *deployment) fitOf(t *requirementTable) *fit {
	if d.fit == nil || d.fit.table != t {
		d.fit = newFit(t, d.Packages)
	}
	return d.fit
}

func newFit(t *requirementTable, packages []installed) *fit {
	n := len(packages)
	f := &fit{table: t, number: make([]int, n), running: make([]int, n), start: make([]int, n+1),
		arcs: make([][]arc, n), moves: make([][]uint64, n), most: make([]int, n)}
	place := make([]int, len(t.releases)) // of each package, counted from 1
	for i, p := range packages {
		f.number[i] = t.number[p.packageID]
		place[f.number[i]] = i + 1
		releases := t.releases[f.number[i]]
		f.running[i], _ = findRelease(releases, p.Version)
		f.start[i+1] = f.start[i] + wordsFor(len(releases))
	}
	f.root = make(releaseSet, f.start[n])
	for i, p := range f.number {
		set := f.part(f.root, i)
		newer := span{int32(f.running[i] + 1), int32(len(t.releases[p]))}
		for w := range set {
			set[w] = newer.word(w) &^ t.unusable[p][w]
		}
		for _, l := range t.links[p] {
			if to := place[l.to] - 1; to >= 0 {
				f.arcs[i] = append(f.arcs[i], arc{to, l.accepts})
				f.arcs[to] = append(f.arcs[to], arc{i, l.accepted})
			} else { // what a release requires does not run, and a plan cannot bring it
				for w := range set {
					set[w] &^= l.names[w]
				}
			}
		}
		set.add(f.running[i])
	}

	// Most requirements turn out to hold whatever the plan does.
	f.dropIdle()
	w := newSearch(f)
	for i := range n {
		w.changed(i)
	}
	w.settle(f.root) // never fails: everything can stay
	f.dropIdle()
	f.countMoves()
	f.reach = slices.Clone(f.root)
	return f
}

// countMoves fills in moves and most.
func (f *fit) countMoves() {
	for i := range f.number {
		f.moves[i] = make([]uint64, 64*(f.start[i+1]-f.start[i]))
		for release := range f.part(f.root, i).each {
			for _, a := range f.arcs[i] {
				if a.to < 64 && !a.match.of(release).has(f.running[a.to]) {
					f.moves[i][release] |= 1 << a.to
				}
			}
			if release != f.running[i] {
				f.most[i] = max(f.most[i], bits.OnesCount64(f.moves[i][release]))
			}
		}
	}
}

// poolFits makes one fit out of those of several deployments that run the same
// packages. Where they run different releases it allows what any of them allows,
// so upgrades that it rules out are ruled out for each: one long search can then
// answer for all. Its running release is one more than there are, and goes with
// whatever goes with a running release of any of them.
func poolFits(fits []*fit) *fit {
	t, n := fits[0].table, len(fits[0].number)
	f := &fit{table: t, number: fits[0].number, running: make([]int, n), start: make([]int, n+1),
		arcs: make([][]arc, n), moves: make([][]uint64, n), most: make([]int, n)}
	place := make([]int, len(t.releases))
	for i, p := range f.number {
		place[p] = i + 1
		f.running[i] = len(t.releases[p])
		f.start[i+1] = f.start[i] + wordsFor(f.running[i]+1)
	}
	f.root = make(releaseSet, f.start[n])
	for i := range n {
		set := f.part(f.root, i)
		for _, one := range fits {
			for release := range one.part(one.reach, i).each {
				if release != one.running[i] {
					set.add(release)
				}
			}
		}
		set.add(f.running[i])
	}
	// widen adds the running releases to the matches from package i to another.
	widen := func(m matches, i, to int) matches {
		wide := matches{words: wordsFor(f.running[to] + 1)}
		wide.bits = make(releaseSet, (f.running[i]+1)*wide.words)
		for release := range f.running[i] {
			copy(wide.of(release), m.of(release))
		}
		for _, one := range fits {
			for w, word := range m.of(one.running[i]) {
				wide.of(f.running[i])[w] |= word
			}
			for release := range f.running[i] {
				if m.of(release).has(one.running[to]) {
					wide.of(release).add(f.running[to])
				}
			}
		}
		return wide
	}
	for i, p := range f.number {
		for _, l := range t.links[p] {
			if to := place[l.to] - 1; to >= 0 {
				f.arcs[i] = append(f.arcs[i], arc{to, widen(l.accepts, i, to)})
				f.arcs[to] = append(f.arcs[to], arc{i, widen(l.accepted, to, i)})
			}
		}
	}
	f.countMoves()
	return f
}

// dropIdle leaves out the arcs that cannot rule out anything that root allows.
func (f *fit) dropIdle() {
	for i := range f.arcs {
		kept := f.arcs[i][:0]
		for _, a := range f.arcs[i] {
			idle, other := true, f.part(f.root, a.to)
			for release := range f.part(f.root, i).each {
				for w, word := range a.match.of(release) {
					idle = idle && other[w]&^word == 0
				}
			}
			if !idle {
				kept = append(kept, a)
			}
		}
		f.arcs[i] = kept
	}
}

// ruleOut takes releases out of reach that no upgrades of the deployment can go
// to, whatever the slots.
func (f *fit) ruleOut(i int, releases releaseSet) {
	newSearch(f).ruleOut(f.reach, i, releases)
}

// reaches reports whether one of the releases may be in reach.
func (f *fit) reaches(i int, releases releaseSet) bool {
	for n, word := range f.part(f.reach, i) {
		if word&releases[n] != 0 {
			return true
		}
	}
	return false
}

// allows reports whether rule 3 allows the upgrades that take each package of
// the deployment from its running release to the one in to: every requirement of
// and on a package that moves holds. What was broken before and is not touched
// does not count.
func (f *fit) allows(to []int) bool {
	for i, release := range to {
		if !f.part(f.root, i).has(release) {
			return false
		}
		if release == f.running[i] {
			continue // the packages that move look at those that stay
		}
		for _, a := range f.arcs[i] {
			if !a.match.of(release).has(to[a.to]) {
				return false
			}
		}
	}
	return true
}

// search looks for upgrades of one deployment that go together.
type search struct {
	fit    *fit
	levels []releaseSet // of the whole deployment, one for each choice on the way
	queue  []int        // packages whose set changed
	queued []bool
	// clashes counts how often a package was left without any release, or left
	// another without one. Such packages are the ones to try first.
	clashes []int
	// short: some sets of upgrades were passed over for want of slots.
	short bool
	// steps counts the levels looked at. After limit of them the search gives up,
	// and has no answer.
	steps, limit int

	// What an answer may cost, set by the plan: a package that is in the plan
	// already costs nothing, nor does a release whose slot is taken.
	done []bool
	paid []releaseSet // by package, nil when none is
	// order lists the releases of a set in the order to try them for package i.
	order func(i int, set releaseSet) []int
}

func newSearch(f *fit) *search {
	return &search{fit: f, queued: make([]bool, len(f.number)), clashes: make([]int, len(f.number)), limit: math.MaxInt}
}

func (w *search) changed(i int) {
	if !w.queued[i] {
		w.queued[i] = true
		w.queue = append(w.queue, i)
	}
}

// settle takes out every release that cannot go with any release left of a
// package that it requires or that requires it, until none is left to take out.
// It reports whether every package still has one.
func (w *search) settle(all releaseSet) bool {
	for len(w.queue) > 0 {
		if !w.narrowAround(all) {
			return false
		}
	}
	return true
}

// narrowAround does this for the packages next to one that changed.
func (w *search) narrowAround(all releaseSet) bool {
	f := w.fit
	last := len(w.queue) - 1
	i := w.queue[last]
	w.queue, w.queued[i] = w.queue[:last], false
	set := f.part(all, i)
	stays := set.has(f.running[i])
	for n := range f.arcs[i] {
		a := &f.arcs[i][n]
		other := f.part(all, a.to)
		fewer, left := false, false
		for k := range other {
			if other[k] == 0 {
				continue
			}
			matched := uint64(0)
			if r := f.running[a.to]; stays && r/64 == k {
				matched = 1 << (r % 64)
			}
			for m, word := range set {
				for ; word != 0 && other[k]&^matched != 0; word &= word - 1 {
					matched |= a.match.bits[(64*m+bits.TrailingZeros64(word))*a.match.words+k]
				}
			}
			if other[k]&^matched != 0 {
				other[k] &= matched
				fewer = true
			}
			left = left || other[k] != 0
		}
		if !left {
			w.clashes[i]++
			w.clashes[a.to]++
			w.forget()
			return false
		}
		if fewer {
			w.changed(a.to)
		}
	}
	return true
}

// forget empties the queue, when the sets it is about are given up.
func (w *search) forget() {
	for _, i := range w.queue {
		w.queued[i] = false
	}
	w.queue = w.queue[:0]
}

// ruleOut takes releases of a package out of the sets, and what then falls.
func (w *search) ruleOut(all releaseSet, i int, releases releaseSet) {
	set := w.fit.part(all, i)
	for n := range set {
		set[n] &^= releases[n]
	}
	w.changed(i)
	w.settle(all) // never fails: what is in the plan and what runs is left
}

// level returns the sets of a level of the search.
func (w *search) level(n int) releaseSet {
	if n == len(w.levels) {
		w.levels = append(w.levels, make(releaseSet, len(w.fit.root)))
	}
	return w.levels[n]
}

// find looks for upgrades that go together with those in from, the sets of the
// deployment as the plan has it so far, that take package i to one of the
// releases in goals, and that take at most slots slots more. It returns the
// release of every package then, or nil when there are no such upgrades. It
// tries the releases in goals before anything else.
func (w *search) find(from releaseSet, i int, goals releaseSet, slots int) []int {
	all := w.level(0)
	copy(all, from)
	set, left := w.fit.part(all, i), uint64(0)
	for n := range set {
		set[n] &= goals[n]
		left |= set[n]
	}
	if left == 0 {
		return nil
	}
	w.changed(i)
	clear(w.clashes)
	w.short, w.steps = false, 0
	return w.try(0, i, slots)
}

func (w *search) gaveUp() bool { return w.steps > w.limit }

// try answers for the sets of a level. A package that cannot stay has to move,
// so it tries each release left of one such package after the other; when every
// one has a single release left, the others can all stay, and that is an answer.
func (w *search) try(level, next, slots int) []int {
	f, all := w.fit, w.level(level)
	if w.steps++; w.gaveUp() {
		w.forget()
		return nil
	}
	// Often a look at the nearest packages is enough to see that slots are short.
	if !w.narrowAround(all) || !w.afford(all, slots) {
		return nil
	}
	for len(w.queue) > 0 {
		if !w.settle(all) || !w.afford(all, slots) {
			return nil
		}
	}
	if next < 0 || f.part(all, next).count() == 1 {
		next = -1
		best := 0.0 // the fewest releases for its clashes
		for i := range f.number {
			set := f.part(all, i)
			if set.has(f.running[i]) {
				continue
			}
			if n := set.count(); n > 1 {
				if score := float64(n) / float64(1+w.clashes[i]); next < 0 || score < best {
					next, best = i, score
				}
			}
		}
	}
	if next < 0 {
		to := make([]int, len(f.number))
		for i := range to {
			to[i] = f.running[i]
			if set := f.part(all, i); !set.has(to[i]) {
				for to[i] = range set.each { // the only one
				}
			}
		}
		return to
	}
	for _, release := range w.order(next, f.part(all, next)) {
		below := w.level(level + 1)
		copy(below, w.level(level))
		set := f.part(below, next)
		clear(set)
		set.add(release)
		w.changed(next)
		if to := w.try(level+1, -1, slots); to != nil || w.gaveUp() {
			return to
		}
	}
	return nil
}

// free reports whether a package can move to a release that has a slot already.
func (w *search) free(all releaseSet, i int) bool {
	for n, word := range w.paid[i] {
		if word&w.fit.part(all, i)[n] != 0 {
			return true
		}
	}
	return false
}

// afford reports whether the packages that have to move can do so within the
// slots. It takes out the releases that would need more slots than are left: for
// themselves, or for the other packages that cannot stay with them.
func (w *search) afford(all releaseSet, slots int) bool {
	f, spare := w.fit, slots
	takes := uint64(0) // the packages that can stay, and take a slot when they do not
	for i := range f.number {
		if w.done[i] || w.free(all, i) {
			continue
		}
		if !f.part(all, i).has(f.running[i]) {
			spare--
		} else if i < 64 {
			takes |= 1 << i
		}
	}
	if spare < 0 {
		w.short = true
		w.forget()
		return false
	}
	for i := range f.number {
		if w.done[i] || spare > f.most[i] {
			continue // no release of it can take more than one slot and those
		}
		set := f.part(all, i)
		counted := !set.has(f.running[i]) && !w.free(all, i)
		for release := range set.each {
			if release == f.running[i] {
				continue
			}
			more := bits.OnesCount64(f.moves[i][release] & takes)
			if !counted && (w.paid[i] == nil || !w.paid[i].has(release)) {
				more++
			}
			if more > spare {
				set.remove(release)
				w.short = true
				w.changed(i)
			}
		}
	}
	return true
}

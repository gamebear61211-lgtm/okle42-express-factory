package main

import (
	"iter"
	"math"
	"slices"
	"sort"
	"strings"
)

// What was so on an earlier day can change: a scan may arrive late. So there are
// two days to a question about the past, the day it is about and the day whose
// knowledge it is to be answered with. Only a scan and a flag can be about an
// earlier day than that of their arrival. Everything else is known from its own
// day on, and since an answer never knows less than the day it is about, only
// those two need to say when they arrived.

// moment puts the requests in order: by day, and those of one day by when they
// were accepted.
type moment struct {
	day   int64
	order int
}

func (m moment) before(n moment) bool { return m.day < n.day || m.day == n.day && m.order < n.order }

// forever is a day after all others. Known until forever is known now.
const forever = math.MaxInt64

// The settings of a deployment only change on the latest day. Their past is kept
// as the values that were replaced, with the day that happened, and a read takes
// the value that stood at the end of its day.

// past holds the replaced values of one thing, oldest first.
type past[T any] []replaced[T]

// replaced is a value that stood at the end of the days before until, back to
// the until of the one before it.
type replaced[T any] struct {
	until int64
	value T
}

// replace notes that old makes way for another value on a day. An old value
// that came on that same day never stood at the end of one, and is forgotten.
func (p *past[T]) replace(old T, day int64) {
	last := int64(0)
	if n := len(*p); n > 0 {
		last = (*p)[n-1].until
	}
	if day > last {
		*p = append(*p, replaced[T]{day, old})
	}
}

// at is the value at the end of a day, when now is the current one.
func (p past[T]) at(day int64, now T) T {
	if i := sort.Search(len(p), func(i int) bool { return p[i].until > day }); i < len(p) {
		return p[i].value
	}
	return now
}

// scan is what a scan said that a deployment ran at a moment, and the day on
// which it was received: the highest accepted day by then.
type scan struct {
	moment
	received int64
	running
}

// ranOn is what the deployment ran at the end of a day, as it was known at the
// end of another.
func (d *deployment) ranOn(day, known int64) running {
	i := sort.Search(len(d.scans), func(i int) bool { return d.scans[i].day > day }) - 1
	for ; i >= 0; i-- {
		if d.scans[i].received <= known {
			return d.scans[i].running
		}
	}
	return nothing
}

// none stands for the number of a release where no version runs.
const none = -1

// versionChange is the number of the release that a package runs from a moment
// on, or none.
type versionChange struct {
	from    moment
	release int
}

// changes gives the packages that run another release after a scan than before,
// with the number of that one, or none.
func changes(before, after running) iter.Seq2[packageID, int] {
	return func(yield func(packageID, int) bool) {
		for i, j := 0, 0; i < len(before.Packages) || j < len(after.Packages); {
			order := 0
			switch {
			case i == len(before.Packages):
				order = 1
			case j == len(after.Packages):
				order = -1
			default:
				order = comparePackages(before.Packages[i].packageID, after.Packages[j].packageID)
			}
			was, is := none, none
			var id packageID
			if order <= 0 {
				id, was = before.Packages[i].packageID, before.releases[i]
				i++
			}
			if order >= 0 {
				id, is = after.Packages[j].packageID, after.releases[j]
				j++
			}
			if was != is && !yield(id, is) {
				return
			}
		}
	}
}

// splice makes a package run a release from a moment until the next one that is
// given, if any, and leaves the rest of its changes as they are.
func splice(all []versionChange, from moment, next *moment, release int) []versionChange {
	i := sort.Search(len(all), func(i int) bool { return from.before(all[i].from) })
	was := none // before and, so far, after it
	if i > 0 {
		was = all[i-1].release
	}
	if was == release {
		return all
	}
	put := []versionChange{{from, release}}
	end := i
	if next != nil {
		// Nothing changes between the two, as no scan lies there.
		after := was
		if i < len(all) && all[i].from == *next {
			after = all[i].release
			end++
		}
		if after != release {
			put = append(put, versionChange{*next, after})
		}
	}
	return slices.Replace(all, i, end, put...)
}

// exposedTo is the exposures of a deployment to one advisory.
type exposedTo struct {
	advisory *advisory
	spells   []spell // by day, as they are known now
	// told has the spells that a late scan has changed, as they were known before.
	told []toldSpell
	// accepted is the acceptances by their first day. Each has the highest until
	// of those up to it, which stands wherever it covers the day.
	accepted []acceptance
}

// spell is an exposure that was open at the end of the days from opened until the
// one before closed, which is forever while it is open.
type spell struct {
	opened, closed int64
	// since is the day on which a late scan told of it, 0 when none had to.
	since int64
}

// toldSpell is a spell that was known until a day, not included.
type toldSpell struct {
	spell
	until int64
}

type acceptance struct{ from, until int64 }

func (e *exposedTo) open() bool {
	return len(e.spells) > 0 && e.spells[len(e.spells)-1].closed == forever
}

// openedBy is the opened day of the exposure that was open at the end of a day,
// as it was known at the end of another.
func (e *exposedTo) openedBy(day, known int64) (int64, bool) {
	for i := len(e.spells) - 1; i >= 0; i-- {
		if s := &e.spells[i]; s.opened <= day && day < s.closed && s.since <= known {
			return s.opened, true
		}
	}
	for i := range e.told {
		if s := &e.told[i]; s.opened <= day && day < s.closed && s.since <= known && known < s.until {
			return s.opened, true
		}
	}
	return 0, false
}

// acceptedUntil is the last day of the acceptances that cover a day, or nil.
func (e *exposedTo) acceptedUntil(day int64) *int64 {
	i := sort.Search(len(e.accepted), func(i int) bool { return e.accepted[i].from > day }) - 1
	if i < 0 || e.accepted[i].until < day {
		return nil
	}
	return &e.accepted[i].until
}

func (e *exposedTo) accept(from, until int64) {
	if n := len(e.accepted); n > 0 {
		until = max(until, e.accepted[n-1].until)
	}
	e.accepted = append(e.accepted, acceptance{from, until})
}

// findExposed finds the place of an advisory in exposed.
func (d *deployment) findExposed(advisoryID string) (int, bool) {
	return slices.BinarySearchFunc(d.exposed, advisoryID, func(e *exposedTo, id string) int {
		return strings.Compare(e.advisory.ID, id)
	})
}

// exposedTo finds the exposures to an advisory, or nil when there never was one.
func (d *deployment) exposedTo(a *advisory) *exposedTo {
	if a.number < len(d.byAdvisory) {
		return d.byAdvisory[a.number]
	}
	return nil
}

func (d *deployment) makeExposedTo(a *advisory) *exposedTo {
	e := d.exposedTo(a)
	if e == nil {
		e = &exposedTo{advisory: a}
		i, _ := d.findExposed(a.ID)
		d.exposed = slices.Insert(d.exposed, i, e)
		d.byAdvisory = append(d.byAdvisory, make([]*exposedTo, max(0, a.number+1-len(d.byAdvisory)))...)
		d.byAdvisory[a.number] = e
	}
	return e
}

// turn opens or closes the exposure to an advisory at the latest moment, if it
// is not so already.
func (d *deployment) turn(a *advisory, open bool, day int64) {
	e := d.exposedTo(a)
	switch {
	case open == (e != nil && e.open()):
	case open:
		e = d.makeExposedTo(a)
		e.spells = append(e.spells, spell{opened: day, closed: forever})
	default:
		last := len(e.spells) - 1
		if e.spells[last].closed = day; e.spells[last].opened == day { // no day ended with it
			e.spells = e.spells[:last]
		}
	}
}

// retell works out all exposures to an advisory again, after a late scan that was
// received on a day. It works in scratch, and returns that for the next time.
func (d *deployment) retell(a *advisory, received int64, scratch []spell) []spell {
	spells := findSpells(scratch[:0], d.ran[a.packageID], a.terms)
	e := d.exposedTo(a)
	if e == nil {
		if len(spells) == 0 {
			return spells
		}
		e = d.makeExposedTo(a)
	}
	// Both lists are by opened day, which no two spells of a list share.
	old := e.spells
	for i := range spells {
		s := &spells[i]
		for len(old) > 0 && old[0].opened < s.opened {
			e.forget(old[0], received)
			old = old[1:]
		}
		s.since = received
		if len(old) > 0 && old[0].opened == s.opened {
			if old[0].closed == s.closed {
				s.since = old[0].since
			} else {
				e.forget(old[0], received)
			}
			old = old[1:]
		}
	}
	for _, s := range old {
		e.forget(s, received)
	}
	e.spells = append(e.spells[:0], spells...)
	return spells
}

// forget keeps a spell that is known no more for reading what was known.
func (e *exposedTo) forget(s spell, received int64) {
	if s.since < received {
		e.told = append(e.told, toldSpell{s, received})
	}
}

// findSpells works out when a package ran a release that an advisory covered, and
// adds that to an empty list.
func findSpells(spells []spell, ran []versionChange, all []terms) []spell {
	release, open := none, false
	var covers []bool
	for len(ran) > 0 || len(all) > 0 {
		var day int64
		if len(all) == 0 || len(ran) > 0 && ran[0].from.before(all[0].from) {
			day, release, ran = ran[0].from.day, ran[0].release, ran[1:]
		} else {
			day, covers, all = all[0].from.day, all[0].covers, all[1:]
		}
		now := release != none && covers != nil && covers[release]
		switch {
		case now == open:
		case now:
			spells = append(spells, spell{opened: day, closed: forever})
		default:
			last := len(spells) - 1
			if spells[last].closed = day; spells[last].opened == day { // no day ended with it
				spells = spells[:last]
			}
		}
		open = now
	}
	return spells
}

// exposures gives the exposures that were open at the end of a day by advisory
// id, as they were known at the end of another. The first is the one after an
// advisory id.
func (d *deployment) exposures(day, known int64, after string) iter.Seq[exposure] {
	return func(yield func(exposure) bool) {
		first, found := d.findExposed(after)
		if found {
			first++
		}
		for _, e := range d.exposed[first:] {
			opened, open := e.openedBy(day, known)
			if !open {
				continue
			}
			a := e.advisory
			one := exposure{advisory: a, openedDay: opened, severity: a.severityOn(day),
				exploited: a.exploitedBy(day, known), acceptedUntil: e.acceptedUntil(day)}
			one.fixBy = opened + daysToFix(one.severity)
			one.overdue = day > one.fixBy && one.acceptedUntil == nil
			if !yield(one) {
				return
			}
		}
	}
}

// reach tells which top-level packages reach each package a deployment runs.
// Packages are numbered as the deployment lists them, and the set of package i
// is words bits[i*words:(i+1)*words]: there is one for every scan, so it is small.
type reach struct {
	words int
	bits  []uint64
}

// findReach follows requires, which lists the packages that package i requires,
// from every package that no other requires.
func findReach(requires [][]int) reach {
	n := len(requires)
	r := reach{words: (n + 63) / 64}
	r.bits = make([]uint64, n*r.words)
	required := make([]bool, n)
	for _, all := range requires {
		for _, i := range all {
			required[i] = true
		}
	}
	var next []int
	for top := range n {
		if required[top] {
			continue
		}
		next = append(next, top)
		for len(next) > 0 {
			i := next[len(next)-1]
			next = next[:len(next)-1]
			word, bit := &r.bits[i*r.words+top/64], uint64(1)<<(top%64)
			if *word&bit == 0 {
				*word |= bit
				next = append(next, requires[i]...)
			}
		}
	}
	return r
}

// via names the top-level packages that reach package i, in package order. All
// are of its ecosystem, as requirements are.
func (r running) via(i int) []string {
	names := []string{}
	for top, p := range r.Packages {
		if r.reach.bits[i*r.reach.words+top/64]&(1<<(top%64)) != 0 {
			names = append(names, p.Name)
		}
	}
	return names
}

// running is what a scan reported.
type running struct {
	Packages    []installed `json:"packages"` // by package
	LastScanDay *int64      `json:"last_scan_day"`

	releases []int // the number of the release of each package
	reach    reach
}

// nothing is what a deployment runs before its first scan.
var nothing = running{Packages: []installed{}}

// find returns the place of a package in Packages.
func (r running) find(id packageID) (int, bool) {
	return slices.BinarySearchFunc(r.Packages, id, func(p installed, id packageID) int {
		return comparePackages(p.packageID, id)
	})
}

// runs returns the version of a package the deployment runs.
func (r running) runs(id packageID) (version, bool) {
	i, found := r.find(id)
	if !found {
		return version{}, false
	}
	return r.Packages[i].Version, true
}

// acceptedUntil is the last day of the acceptances of the exposure to an advisory
// that cover a day, or nil.
func (d *deployment) acceptedUntil(a *advisory, day int64) *int64 {
	if e := d.exposedTo(a); e != nil {
		return e.acceptedUntil(day)
	}
	return nil
}

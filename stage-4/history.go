package main

import (
	"iter"
	"slices"
	"sort"
)

// What a deployment was on an earlier day is kept as the changes since: every
// value that was replaced, with the day that happened. A read of the past takes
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

// closedExposure is an exposure that was open at the end of the days from its
// openedDay until the one before closedDay.
type closedExposure struct {
	exposure
	closedDay int64
}

// openOn gives the exposures that were open at the end of a day, in no order.
func (d *deployment) openOn(day int64) iter.Seq[exposure] {
	return func(yield func(exposure) bool) {
		for _, e := range d.open {
			if e.openedDay <= day && !yield(e) {
				return
			}
		}
		closedLater := sort.Search(len(d.closed), func(i int) bool { return d.closed[i].closedDay > day })
		for _, e := range d.closed[closedLater:] {
			if e.openedDay <= day && !yield(e.exposure) {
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

	reach reach
}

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

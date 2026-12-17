package main

import (
	"cmp"
	"slices"
	"strings"
)

var ecosystems = []string{plain, wren, heron, crane}

func isEcosystem(s string) bool { return slices.Contains(ecosystems, s) }

// packageID is a package: its ecosystem and its name together. Records embed
// it, so that they name both.
type packageID struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"package"`
}

func comparePackages(a, b packageID) int {
	return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Name, b.Name))
}

// packageRef is a package as a request names it. Without an ecosystem it is in
// plain, but the request is a different one for §12, so the ref keeps that.
type packageRef struct {
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"package"`
}

func (r packageRef) id() packageID { return packageID{cmp.Or(r.Ecosystem, plain), r.Name} }

// release is a released version, with the text it was released with.
type release struct {
	packageID
	number   int // counts those of the package from 0, in the order they came
	version  version
	requires []requirement
	yanked   bool
}

// requirement is what a release requires of another package of its ecosystem.
type requirement struct {
	Name  string       `json:"package"`
	Range versionRange `json:"range"`
}

func findRelease(releases []release, v version) (int, bool) {
	return slices.BinarySearchFunc(releases, v, func(r release, v version) int { return r.version.compare(v) })
}

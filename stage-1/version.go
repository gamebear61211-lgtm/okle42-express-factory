package main

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
)

// version is MAJOR.MINOR.PATCH (§3). Its text form is canonical, so two
// versions are equal exactly when their texts are.
type version struct{ major, minor, patch uint32 }

var versionText = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func parseVersion(s string) (version, bool) {
	m := versionText.FindStringSubmatch(s)
	if m == nil {
		return version{}, false
	}
	var part [3]uint32
	for i := range part {
		n, _ := strconv.ParseUint(m[i+1], 10, 32) // nine digits always fit
		part[i] = uint32(n)
	}
	return version{part[0], part[1], part[2]}, true
}

func (v version) compare(w version) int {
	return cmp.Or(cmp.Compare(v.major, w.major), cmp.Compare(v.minor, w.minor), cmp.Compare(v.patch, w.patch))
}

func (v version) String() string {
	return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
}

func (v version) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

// versionRange holds the versions from introduced up to but not including
// fixed. A nil end is open.
type versionRange struct {
	Introduced *version `json:"introduced"`
	Fixed      *version `json:"fixed"`
}

func (r versionRange) contains(v version) bool {
	return (r.Introduced == nil || v.compare(*r.Introduced) >= 0) &&
		(r.Fixed == nil || v.compare(*r.Fixed) < 0)
}

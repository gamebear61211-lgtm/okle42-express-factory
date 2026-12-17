package main

import (
	"encoding/binary"
	"regexp"
	"strconv"
	"strings"
)

// The ecosystems. Each has its own version text and its own order.
const (
	plain = "plain"
	wren  = "wren"
	heron = "heron"
	crane = "crane"
)

const maxVersionText = 64

// version is a version of one ecosystem: its text as it was given, and a key
// that puts the versions of the ecosystem in order. Two versions are the same
// version exactly when their keys are equal, however they are written.
type version struct{ key, text string }

// parseVersion reads a version of an ecosystem, or reports that text is none.
func parseVersion(ecosystem, text string) (version, bool) {
	if len(text) > maxVersionText {
		return version{}, false
	}
	var key []byte
	ok := false
	switch ecosystem {
	case plain:
		key, ok = plainKey(text)
	case wren:
		key, ok = wrenKey(text)
	case heron:
		key, ok = heronKey(text)
	case crane:
		key, ok = craneKey(text)
	}
	if !ok {
		return version{}, false
	}
	return version{string(key), text}, true
}

// compare orders two versions of one ecosystem: negative when v is older than
// w, zero when they are the same version.
func (v version) compare(w version) int { return strings.Compare(v.key, w.key) }

func (v version) String() string { return v.text }

func (v version) MarshalText() ([]byte, error) { return []byte(v.text), nil }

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

// --- keys
//
// A key is the version's parts from the most to the least important, each
// written so that comparing bytes compares the parts. Numbers have at most nine
// digits and take four bytes, the highest first.

const number = `(?:0|[1-9][0-9]{0,8})`

func addNumber(key []byte, digits string) []byte {
	n, _ := strconv.ParseUint(digits, 10, 32) // nine digits always fit, and no digits are 0
	return binary.BigEndian.AppendUint32(key, uint32(n))
}

var plainText = regexp.MustCompile(`^(` + number + `)\.(` + number + `)\.(` + number + `)$`)

func plainKey(text string) ([]byte, bool) {
	m := plainText.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	var key []byte
	for _, part := range m[1:] {
		key = addNumber(key, part)
	}
	return key, true
}

var (
	wrenIdentifiers = regexp.MustCompile(`^[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*$`)
	onlyDigits      = regexp.MustCompile(`^[0-9]+$`)
	onlyNumber      = regexp.MustCompile(`^` + number + `$`)
)

// After MAJOR.MINOR.PATCH comes wrenRelease, or the pre-release: each
// identifier behind its kind, then wrenEnd. A shorter pre-release ends where a
// longer one goes on, and is older.
const (
	wrenEnd          = 0 // also ends an alphanumeric identifier; its characters are higher
	wrenAlphanumeric = 1
	wrenNumeric      = 2
	wrenRelease      = 3
)

func wrenKey(text string) ([]byte, bool) {
	rest, build, hasBuild := strings.Cut(text, "+")
	if hasBuild && !wrenIdentifiers.MatchString(build) {
		return nil, false
	}
	core, pre, hasPre := strings.Cut(rest, "-")
	key, ok := plainKey(core)
	if !ok {
		return nil, false
	}
	if !hasPre {
		return append(key, wrenRelease), true
	}
	if !wrenIdentifiers.MatchString(pre) {
		return nil, false
	}
	for _, identifier := range strings.Split(pre, ".") {
		if !onlyDigits.MatchString(identifier) {
			key = append(key, wrenAlphanumeric)
			key = append(key, identifier...)
			key = append(key, wrenEnd)
		} else if onlyNumber.MatchString(identifier) {
			key = addNumber(append(key, wrenNumeric), identifier)
		} else {
			return nil, false
		}
	}
	return append(key, wrenEnd), true
}

var heronText = regexp.MustCompile(`^(?:(` + number + `)!)?(` + number + `(?:\.` + number + `){0,4})(?:(a|b|rc|\.post|\.dev)(` + number + `))?$`)

const heronRelease = 5 // the most numbers a release has

// heronSuffix orders the suffixes. The empty one is a version without any.
var heronSuffix = map[string]byte{".dev": 0, "a": 1, "b": 2, "rc": 3, "": 4, ".post": 5}

func heronKey(text string) ([]byte, bool) {
	m := heronText.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	key := addNumber(nil, m[1])
	release := strings.Split(m[2], ".")
	for i := range heronRelease {
		part := "0"
		if i < len(release) {
			part = release[i]
		}
		key = addNumber(key, part)
	}
	return addNumber(append(key, heronSuffix[m[3]]), m[4]), true
}

var (
	craneText = regexp.MustCompile(`^(?:(` + number + `):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$`)
	craneRuns = regexp.MustCompile(`([^0-9]*)([0-9]*)`)
)

func craneKey(text string) ([]byte, bool) {
	m := craneText.FindStringSubmatch(text)
	if m == nil {
		return nil, false
	}
	revision := m[3]
	if revision == "" {
		revision = "0"
	}
	key, ok := addCranePart(addNumber(nil, m[1]), m[2])
	if !ok {
		return nil, false
	}
	return addCranePart(key, revision)
}

// The characters of a run that are not digits, and its end, in order. Letters
// are themselves, and lie between craneEnd and craneDot.
const (
	craneTilde = 1
	craneEnd   = 2
	craneDot   = 200
	cranePlus  = 201
)

// addCranePart writes the runs of an upstream part or a revision in pairs, a
// run of other characters and then a run of digits, and craneEnd at the end.
//
// A part that ends compares as if empty runs followed. Only the first pair of a
// part can start with an empty run, so craneEnd, which is what an empty run
// starts with, meets a run that is not empty or another end: never a pair that
// would have to be equal to nothing.
func addCranePart(key []byte, part string) ([]byte, bool) {
	for _, run := range craneRuns.FindAllStringSubmatch(part, -1) {
		if run[0] == "" {
			continue
		}
		for _, c := range []byte(run[1]) {
			switch c {
			case '~':
				c = craneTilde
			case '.':
				c = craneDot
			case '+':
				c = cranePlus
			}
			key = append(key, c)
		}
		if len(run[2]) > 9 {
			return nil, false
		}
		key = addNumber(append(key, craneEnd), run[2])
	}
	return append(key, craneEnd), true
}

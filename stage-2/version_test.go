package main

import (
	"cmp"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var ecosystems = []string{plain, wren, heron, crane}

func parsed(t *testing.T, ecosystem, text string) version {
	t.Helper()
	v, ok := parseVersion(ecosystem, text)
	if !ok {
		t.Fatalf("%s %q was rejected", ecosystem, text)
	}
	if v.String() != text {
		t.Fatalf("%s %q became %q", ecosystem, text, v)
	}
	return v
}

func TestVersionText(t *testing.T) {
	padded := func(n int) string { return strings.Repeat("a", n-len("1.0.0-")) }
	for ecosystem, texts := range map[string]struct{ good, bad []string }{
		plain: {
			[]string{"0.0.0", "1.10.0", "999999999.999999999.999999999"},
			[]string{"", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.03", "1.2.3-a", "1.2.3+a", "1.2.3\n", " 1.2.3", "v1.2.3",
				"1.2.-3", "1.2.+3", "1..3", "1000000000.0.0", "1.2.٣"},
		},
		wren: {
			[]string{"1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0+01", "1.0.0+0000000000", "1.0.0-0", "1.0.0-999999999",
				"1.0.0-01a", "1.0.0-0-1", "1.0.0--", "1.0.0---1.-", "1.0.0+-", "1.0.0+a-b", "1.0.0-1234567890a", "1.0.0-" + padded(64)},
			[]string{"", "1.4", "1.4.0.1", "01.4.0", "1.4.0-", "1.4.0+", "1.4.0-+a", "1.4.0-a+", "1.4.0-a..b", "1.4.0-.a", "1.4.0-a.", "1.4.0+a..b",
				"1.0.0-01", "1.0.0-a.00", "1.0.0-1000000000", "1.0.0+a+b", "1.0.0-a_b", "1.0.0-é", "1.0.0 ", "1.0.0-a\n", "1000000000.0.0",
				"v1.0.0", "1.0.0-" + padded(65)},
		},
		heron: {
			[]string{"2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0", "1.2.3.4.5", "0!1", "1a0", "1b999999999", "999999999!1",
				"999999999", "1.2.3.4.5.post0"},
			[]string{"", "1.2.3.4.5.6", "01", "1.02", "01!1", "!1", "1!", "1!2!3", "2.0rc", "2.0rc01", "2.0c1", "2.0RC1", "2.0.rc1", "2.0post1", "2.0dev1",
				"2.0.post", "2.0a1.post1", "2.0a1.dev1", "2.0.post1.dev1", "2.0-1", "2.0+a", "1.", ".1", "1..2", "1000000000", "1.0a1000000000",
				"1000000000!1", "1.0\n", "v1.0"},
		},
		crane: {
			[]string{"1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "1.", "0:1.00-0", "1.0-~", "1.0-a", "1.0-+", "001", "000000001", "1.999999999",
				"1-000000000", "999999999:1", "1" + strings.Repeat("a", 63)},
			[]string{"", "a1", "~1", ".1", "1.0-", "-1", "1-2-3", "1:2:3", ":1", "1:", "01:1", "1000000000:1", "1234567890", "0000000001", "1.1234567890",
				"1-1234567890", "1.0_1", "1.0 ", "1.0\n", "1.0é", "1!1", "1" + strings.Repeat("a", 64)},
		},
		"other": {nil, []string{"1.0.0"}},
	} {
		for _, text := range texts.good {
			parsed(t, ecosystem, text)
		}
		for _, text := range texts.bad {
			if _, ok := parseVersion(ecosystem, text); ok {
				t.Errorf("%s %q was accepted", ecosystem, text)
			}
		}
	}
}

// Every line goes from the oldest to the newest; versions between which there
// is an = are the same version.
func TestVersionOrder(t *testing.T) {
	for ecosystem, lines := range map[string][]string{
		plain: {
			"0.0.1 0.1.0 0.9.9 0.10.0 1.0.0 1.9.0 1.10.0 2.0.0 10.0.0",
		},
		wren: {
			"1.9.0 1.10.0-a 1.10.0 1.10.1-0 1.10.1 2.0.0-z 2.0.0",
			"1.0.0-alpha 1.0.0-1 1.0.0",                    // numeric is newer than alphanumeric
			"1.0.0-zz 1.0.0-0 1.0.0-2 1.0.0-10 1.0.0-10.a", // numbers as numbers
			"1.0.0-a 1.0.0-a.a 1.0.0-a.a.a 1.0.0-a.0",      // a longer one is newer
			"1.0.0-- 1.0.0-0a 1.0.0-A 1.0.0-B 1.0.0-a",     // characters as in §3
			"1.0.0-a.b 1.0.0-a- 1.0.0-a-.a 1.0.0-a0 1.0.0-aa 1.0.0-ab",
			"1.0.0-rc.2=1.0.0-rc.2+exp.7 1.0.0-rc.10 1.0.0=1.0.0+01=1.0.0+z.-",
			"1.0.0-10a.1=1.0.0-10a.1+b 1.0.0-9",
		},
		heron: {
			"1.0.dev0 1.0.dev1 1.0a0 1.0a2 1.0a10 1.0b1 1.0rc1 1.0 1.0.post0 1.0.post1 1.0.1.dev0 1.0.1",
			"0.9 1.0=1.0.0=0!1=1=1.0.0.0.0 1.0.0.0.1 1.1 1.2 1.10 2 1!0=1!0.0 1!0.3 2!0.1 10!0",
			"1rc1=1.0.0rc1 1.post1=0!1.0.post1",
		},
		crane: {
			"1.0~~ 1.0~=1.0~0 1.0~rc1 1.0~rc1.1 1.0=0:1.00-0=1.=1.0-00 1.0a 1.0aa 1.0a. 1.0. 1.0.0.1 1.0+ 1.1",
			"1.0-~ 1.0-~1 1.0=1.0-0 1.0-0.1 1.0-1 1.0-2 1.0-10 1.0-a 1.0-. 1.0-+",
			"1.2 1.2-3 1.2.1 1.10 1.10+dfsg.1 1:0 2:0.9~rc1-1 2:0.9 10:0",
			"1~ 1 1A 1Z 1a 1z",
			"1.~ 1.=1.0 1.A 1.a 1..",
			"1.0-a~ 1.0-a=1.0-a0=1.0-a00 1.0-a1 1.0-ab",
			"1.0-0~ 1.0-0 1.0-0a 1.0-0. 1.0-0+",
		},
	} {
		for _, line := range lines {
			type ranked struct {
				version
				rank int
			}
			var all []ranked
			for rank, group := range strings.Fields(line) {
				for _, text := range strings.Split(group, "=") {
					all = append(all, ranked{parsed(t, ecosystem, text), rank})
				}
			}
			for _, a := range all {
				for _, b := range all {
					if got, want := a.compare(b.version), cmp.Compare(a.rank, b.rank); got != want {
						t.Errorf("%s: %s against %s is %d, want %d", ecosystem, a, b, got, want)
					}
				}
			}
		}
	}
}

// randomVersion makes a version of few different parts, so that equal and
// nearly equal ones are common.
func randomVersion(rng *rand.Rand, ecosystem string) string {
	pick := func(from ...string) string { return from[rng.IntN(len(from))] }
	num := func() string { return pick("0", "0", "1", "2", "9", "10", "999999999") }
	some := func(most int, sep string, part func() string) string {
		l := make([]string, 1+rng.IntN(most))
		for i := range l {
			l[i] = part()
		}
		return strings.Join(l, sep)
	}
	core := func() string { return pick("0", "1") + "." + pick("0", "1") + "." + pick("0", "0", "10") }
	switch ecosystem {
	case plain:
		return num() + "." + num() + "." + num()
	case wren:
		text := core()
		if rng.IntN(4) > 0 {
			text += "-" + some(3, ".", func() string { return pick(num(), "a", "b", "ab", "A", "-", "a-", "0a", "1-") })
		}
		if rng.IntN(4) == 0 {
			text += "+" + some(2, ".", func() string { return pick("01", "x", "-") })
		}
		return text
	case heron:
		return pick("", "", "0!", "1!") + some(5, ".", func() string { return pick("0", "0", "1", "10") }) +
			pick("", "", "a", "b", "rc", ".post", ".dev")
	}
	runs := func(most int) string {
		return some(most, "", func() string { return pick("0", "00", "1", "01", "10", "~", "a", "b", "Z", ".", "+", ".") })
	}
	text := pick("", "", "0:", "1:") + pick("0", "1", "01") + pick("", runs(3)+pick("~", "a", ".")+runs(2))
	if rng.IntN(2) == 0 {
		text += "-" + runs(3)
	}
	return text
}

// ordered compares two versions straight from the rules of the spec, without
// keys. It is written apart from version.go to check it.
func ordered(ecosystem, a, b string) int {
	num := func(s string) int { n, _ := strconv.Atoi(s); return n }
	numbers := func(a, b string) int { // dot by dot, the shorter followed by zeros
		x, y := strings.Split(a, "."), strings.Split(b, ".")
		for i := range max(len(x), len(y)) {
			var p, q int
			if i < len(x) {
				p = num(x[i])
			}
			if i < len(y) {
				q = num(y[i])
			}
			if p != q {
				return cmp.Compare(p, q)
			}
		}
		return 0
	}
	epoch := func(s, mark string) (int, string) {
		if e, rest, has := strings.Cut(s, mark); has {
			return num(e), rest
		}
		return 0, s
	}
	switch ecosystem {
	case plain:
		return numbers(a, b)
	case wren:
		a, _, _ = strings.Cut(a, "+")
		b, _, _ = strings.Cut(b, "+")
		a, preA, hasA := strings.Cut(a, "-")
		b, preB, hasB := strings.Cut(b, "-")
		if c := numbers(a, b); c != 0 {
			return c
		}
		if !hasA || !hasB {
			return map[bool]int{true: 1}[!hasA] - map[bool]int{true: 1}[!hasB]
		}
		x, y := strings.Split(preA, "."), strings.Split(preB, ".")
		for i := range min(len(x), len(y)) {
			p, errP := strconv.Atoi(x[i])
			q, errQ := strconv.Atoi(y[i])
			numericP, numericQ := errP == nil && x[i][0] != '-', errQ == nil && y[i][0] != '-'
			switch {
			case x[i] == y[i]:
			case numericP && numericQ:
				return cmp.Compare(p, q)
			case numericP:
				return 1
			case numericQ:
				return -1
			default:
				return strings.Compare(x[i], y[i])
			}
		}
		return cmp.Compare(len(x), len(y))
	case heron:
		e, a := epoch(a, "!")
		f, b := epoch(b, "!")
		suffix := regexp.MustCompile(`^([0-9.]*[0-9])(.*?)([0-9]*)$`)
		x, y := suffix.FindStringSubmatch(a), suffix.FindStringSubmatch(b)
		kinds := []string{".dev", "a", "b", "rc", "", ".post"}
		return cmp.Or(cmp.Compare(e, f), numbers(x[1], y[1]),
			cmp.Compare(slices.Index(kinds, x[2]), slices.Index(kinds, y[2])), cmp.Compare(num(x[3]), num(y[3])))
	}
	e, a := epoch(a, ":")
	f, b := epoch(b, ":")
	upA, revA, _ := strings.Cut(a, "-")
	upB, revB, _ := strings.Cut(b, "-")
	return cmp.Or(cmp.Compare(e, f), craneParts(upA, upB), craneParts(cmp.Or(revA, "0"), cmp.Or(revB, "0")))
}

func craneParts(a, b string) int {
	run := func(s string, digits bool) (string, string) {
		i := 0
		for i < len(s) && (s[i] >= '0' && s[i] <= '9') == digits {
			i++
		}
		return s[:i], s[i:]
	}
	rank := func(s string, i int) int {
		if i >= len(s) {
			return 1
		}
		return map[byte]int{'~': 0, '.': 1000, '+': 1001}[s[i]] + map[bool]int{true: int(s[i])}[s[i] >= 'A' && s[i] <= 'z']
	}
	for a != "" || b != "" {
		var x, y string
		x, a = run(a, false)
		y, b = run(b, false)
		for i := range max(len(x), len(y)) {
			if c := cmp.Compare(rank(x, i), rank(y, i)); c != 0 {
				return c
			}
		}
		x, a = run(a, true)
		y, b = run(b, true)
		p, _ := strconv.Atoi(x)
		q, _ := strconv.Atoi(y)
		if p != q {
			return cmp.Compare(p, q)
		}
	}
	return 0
}

func TestOrderFollowsTheRules(t *testing.T) {
	for _, ecosystem := range ecosystems {
		rng := rand.New(rand.NewPCG(1, 1))
		random := func() version {
			text := randomVersion(rng, ecosystem)
			if ecosystem == heron && strings.ContainsAny(text[len(text)-1:], "abctv") {
				text += strconv.Itoa(rng.IntN(3))
			}
			return parsed(t, ecosystem, text)
		}
		same := 0
		for range 50000 {
			a, b, c := random(), random(), random()
			if got, want := a.compare(b), ordered(ecosystem, a.text, b.text); got != want {
				t.Fatalf("%s: %s against %s is %d, want %d", ecosystem, a, b, got, want)
			}
			if a.compare(b) != -b.compare(a) {
				t.Fatalf("%s: %s and %s do not mirror", ecosystem, a, b)
			}
			if a.compare(b) <= 0 && b.compare(c) <= 0 && a.compare(c) > 0 {
				t.Fatalf("%s: %s, %s and %s go in a circle", ecosystem, a, b, c)
			}
			if a.compare(b) == 0 {
				same++
				if a.compare(c) != b.compare(c) {
					t.Fatalf("%s: %s and %s are the same but not to %s", ecosystem, a, b, c)
				}
			}
		}
		if same < 100 {
			t.Errorf("%s: only %d equal pairs", ecosystem, same)
		}
	}
}

func TestRangeEnds(t *testing.T) {
	for _, c := range []struct {
		ecosystem, introduced, fixed string
		inside, outside              string
	}{
		{plain, "1.0.0", "1.2.0", "1.0.0 1.1.999", "0.9.9 1.2.0"},
		{plain, "", "1.2.0", "0.0.0", "1.2.0"},
		{plain, "1.0.0", "", "9.0.0", "0.9.9"},
		{plain, "", "", "0.0.0", ""},
		{wren, "1.0.0-a", "1.2.0", "1.0.0-a+x 1.0.0 1.2.0-rc.1", "1.0.0-A 1.2.0+x"},
		{heron, "1.0", "2", "1 1.0.0 2.0rc1", "1rc1 2.0 0!2 2.post1"},
		{crane, "1.0", "1.2", "1. 1.0-1 1.2~rc1", "1.0~ 1.02 1.2-0"},
	} {
		var r versionRange
		if c.introduced != "" {
			v := parsed(t, c.ecosystem, c.introduced)
			r.Introduced = &v
		}
		if c.fixed != "" {
			v := parsed(t, c.ecosystem, c.fixed)
			r.Fixed = &v
		}
		for want, texts := range map[bool]string{true: c.inside, false: c.outside} {
			for _, text := range strings.Fields(texts) {
				if r.contains(parsed(t, c.ecosystem, text)) != want {
					t.Errorf("%s [%s, %s) contains %s: %v", c.ecosystem, c.introduced, c.fixed, text, !want)
				}
			}
		}
	}
}

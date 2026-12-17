package main

import "testing"

func TestVersionText(t *testing.T) {
	for _, good := range []string{"0.0.0", "1.10.0", "999999999.999999999.999999999"} {
		if v, ok := parseVersion(good); !ok || v.String() != good {
			t.Errorf("%q: %v %v", good, v, ok)
		}
	}
	for _, bad := range []string{"", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.03", "1.2.3-a", "1.2.3\n", " 1.2.3", "v1.2.3",
		"1.2.-3", "1.2.+3", "1..3", "1000000000.0.0", "1.2.٣"} {
		if _, ok := parseVersion(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestVersionsCompareAsNumbers(t *testing.T) {
	ordered := []string{"0.0.1", "0.1.0", "0.9.9", "0.10.0", "1.0.0", "1.9.0", "1.10.0", "2.0.0", "10.0.0"}
	for i, a := range ordered {
		for j, b := range ordered {
			v, _ := parseVersion(a)
			w, _ := parseVersion(b)
			got, want := v.compare(w), 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got != want {
				t.Errorf("%s against %s: %d, want %d", a, b, got, want)
			}
		}
	}
}

func TestRangeEnds(t *testing.T) {
	low, _ := parseVersion("1.0.0")
	high, _ := parseVersion("1.2.0")
	for _, c := range []struct {
		r    versionRange
		v    string
		want bool
	}{
		{versionRange{&low, &high}, "0.9.9", false},
		{versionRange{&low, &high}, "1.0.0", true},
		{versionRange{&low, &high}, "1.1.999", true},
		{versionRange{&low, &high}, "1.2.0", false},
		{versionRange{nil, &high}, "0.0.0", true},
		{versionRange{nil, &high}, "1.2.0", false},
		{versionRange{&low, nil}, "9.0.0", true},
		{versionRange{&low, nil}, "0.9.9", false},
		{versionRange{nil, nil}, "0.0.0", true},
	} {
		v, _ := parseVersion(c.v)
		if c.r.contains(v) != c.want {
			t.Errorf("%+v contains %s: %v", c.r, c.v, !c.want)
		}
	}
}

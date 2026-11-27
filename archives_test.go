// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"slices"
	"testing"
)

func TestParseArchiveSet(t *testing.T) {
	for s, want := range map[string][]int{
		"1":       {1},
		"0,2":     {0, 2},
		"1-2":     {1, 2},
		"2-":      {2, 3, 4, 5},
		"-1":      {0, 1},
		"0-0,3-":  {0, 3, 4, 5},
		"3,1,1-2": {1, 2, 3},
	} {
		set, err := ParseArchiveSet(s)
		if err != nil {
			t.Errorf("%q: %v", s, err)
			continue
		}
		var got []int
		for i := range 6 {
			if set.Contains(i) {
				got = append(got, i)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%q: got %v, want %v", s, got, want)
		}
	}
	for _, s := range []string{"", ",", "1,", "-", "a", "1-a", "+1", " 1", "2-1", "1--2", "-1-2"} {
		if _, err := ParseArchiveSet(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}

func TestArchiveSetCheck(t *testing.T) {
	for s, want := range map[string]string{
		"2":   "",
		"3-":  "no archive 3, as the initrd has 3 (0 to 2)",
		"0-5": "no archive 5, as the initrd has 3 (0 to 2)",
		"-2":  "",
	} {
		set, err := ParseArchiveSet(s)
		if err != nil {
			t.Fatal(err)
		}
		if err := set.Check(3); (err == nil) != (want == "") || err != nil && err.Error() != want {
			t.Errorf("%q: got %v, want %q", s, err, want)
		}
	}
}

// TestArchiveSetAll checks that a nil or zero ArchiveSet selects all, of
// any count.
func TestArchiveSetAll(t *testing.T) {
	for desc, set := range map[string]*ArchiveSet{"nil": nil, "zero": {}} {
		if !set.Contains(0) || !set.Contains(5) || set.Check(0) != nil || set.Check(3) != nil {
			t.Errorf("%s: doesn't select all", desc)
		}
	}
}

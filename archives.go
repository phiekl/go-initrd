// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package initrd

import (
	"fmt"
	"strconv"
	"strings"
)

// ArchiveSet selects archives of an initrd by their indexes, counted from 0
// in the order of Initrd.Archives. A nil or zero ArchiveSet selects all.
type ArchiveSet struct {
	// ranges are the inclusive ranges, with an end of -1 if open.
	ranges [][2]int
	// max is the largest number given.
	max int
}

// ParseArchiveSet parses comma-separated indexes and ranges: N, N-M, N-
// (from N) and -M (to M).
func ParseArchiveSet(s string) (*ArchiveSet, error) {
	set := &ArchiveSet{}
	for item := range strings.SplitSeq(s, ",") {
		first, last, isRange := strings.Cut(item, "-")
		r := [2]int{0, -1}
		var err error
		if first != "" || !isRange {
			if r[0], err = parseIndex(first); err != nil {
				return nil, fmt.Errorf("invalid archive %q in %q", item, s)
			}
		}
		switch {
		case !isRange:
			r[1] = r[0]
		case last != "":
			if r[1], err = parseIndex(last); err != nil || r[1] < r[0] {
				return nil, fmt.Errorf("invalid archive range %q in %q", item, s)
			}
		case first == "":
			return nil, fmt.Errorf("invalid archive range %q in %q", item, s)
		}
		set.ranges = append(set.ranges, r)
		set.max = max(set.max, r[0], r[1])
	}
	return set, nil
}

// parseIndex parses an index of digits only.
func parseIndex(s string) (int, error) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, strconv.ErrSyntax
	}
	return strconv.Atoi(s)
}

// Contains returns whether the set selects the archive of the index.
func (s *ArchiveSet) Contains(i int) bool {
	if s == nil || len(s.ranges) == 0 {
		return true
	}
	for _, r := range s.ranges {
		if i >= r[0] && (r[1] < 0 || i <= r[1]) {
			return true
		}
	}
	return false
}

// Check returns an error if the set has a number of an archive beyond
// count, the number of an initrd's archives.
func (s *ArchiveSet) Check(count int) error {
	if s == nil || len(s.ranges) == 0 || s.max < count {
		return nil
	}
	if count == 0 {
		return fmt.Errorf("no archive %d, as the initrd has none", s.max)
	}
	return fmt.Errorf("no archive %d, as the initrd has %d (0 to %d)", s.max, count, count-1)
}

// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 sematicon AG

package main

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// block is one coverage block; counts are merged per block across
// profiles that report it several times (e.g. -coverpkg).
type block struct {
	stmts   int
	covered bool
}

// coverGate reads a Go cover profile, prints every uncovered block as
// file:line and fails if the statement coverage is below minPct percent.
func coverGate(profile string, minPct float64) error {
	pct, missing, err := readProfile(profile)
	if err != nil {
		return err
	}
	for _, m := range missing {
		fmt.Println("  not covered:", m)
	}
	fmt.Printf("  total statement coverage: %.1f%% (required %.1f%%)\n", pct, minPct)
	if pct+1e-9 < minPct {
		return fmt.Errorf("coverage %.1f%% is below %.1f%%", pct, minPct)
	}
	return nil
}

// readProfile parses a cover profile and returns the statement coverage in
// percent and the positions of the uncovered blocks.
func readProfile(path string) (float64, []string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, nil, err
	}
	defer f.Close()

	blocks := map[string]*block{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "mode:") || line == "" {
			continue
		}
		// Each line has the form "name.go:12.34,15.2 3 1": the block
		// position, its number of statements and its hit count.
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return 0, nil, fmt.Errorf("malformed line %q", line)
		}
		stmts, err1 := strconv.Atoi(fields[1])
		count, err2 := strconv.Atoi(fields[2])
		if err1 != nil || err2 != nil {
			return 0, nil, fmt.Errorf("malformed line %q", line)
		}
		b := blocks[fields[0]]
		if b == nil {
			b = &block{stmts: stmts}
			blocks[fields[0]] = b
		}
		b.covered = b.covered || count > 0
	}
	if err := sc.Err(); err != nil {
		return 0, nil, err
	}
	var total, covered int
	var missing []string
	for pos, b := range blocks {
		total += b.stmts
		if b.covered {
			covered += b.stmts
		} else if b.stmts > 0 {
			missing = append(missing, pos[:strings.LastIndex(pos, ",")])
		}
	}
	slices.Sort(missing)
	if total == 0 {
		return 100, nil, nil
	}
	return 100 * float64(covered) / float64(total), missing, nil
}

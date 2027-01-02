// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"bufio"
	"io"
	"math"
	"strconv"
	"strings"
)

// promSums reads Prometheus text format and adds up the samples of the wanted metric names across all their
// labels (every model, every engine). Label values are never kept, so nothing that names a model, user or
// request leaves this function. Unwanted lines cost one prefix check.
func promSums(text string, wanted map[string]bool) map[string]float64 {
	return promScan(text, func(name, _ string) (string, bool) { return name, wanted[name] })
}

// promSumWhere adds up one metric's samples whose labels include exactly `label` (for example
// finished_reason="error"), across all other labels.
func promSumWhere(text, name, label string) (float64, bool) {
	v := promScan(text, func(n, labels string) (string, bool) {
		return n, n == name && strings.Contains(","+labels+",", ","+label+",")
	})
	x, ok := v[name]
	return x, ok
}

func promScan(text string, keep func(name, labels string) (string, bool)) map[string]float64 {
	out := map[string]float64{}
	sc := bufio.NewScanner(io.LimitReader(strings.NewReader(text), 4<<20))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		name, rest := line, ""
		if i := strings.IndexAny(line, "{ "); i >= 0 {
			name, rest = line[:i], line[i:]
		}
		labels := ""
		if strings.HasPrefix(rest, "{") {
			end := strings.LastIndex(rest, "}")
			if end < 0 {
				continue
			}
			labels, rest = rest[1:end], rest[end+1:]
		}
		key, ok := keep(name, labels)
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(fields[0], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			continue
		}
		out[key] += v
	}
	return out
}

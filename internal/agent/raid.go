// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"regexp"
	"strconv"
	"strings"
)

// Software RAID (#195) from /proc/mdstat, which every user may read. Read once a minute with the
// other numbers, so a disk dropping out of an array is noticed quickly.

type raidArray struct {
	Name    string   `json:"name"`  // md0
	Level   string   `json:"level"` // raid1, raid5 ...; "" when inactive
	Active  bool     `json:"active"`
	Disks   int      `json:"disks"`   // members the array should have; 0 when mdstat doesn't say (raid0, linear)
	Working int      `json:"working"` // members working now
	Members []string `json:"members"` // sda1, sdb1 ...
	Failed  []string `json:"failed,omitempty"`
	Spares  int      `json:"spares,omitempty"`
	// recovery, resync, reshape, check or repair while one runs; progress -1 when waiting.
	Action      string  `json:"action,omitempty"`
	ProgressPct float64 `json:"progress_pct,omitempty"`
	FinishMin   float64 `json:"finish_minutes,omitempty"`
}

const maxRaidArrays = 32

var (
	mdHeadRe   = regexp.MustCompile(`^(md[0-9]{1,4}|md_[A-Za-z0-9_-]{1,32}) : (active|inactive)(?: \([a-z-]+\))* ?(.*)$`)
	mdMemberRe = regexp.MustCompile(`^([A-Za-z0-9_.-]{1,64})\[[0-9]{1,4}\]((?:\([A-Z]\))*)$`)
	mdCountRe  = regexp.MustCompile(`\[([0-9]{1,4})/([0-9]{1,4})\] \[[U_]{1,512}\]`)
	mdLevelRe  = regexp.MustCompile(`^(raid[0-9]{1,2}|linear|multipath|faulty|container)$`)
	mdActRe    = regexp.MustCompile(`\b(recovery|resync|reshape|check|repair) ?= ?([0-9]{1,3}(?:\.[0-9])?)%`)
	mdWaitRe   = regexp.MustCompile(`\b(recovery|resync|reshape|check|repair) ?= ?(PENDING|DELAYED)\b`)
	mdFinishRe = regexp.MustCompile(`finish=([0-9]{1,9}(?:\.[0-9])?)min`)
)

// parseMdstat reads /proc/mdstat. Lines it doesn't know are skipped.
func parseMdstat(s string) []raidArray {
	var out []raidArray
	var cur *raidArray
	for _, line := range strings.Split(s, "\n") {
		if m := mdHeadRe.FindStringSubmatch(line); m != nil {
			if len(out) >= maxRaidArrays {
				break
			}
			out = append(out, raidArray{Name: m[1], Active: m[2] == "active", Members: []string{}})
			cur = &out[len(out)-1]
			f := strings.Fields(m[3])
			if len(f) > 0 && mdLevelRe.MatchString(f[0]) {
				cur.Level, f = f[0], f[1:]
			}
			for _, w := range f {
				mm := mdMemberRe.FindStringSubmatch(w)
				if mm == nil || len(cur.Members) >= 64 {
					continue
				}
				switch {
				case strings.Contains(mm[2], "(F)"):
					cur.Failed = append(cur.Failed, mm[1])
				case strings.Contains(mm[2], "(S)"):
					cur.Spares++
				default:
					cur.Working++
				}
				cur.Members = append(cur.Members, mm[1])
			}
			continue
		}
		if cur == nil {
			continue
		}
		if strings.TrimSpace(line) == "" {
			cur = nil
			continue
		}
		if m := mdCountRe.FindStringSubmatch(line); m != nil {
			cur.Disks, _ = strconv.Atoi(m[1])
			cur.Working, _ = strconv.Atoi(m[2])
		}
		if m := mdActRe.FindStringSubmatch(line); m != nil {
			cur.Action = m[1]
			cur.ProgressPct, _ = strconv.ParseFloat(m[2], 64)
			cur.ProgressPct = min(cur.ProgressPct, 100)
			if f := mdFinishRe.FindStringSubmatch(line); f != nil {
				cur.FinishMin, _ = strconv.ParseFloat(f[1], 64)
			}
		} else if m := mdWaitRe.FindStringSubmatch(line); m != nil {
			cur.Action, cur.ProgressPct = m[1], -1
		}
	}
	return out
}

func (s *sampler) raid() []raidArray {
	return parseMdstat(s.read("/proc/mdstat"))
}

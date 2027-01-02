// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const dnfLogSample = `2026-12-10T06:25:13+0000 INFO --- logging initialized ---
2026-12-10T06:25:14+0000 SUBDEBUG Upgraded: openssl-3.2.2-6.el9.x86_64
2026-12-10T06:25:15+0000 SUBDEBUG Installed: kernel-core-5.14.0-503.el9.x86_64
2026-12-10T06:25:16+0000 SUBDEBUG Erased: old-tool-1.0.0-1.el9.noarch
2026-12-10T09:00:00+0000 SUBDEBUG Downgraded: curl-7.76.1-26.el9.x86_64
2026-12-10T09:00:02+0000 SUBDEBUG Reinstalled: bash-5.1.8-9.el9.x86_64
`

const zyppLogSample = `# 2026-12-10 06:25:13 zypper patch
2026-12-10 06:25:14|install|openssl-3|3.1.4-150600.5.12.1|x86_64|root@suse1|repo-sle-update|sha256
2026-12-10 06:25:15|install|kernel-default|6.4.0-150600.23.25.1|x86_64|root@suse1|repo-sle-update|sha256
2026-12-10 06:25:16|remove |old-pkg|1.0-1|x86_64|root@suse1|
`

const pacmanLogSample = `[2026-12-10T06:25:13+0000] [PACMAN] Running 'pacman -Syu'
[2026-12-10T06:25:14+0000] [ALPM] upgraded openssl (3.4.0-1 -> 3.4.1-1)
[2026-12-10T06:25:15+0000] [ALPM] upgraded linux-lts (6.12.1-1 -> 6.12.2-1)
[2026-12-10T06:25:16+0000] [ALPM] installed htop (3.3.0-2)
[2026-12-10T06:25:17+0000] [ALPM] removed oldtool (1.0-1)
[2026-12-10T06:25:18+0000] [ALPM] transaction completed
`

const emergeLogSample = `1796883913: Started emerge on: Dec 10, 2026 06:25:13
1796883913:  *** emerge --update --deep @world
1796883940:  ::: completed emerge (1 of 2) dev-libs/openssl-3.4.1-r1 to /
1796883945:  ::: completed emerge (2 of 2) sys-kernel/gentoo-kernel-bin-6.12.2 to /
1796883948:  >>> unmerge success: app-misc/oldtool-1.0_p1
1796883950:  *** terminating.
`

func TestParseDnfHistory(t *testing.T) {
	evs := parseDnfHistory(strings.NewReader(dnfLogSample), time.UTC)
	if len(evs) != 2 {
		t.Fatalf("got %d runs, want 2: %+v", len(evs), evs)
	}
	if !evs[0].Kernel || evs[0].ChangesTotal != 3 || evs[0].At != "2026-12-10T06:25:14Z" {
		t.Fatalf("run 0 mismatch: %+v", evs[0])
	}
	if evs[0].Changes[0].Name != "openssl" || evs[0].Changes[0].To != "3.2.2-6.el9" || evs[0].Changes[0].Action != "upgrade" {
		t.Fatalf("change 0 mismatch: %+v", evs[0].Changes[0])
	}
	if evs[0].Changes[2].Action != "remove" || evs[0].Changes[2].From != "1.0.0-1.el9" {
		t.Fatalf("change 2 mismatch: %+v", evs[0].Changes[2])
	}
	if evs[1].ChangesTotal != 2 || evs[1].Changes[0].Action != "downgrade" || evs[1].Changes[1].Action != "reinstall" {
		t.Fatalf("run 1 mismatch: %+v", evs[1])
	}
}

func TestParseZyppHistory(t *testing.T) {
	evs := parseZyppHistory(strings.NewReader(zyppLogSample), time.UTC)
	if len(evs) != 1 {
		t.Fatalf("got %d runs, want 1: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Command != "zypper patch" || ev.RequestedBy != "root" || ev.By != "user" || !ev.Kernel || ev.ChangesTotal != 3 {
		t.Fatalf("zypp run mismatch: %+v", ev)
	}
	if ev.Changes[2].Action != "remove" || ev.Changes[2].From != "1.0-1" {
		t.Fatalf("zypp remove mismatch: %+v", ev.Changes[2])
	}
}

func TestParsePacmanHistory(t *testing.T) {
	evs := parsePacmanHistory(strings.NewReader(pacmanLogSample), time.UTC)
	if len(evs) != 1 {
		t.Fatalf("got %d runs, want 1: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Command != "pacman -Syu" || !ev.Kernel || ev.ChangesTotal != 4 || ev.End != "2026-12-10T06:25:18Z" {
		t.Fatalf("pacman run mismatch: %+v", ev)
	}
	if ev.Changes[0].Name != "openssl" || ev.Changes[0].From != "3.4.0-1" || ev.Changes[0].To != "3.4.1-1" {
		t.Fatalf("pacman upgrade mismatch: %+v", ev.Changes[0])
	}
	if ev.Changes[3].Action != "remove" || ev.Changes[3].From != "1.0-1" {
		t.Fatalf("pacman remove mismatch: %+v", ev.Changes[3])
	}
}

func TestParseEmergeHistory(t *testing.T) {
	evs := parseEmergeHistory(strings.NewReader(emergeLogSample))
	if len(evs) != 1 {
		t.Fatalf("got %d runs, want 1: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Command != "emerge --update --deep @world" || !ev.Kernel || ev.ChangesTotal != 3 {
		t.Fatalf("emerge run mismatch: %+v", ev)
	}
	if ev.Changes[0].Name != "dev-libs/openssl" || ev.Changes[0].To != "3.4.1-r1" {
		t.Fatalf("emerge change 0 mismatch: %+v", ev.Changes[0])
	}
	if ev.Changes[2].Name != "app-misc/oldtool" || ev.Changes[2].Action != "remove" || ev.Changes[2].From != "1.0_p1" {
		t.Fatalf("emerge unmerge mismatch: %+v", ev.Changes[2])
	}
}

func TestHistoryReadMultiDistro(t *testing.T) {
	run := func(_ context.Context, _ string, args ...string) (string, error) {
		if args[0] == "--list-boots" {
			return "", nil
		}
		return "", nil
	}
	cases := []struct {
		name    string
		rhel    bool
		suse    bool
		relPath string
		content string
		wantCnt int
	}{
		{"rhel", true, false, "/var/log/dnf.rpm.log", dnfLogSample, 2},
		{"opensuse", false, true, "/var/log/zypp/history", zyppLogSample, 1},
		{"arch", false, false, "/var/log/pacman.log", pacmanLogSample, 1},
		{"gentoo", false, false, "/var/log/emerge.log", emergeLogSample, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			oldR, oldS := rhelLayout, suseLayout
			t.Cleanup(func() { rhelLayout, suseLayout = oldR, oldS })
			rhelLayout, suseLayout = tc.rhel, tc.suse

			root := t.TempDir()
			full := filepath.Join(root, tc.relPath)
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			e := &AppEnv{Root: root, Run: run}
			res, err := HistoryActions(e)["history.read"](context.Background(), historyOp(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			m := res.(map[string]any)
			if m["packages_supported"] != true {
				t.Fatalf("want packages_supported=true, got %+v", m)
			}
			evs := m["events"].([]HistoryEvent)
			if len(evs) != tc.wantCnt {
				t.Fatalf("got %d events, want %d: %+v", len(evs), tc.wantCnt, evs)
			}
		})
	}
}

func FuzzParseDistroHistories(f *testing.F) {
	f.Add(dnfLogSample)
	f.Add(zyppLogSample)
	f.Add(pacmanLogSample)
	f.Add(emergeLogSample)
	f.Add("270000000000:  ::: completed emerge (1 of 1) dev-libs/openssl-3.4.1 to /\n")
	f.Fuzz(func(t *testing.T, in string) {
		for _, evs := range [][]HistoryEvent{
			parseDnfHistory(strings.NewReader(in), time.UTC),
			parseZyppHistory(strings.NewReader(in), time.UTC),
			parsePacmanHistory(strings.NewReader(in), time.UTC),
			parseEmergeHistory(strings.NewReader(in)),
		} {
			for _, ev := range evs {
				if len(ev.Changes) > historyMaxChanges || len(ev.Command) > historyMaxText {
					t.Fatalf("caps broken: %+v", ev)
				}
				if _, err := time.Parse(time.RFC3339, ev.At); err != nil {
					t.Fatalf("bad time %q", ev.At)
				}
			}
		}
	})
}

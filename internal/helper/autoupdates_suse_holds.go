// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// The openSUSE update run with held packages (servernest.io#484).
//
// "zypper patch" stops with a solver problem as soon as one needed patch updates a locked package,
// and in --non-interactive mode it then installs nothing at all: one held package would stop every
// security fix. So the service runs this instead of zypper patch:
//   - nothing locked: the plain "zypper --non-interactive patch [--category security] --with-interactive",
//     exactly as before;
//   - something locked: list the needed patches (XML), read which packages each one updates
//     ("zypper info -t patch", the Conflicts list), leave out every patch that updates a locked
//     package, and install the rest by name ("zypper install -t patch"). If zypper still refuses the
//     rest (a patch that needs a newer version of a locked package without naming it), they are tried
//     one by one, and the ones zypper refuses are skipped too.
//
// The locks themselves stay zypper's: nothing here releases or works around a lock. Fixed argument
// lists, "--" before patch names, and names checked with zypPatchNameRe. The skipped patches are
// printed to the journal and kept in zypper-run.json for autoupdates.status.

// ZypperPatchArg is the agent subcommand the openSUSE update service runs.
const ZypperPatchArg = "zypper-patch"

const (
	zypperRunFile    = "zypper-run.json"
	zypperSkipMax    = 50 // skipped patches kept for the status
	zypperExitSolver = 4  // ZYPPER_EXIT_ERR_ZYPP: a solver problem in --non-interactive mode
)

// zypperOK is a zypper exit that installed what was asked: 0, 102 (restart needed), 103 (zypper
// updated itself; the next run goes on with the rest).
func zypperOK(err error) bool {
	if err == nil {
		return true
	}
	c := exitCode(err)
	return c == 102 || c == 103
}

// exitCode is the program's exit status, or -1 when it did not run or was stopped.
func exitCode(err error) int {
	var ec interface{ ExitCode() int }
	if errors.As(err, &ec) {
		return ec.ExitCode()
	}
	return -1
}

// zypperSkip is one needed patch the run left out, and the held packages it would have updated
// (empty when zypper refused it next to the held packages without naming one).
type zypperSkip struct {
	Patch string   `json:"patch"`
	Held  []string `json:"held"`
}

type zypperRun struct {
	At      string       `json:"at"`
	Kind    string       `json:"kind"`
	Skipped []zypperSkip `json:"skipped"`
}

// ZypperPatchRun is the patch step of the openSUSE update service. kind is "security" or "all".
// Progress and skipped patches go to out (the journal).
func (e *AppEnv) ZypperPatchRun(ctx context.Context, kind string, out io.Writer) error {
	if kind != auScopeSecurity && kind != auScopeAll {
		return errors.New("unknown kind of update")
	}
	all := kind == auScopeAll
	locked, err := e.heldNow(ctx, "zypper")
	if err != nil {
		return err
	}
	run := zypperRun{At: e.now().UTC().Format(time.RFC3339), Kind: kind, Skipped: []zypperSkip{}}
	if len(locked) == 0 {
		o, err := e.runLarge(ctx, zypperBin, zypperArgs(all)...)
		fmt.Fprint(out, o)
		if serr := e.saveZypperRun(run); serr != nil {
			fmt.Fprintln(out, "ServerNest: could not save the run summary:", serr)
		}
		if !zypperOK(err) {
			return fmt.Errorf("zypper patch failed: %w", err)
		}
		return nil
	}
	fmt.Fprintf(out, "ServerNest: held packages (zypper locks): %s\n", strings.Join(locked, ", "))
	install, skipped, err := e.zypperPatchPlan(ctx, all, locked)
	if err != nil {
		return err
	}
	for _, s := range skipped {
		fmt.Fprintf(out, "ServerNest: skipped patch %s: it updates held package(s) %s\n", s.Patch, strings.Join(s.Held, ", "))
	}
	run.Skipped = skipped
	var failed []string
	if len(install) > 0 {
		o, err := e.runLarge(ctx, zypperBin, append([]string{"--non-interactive", "install", "-t", "patch", "--"}, install...)...)
		fmt.Fprint(out, o)
		switch {
		case zypperOK(err):
		case exitCode(err) == zypperExitSolver:
			// Something in the rest still needs a held package: one by one, so the others still go in.
			fmt.Fprintln(out, "ServerNest: zypper refused the patches together; trying them one by one")
			for _, p := range install {
				o, err := e.runLarge(ctx, zypperBin, "--non-interactive", "install", "-t", "patch", "--", p)
				fmt.Fprint(out, o)
				switch {
				case zypperOK(err):
				case exitCode(err) == zypperExitSolver:
					fmt.Fprintf(out, "ServerNest: skipped patch %s: zypper can't install it next to the held packages\n", p)
					run.Skipped = append(run.Skipped, zypperSkip{Patch: p, Held: []string{}})
				default:
					failed = append(failed, p)
				}
			}
		default:
			failed = install
			fmt.Fprintln(out, "ServerNest: zypper install failed:", err)
		}
	}
	if len(run.Skipped) > zypperSkipMax {
		run.Skipped = run.Skipped[:zypperSkipMax]
	}
	if serr := e.saveZypperRun(run); serr != nil {
		fmt.Fprintln(out, "ServerNest: could not save the run summary:", serr)
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d patches could not be installed", len(failed))
	}
	return nil
}

// zypperPatchPlan splits the needed patches into the ones to install and the ones that update a
// locked package. A patch whose package list can't be read is installed (zypper still keeps the
// lock; at worst it is refused and skipped one by one).
func (e *AppEnv) zypperPatchPlan(ctx context.Context, all bool, locked []string) ([]string, []zypperSkip, error) {
	args := []string{"--non-interactive", "--xmlout", "list-patches"}
	if !all {
		args = append(args, "--category", "security")
	}
	// zypper exits 100/101 when patches are needed; the XML is what counts.
	o, _ := e.runLarge(ctx, zypperBin, args...)
	list, ok := parseZypperPatches(o)
	if !ok {
		return nil, nil, errors.New("could not read the list of needed patches")
	}
	var names []string
	for _, p := range list.Needed {
		// "list-patches --category security" also lists needed recommended patches (seen on Leap 16).
		if !all && p.Category != "security" {
			continue
		}
		if zypPatchNameRe.MatchString(p.Name) && !slices.Contains(names, p.Name) {
			names = append(names, p.Name)
		}
	}
	infos := map[string]zypPatchInfo{}
	for i := 0; i < len(names); i += zypInfoBatch {
		batch := names[i:min(i+zypInfoBatch, len(names))]
		o, _ := e.runLarge(ctx, zypperBin, append([]string{"-q", "--non-interactive", "info", "-t", "patch", "--"}, batch...)...)
		for n, info := range parseZypperPatchInfo(o) {
			infos[n] = info
		}
	}
	install := []string{}
	skipped := []zypperSkip{}
	for _, n := range names {
		var held []string
		for _, c := range infos[n].Conflicts {
			if slices.Contains(locked, c.Name) && !slices.Contains(held, c.Name) {
				held = append(held, c.Name)
			}
		}
		if len(held) > 0 {
			slices.Sort(held)
			skipped = append(skipped, zypperSkip{Patch: n, Held: held})
			continue
		}
		install = append(install, n)
	}
	return install, skipped, nil
}

func (e *AppEnv) saveZypperRun(r zypperRun) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.StateDir, 0o700); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(e.StateDir, zypperRunFile), string(b), 0o600)
}

// zypperSkipped is what the last run left out because of held packages, for autoupdates.status.
// Only checked names leave this function.
func (e *AppEnv) zypperSkipped() []zypperSkip {
	out := []zypperSkip{}
	b, err := os.ReadFile(filepath.Join(e.StateDir, zypperRunFile))
	if err != nil || len(b) > holdStateMax {
		return out
	}
	var r zypperRun
	if json.Unmarshal(b, &r) != nil {
		return out
	}
	for _, s := range r.Skipped {
		if len(out) >= zypperSkipMax || !zypPatchNameRe.MatchString(s.Patch) {
			continue
		}
		held := []string{}
		for _, h := range s.Held {
			if holdOtherRe.MatchString(h) && len(held) < holdReportMax {
				held = append(held, h)
			}
		}
		out = append(out, zypperSkip{Patch: s.Patch, Held: held})
	}
	return out
}

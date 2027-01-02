// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Other websites on the server (servernest.io#567).
//
// An urgent security fix (and a PHP security update, which takes the same path) checked only the
// websites ServerNest created. On a server that Ploi, Forge or its owner also manages, a site they
// set up could break and nobody would notice or undo it. So the checks before and after a fix also
// cover every other name this server's own web servers answer for: server_name in `nginx -T`, and
// the name-based sites and aliases in `apachectl -S`.
//
// The same rules as for our own sites: the page is loaded from this server's own web server
// (HomePage connects to 127.0.0.1 only), a site counts as broken only if it worked before and fails
// after, and a broken one undoes the fix. Running out of time is never a broken site: a check the
// time limit cuts short is left out, so a slow site can't undo a good fix. The result keeps counts
// only; no names leave the server.

const (
	patchMaxOtherSites = 20               // other websites checked, besides ours
	patchOtherWorkers  = 4                // other websites checked at the same time
	patchOtherSiteWait = 20 * time.Second // one website, both looks included
	patchOtherPhase    = 60 * time.Second // all other websites, in one round of checks
	patchOtherMargin   = 15 * time.Second // left free before the round's own deadline
	// otherSiteKey prefixes other websites in the map of checks made before the fix. App names
	// can't hold a colon (appNameRe), so the two kinds never collide.
	otherSiteKey = "site:"
)

var (
	// apacheVhostRe reads a site's name from `apachectl -S`: "port 80 namevhost example.com (file:1)",
	// "default server example.com (file:1)", or "*:443   example.com (file:1)" for a port with one site.
	apacheVhostRe = regexp.MustCompile(`(?:\bnamevhost|\bdefault server|^\S+:\d+)\s+(\S+)\s+\(`)
	// apacheAliasRe reads an alias line under a site: "        alias www.example.com".
	apacheAliasRe = regexp.MustCompile(`^\s+alias\s+(\S+)\s*$`)
)

// otherSites lists the names this server's web servers answer for that ServerNest did not set up,
// at most patchMaxOtherSites. A web server that isn't there, or a config that doesn't load, adds
// nothing: then there is nothing more to check than before.
func (e *AppEnv) otherSites(ctx context.Context) []string {
	var names []string
	if dump, err := e.runLarge(ctx, "nginx", "-T"); err == nil && len(dump) < nginxDumpMax {
		names = append(names, nginxServerNames(dump)...)
	}
	// Debian and Ubuntu: apache2ctl. Rocky, Alma, RHEL and Fedora: httpd itself, because their apachectl
	// refuses -S ("The -S option is not supported"; found in the lab on Rocky 10, servernest.io#567).
	for _, ctl := range []string{"apache2ctl", "httpd"} {
		if out, err := e.Run(ctx, ctl, "-S"); err == nil {
			names = append(names, apacheVhostNames(out)...)
			break
		}
	}
	ours := map[string]bool{}
	for _, a := range e.allApps() {
		for _, n := range append([]string{a.Domain, "www." + a.Domain}, serveNames(a)...) {
			ours[strings.ToLower(n)] = true
		}
	}
	return cleanSiteNames(names, ours, patchMaxOtherSites)
}

// nginxServerNames returns every word after server_name in an `nginx -T` dump, read the way Nginx
// reads its config (nginxStatements), so comments and quotes can't hide or invent a name.
func nginxServerNames(dump string) []string {
	var out []string
	for _, st := range nginxStatements(dump) {
		if len(st) > 1 && st[0] == "server_name" {
			out = append(out, st[1:]...)
		}
	}
	return out
}

// apacheVhostNames returns the site names and aliases in `apachectl -S` output.
func apacheVhostNames(out string) []string {
	var names []string
	for _, l := range strings.Split(out, "\n") {
		if m := apacheVhostRe.FindStringSubmatch(l); m != nil {
			names = append(names, m[1])
		} else if m := apacheAliasRe.FindStringSubmatch(l); m != nil {
			names = append(names, m[1])
		}
	}
	return names
}

// cleanSiteNames keeps plain host names only (domainRe: no wildcards, patterns, variables, ports,
// IP addresses or "_"), lowercased, one per site (example.com and www.example.com are one), leaves
// out names in ours, and stops at max. The order is the config's order, so it is stable.
func cleanSiteNames(names []string, ours map[string]bool, max int) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		if len(out) >= max {
			break
		}
		n = strings.ToLower(strings.TrimPrefix(n, ".")) // Nginx ".example.com" also means example.com
		if len(n) > 253 || !domainRe.MatchString(n) || strings.HasSuffix(n, ".localhost") {
			continue
		}
		bare := strings.TrimPrefix(n, "www.")
		if ours[n] || ours[bare] || seen[bare] {
			continue
		}
		seen[bare] = true
		out = append(out, n)
	}
	return out
}

// checkOthers checks other websites, patchOtherWorkers at a time, each within patchOtherSiteWait,
// all within one round that ends patchOtherPhase from now or margin before ctx's deadline,
// whichever is first. A site whose check the round cut short is left out of the answer (not
// checked), never counted as broken. A site that doesn't answer within its own time does count.
func (e *AppEnv) checkOthers(ctx context.Context, domains []string, margin time.Duration) map[string]siteCheck {
	out := map[string]siteCheck{}
	if e.Page == nil || len(domains) == 0 {
		return out
	}
	end := time.Now().Add(patchOtherPhase)
	if dl, ok := ctx.Deadline(); ok && dl.Add(-margin).Before(end) {
		end = dl.Add(-margin)
	}
	if !time.Now().Before(end) {
		return out
	}
	round, cancel := context.WithDeadline(ctx, end)
	defer cancel()

	results := make([]siteCheck, len(domains))
	checked := make([]bool, len(domains))
	slots := make(chan struct{}, patchOtherWorkers)
	var wg sync.WaitGroup
	for i, d := range domains {
		select {
		case slots <- struct{}{}:
		case <-round.Done():
		}
		if round.Err() != nil {
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			one, stop := context.WithTimeout(round, patchOtherSiteWait)
			defer stop()
			c := e.checkDomain(one, d, nil)
			if round.Err() == nil { // the round's end, not the site, stopped it: not checked
				results[i], checked[i] = c, true
			}
		}()
	}
	wg.Wait()
	for i, d := range domains {
		if checked[i] {
			out[otherSiteKey+d] = results[i]
		}
	}
	return out
}

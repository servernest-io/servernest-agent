// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// Updates to the database software when it came from MariaDB's, Oracle's or
// PostgreSQL's own source. The system's security updates don't cover those sources. Each source
// is tied to one version series, so only fixes within that series can arrive.

type dbSource struct {
	apt     bool
	repo    string // the dnf repository id
	pkg     string // the server package, used to compare versions
	pkgs    []string
	service string
	engine  string
}

// dbSource finds where this server's database software comes from.
// False means the system's own packages, which its normal updates cover.
func (e *AppEnv) dbSource() (dbSource, bool) {
	if !e.dbInstalled() {
		return dbSource{}, false
	}
	eng := e.dbEngine()
	apt, rpm, repo, pkgs := mariadbAptSrc, mariadbRpmRepo, "servernest-mariadb", e.mariadbPackages()
	if eng.MySQL {
		apt, rpm, repo, pkgs = mysqlAptSrc, mysqlRpmRepo, "servernest-mysql", e.mysqlPackages()
	}
	s := dbSource{repo: repo, pkgs: pkgs, pkg: pkgs[0], service: eng.Service, engine: eng.Name}
	if _, err := os.Stat(e.path(apt)); err == nil {
		s.apt = true
		return s, true
	}
	if _, err := os.Stat(e.path(rpm)); err == nil {
		return s, true
	}
	return dbSource{}, false
}

// aptPolicy reads the installed and offered version from apt-cache policy.
func aptPolicy(out string) (installed, candidate string) {
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), ": ")
		if !ok {
			continue
		}
		if k == "Installed" && installed == "" {
			installed = strings.TrimSpace(v)
		}
		if k == "Candidate" && candidate == "" {
			candidate = strings.TrimSpace(v)
		}
	}
	return installed, candidate
}

// dbVersions asks the package manager, after fetching the source's newest list.
func (e *AppEnv) dbVersions(ctx context.Context, s dbSource) (installed, available string, err error) {
	if s.apt {
		if out, err := e.Run(ctx, "apt-get", "update"); err != nil {
			return "", "", fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
		}
		out, err := e.Run(ctx, "apt-cache", "policy", s.pkg)
		if err != nil {
			return "", "", fmt.Errorf("versions could not be read: %s", lastLine(out, err))
		}
		cur, cand := aptPolicy(out)
		if cur == "" || cur == "(none)" {
			return "", "", errors.New("the database software is not installed from this source")
		}
		if cand != "" && cand != "(none)" && cand != cur {
			available = cand
		}
		return cur, available, nil
	}
	cur, err := e.Run(ctx, "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", s.pkg)
	if err != nil {
		return "", "", fmt.Errorf("versions could not be read: %s", lastLine(cur, err))
	}
	out, err := e.Run(ctx, "dnf", "-q", "--disablerepo=*", "--enablerepo="+s.repo, "--refresh", "repoquery", "--upgrades", "--qf", "%{evr}\\n", s.pkg)
	if err != nil {
		return "", "", fmt.Errorf("package lists could not be updated: %s", lastLine(out, err))
	}
	return strings.TrimSpace(cur), firstLine(out), nil
}

// dbSources lists every database source ServerNest manages here: MariaDB or MySQL, and PostgreSQL.
func (e *AppEnv) dbSources() []dbSource {
	var out []dbSource
	if s, ok := e.dbSource(); ok {
		out = append(out, s)
	}
	if v := e.pgVersion(); v != "" {
		s := dbSource{repo: "servernest-postgresql", service: pgService(v), engine: "PostgreSQL"}
		if _, err := os.Stat(e.path(pgAptSrc)); err == nil {
			s.apt, s.pkgs = true, []string{"postgresql-" + v, "postgresql-client-" + v}
		} else if _, err := os.Stat(e.path(pgRpmRepo)); err == nil {
			s.pkgs = []string{"postgresql" + v + "-server", "postgresql" + v, "postgresql" + v + "-libs"}
		}
		if len(s.pkgs) > 0 {
			s.pkg = s.pkgs[0]
			out = append(out, s)
		}
	}
	return out
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l)
}

type dbUpdateItem struct {
	Engine    string `json:"engine"`
	Installed string `json:"installed"`
	Available string `json:"available"`
	Changed   bool   `json:"changed,omitempty"`
}

// dbUpdatesResult keeps the single-source fields older dashboards read, and lists every source.
func dbUpdatesResult(items []dbUpdateItem, applied bool) map[string]any {
	if len(items) == 0 {
		return map[string]any{"managed": false}
	}
	changed := false
	for _, it := range items {
		changed = changed || it.Changed
	}
	r := map[string]any{"managed": true, "engine": items[0].Engine, "installed": items[0].Installed, "available": items[0].Available, "items": items}
	if applied {
		r["changed"] = changed
	}
	return r
}

func (e *AppEnv) dbUpdatesInfo(ctx context.Context) (map[string]any, error) {
	var items []dbUpdateItem
	for _, s := range e.dbSources() {
		cur, avail, err := e.dbVersions(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", s.engine, err)
		}
		items = append(items, dbUpdateItem{Engine: s.engine, Installed: cur, Available: avail})
	}
	return dbUpdatesResult(items, false), nil
}

func (e *AppEnv) dbUpdatesApply(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct{}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	sources := e.dbSources()
	if len(sources) == 0 {
		return nil, errors.New("this server's database software is updated by the system's own updates")
	}
	var items []dbUpdateItem
	for _, s := range sources {
		it, err := e.dbApplyOne(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", s.engine, err)
		}
		items = append(items, it)
	}
	return dbUpdatesResult(items, true), nil
}

// dbApplyOne installs the fixes from one source and restarts that database.
func (e *AppEnv) dbApplyOne(ctx context.Context, s dbSource) (dbUpdateItem, error) {
	before, avail, err := e.dbVersions(ctx, s)
	if err != nil {
		return dbUpdateItem{}, err
	}
	if avail == "" {
		return dbUpdateItem{Engine: s.engine, Installed: before}, nil
	}
	// Outside the helper's sandbox, like other package installs. Only this source is used.
	cmd := append([]string{"dnf", "-y", "--disablerepo=*", "--enablerepo=" + s.repo, "upgrade"}, s.pkgs...)
	if s.apt {
		cmd = append([]string{"apt-get", "-y", "--only-upgrade", "-o", "Dpkg::Options::=--force-confold", "install"}, s.pkgs...)
	}
	args := append([]string{"--wait", "--collect", "--quiet", "-E", "DEBIAN_FRONTEND=noninteractive", "--"}, cmd...)
	if out, err := e.Run(ctx, "systemd-run", args...); err != nil {
		return dbUpdateItem{}, fmt.Errorf("the update could not be installed: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "restart", s.service); err != nil {
		return dbUpdateItem{}, fmt.Errorf("the update was installed, but the database did not restart: %s", lastLine(out, err))
	}
	for i := 0; ; i++ {
		if out, err := e.Run(ctx, "systemctl", "is-active", s.service); err == nil && strings.TrimSpace(out) == "active" {
			break
		}
		if i == 30 {
			return dbUpdateItem{}, errors.New("the update was installed, but the database is not running. Check the server now")
		}
		select {
		case <-ctx.Done():
			return dbUpdateItem{}, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	cur, left, err := e.dbVersions(ctx, s)
	if err != nil {
		return dbUpdateItem{}, err
	}
	return dbUpdateItem{Engine: s.engine, Installed: cur, Available: left, Changed: true}, nil
}

// DBUpdateActions returns the database update handlers.
func DBUpdateActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"db.updates.status": func(ctx context.Context, op *ops.Operation) (any, error) {
			var p struct{}
			if err := strictPayload(op, &p); err != nil {
				return nil, err
			}
			return e.dbUpdatesInfo(ctx)
		},
		"db.updates.apply": e.dbUpdatesApply,
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestCronToCalendar(t *testing.T) {
	good := map[string]string{
		"* * * * *":        "*-*-* *:*:00",
		"*/5 * * * *":      "*-*-* *:0/5:00",
		"0 3 * * *":        "*-*-* 3:0:00",
		"15,45 8-18 * * *": "*-*-* 8..18:15,45:00",
		"0 0 1 */2 *":      "*-1/2-1 0:0:00",
		"30 2 * * 1-5":     "Mon,Tue,Wed,Thu,Fri *-*-* 2:30:00",
		"0 9 * * sun,6":    "Sun,Sat *-*-* 9:0:00",
		"0 9 * * 7":        "Sun *-*-* 9:0:00",
		"@daily":           "daily",
		"@hourly":          "hourly",
	}
	for in, want := range good {
		got, err := cronToCalendar(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "5-1 * * * *",
		"*/0 * * * *", "0 0 1 * 1", "@reboot", "* * * * * extra", "0 0 * * mon;rm", "1;2 * * * *", "${x} * * * *"} {
		if got, err := cronToCalendar(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestJobsSetWritesSandboxedUnits(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	h := JobActions(env)
	_, err := h["app.jobs.set"](context.Background(), phpOp("app.jobs.set", `{"name":"shop","cron":[{"id":"abcd1234","schedule":"*/5 * * * *","command":"php artisan schedule:run"}],"workers":[{"id":"wrk00001","command":"php artisan queue:work --sleep=3","processes":2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	svc := f.read(t, filepath.Join(unitDir, "servernest-app-shop-cron-abcd1234.service"))
	for _, want := range []string{"User=app-shop", "ExecStart=/bin/sh /etc/servernest-apps/shop/cron-abcd1234.sh", "ProtectSystem=strict", "ReadWritePaths=/srv/apps/shop", "NoNewPrivileges=yes", "MemoryMax=1G", "TimeoutStartSec=3600"} {
		if !strings.Contains(svc, want) {
			t.Fatalf("service misses %q:\n%s", want, svc)
		}
	}
	if strings.Contains(svc, "artisan") {
		t.Fatal("command leaked into the unit file")
	}
	if !strings.Contains(f.read(t, filepath.Join(unitDir, "servernest-app-shop-cron-abcd1234.timer")), "OnCalendar=*-*-* *:0/5:00") {
		t.Fatal("timer schedule")
	}
	if !strings.Contains(f.read(t, "/etc/servernest-apps/shop/cron-abcd1234.sh"), "\nphp artisan schedule:run\n") {
		t.Fatal("script")
	}
	w := f.read(t, filepath.Join(unitDir, "servernest-app-shop-worker-wrk00001@.service"))
	if !strings.Contains(w, "Restart=always") || !strings.Contains(w, "User=app-shop") {
		t.Fatalf("worker unit:\n%s", w)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"systemctl enable --now servernest-app-shop-cron-abcd1234.timer", "systemctl enable servernest-app-shop-worker-wrk00001@2.service", "systemctl disable --now servernest-app-shop-worker-wrk00001@3.service"} {
		if !strings.Contains(calls, want) {
			t.Fatalf("missing call %q", want)
		}
	}

	// Removing a job stops it and deletes its files.
	if _, err := h["app.jobs.set"](context.Background(), phpOp("app.jobs.set", `{"name":"shop","cron":[],"workers":[{"id":"wrk00001","command":"php artisan queue:work","processes":1}]}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(filepath.Join(unitDir, "servernest-app-shop-cron-abcd1234.timer")) || f.exists("/etc/servernest-apps/shop/cron-abcd1234.sh") {
		t.Fatal("cron job not removed")
	}
	// Removing the app removes the workers too.
	if _, err := AppActions(env)["app.delete"](context.Background(), appOp(`{"name":"shop"}`)); err != nil {
		t.Fatal(err)
	}
	if f.exists(filepath.Join(unitDir, "servernest-app-shop-worker-wrk00001@.service")) || f.exists("/etc/servernest-apps/shop") {
		t.Fatal("worker left behind after app delete")
	}
}

func TestJobsSetRefusesBadInput(t *testing.T) {
	f, env, _ := phpSys(t)
	createShop(t, env)
	h := JobActions(env)
	for _, p := range []string{
		`{"name":"shop","cron":[{"id":"abcd1234","schedule":"61 * * * *","command":"x"}],"workers":[]}`,
		`{"name":"shop","cron":[{"id":"abcd1234","schedule":"* * * * *","command":"a\nExecStartPre=/bin/evil"}],"workers":[]}`,
		`{"name":"shop","cron":[{"id":"../../x","schedule":"* * * * *","command":"x"}],"workers":[]}`,
		`{"name":"shop","cron":[{"id":"abcd1234","schedule":"* * * * *","command":"x"},{"id":"abcd1234","schedule":"* * * * *","command":"y"}],"workers":[]}`,
		`{"name":"shop","cron":[],"workers":[{"id":"wrk00001","command":"x","processes":9}]}`,
		`{"name":"shop","cron":[],"workers":[{"id":"wrk00001","command":"x","processes":1,"user":"root"}]}`,
		`{"name":"nope","cron":[],"workers":[]}`,
	} {
		if _, err := h["app.jobs.set"](context.Background(), phpOp("app.jobs.set", p)); err == nil {
			t.Fatalf("accepted %s", p)
		}
	}
	if f.exists("/etc/servernest-apps/shop") {
		t.Fatal("files written for bad input")
	}
}

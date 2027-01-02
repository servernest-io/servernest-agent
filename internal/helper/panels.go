// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// Other server panels on the same server (servernest.io#559, #568, #569).
//
// Laravel Forge and Ploi manage a server over SSH as root, from their own system user: "forge" with
// /home/forge, "ploi" with /home/ploi. Both set up their own update rules, PHP from Ondřej Surý's
// packages and ufw. ServerNest notices them so it can keep their update schedule, leave PHP updates
// to the urgent-fix path (which checks every site and undoes a fix that breaks one, #567), and warn
// before a switch that would fight them. Only the panel's name leaves the server.

const (
	panelForge = "forge"
	panelPloi  = "ploi"
	passwdFile = "/etc/passwd"
	passwdMax  = 4 << 20
)

// otherPanel says which other panel manages this server: "forge", "ploi" or "". It needs both the
// panel's system user and its home folder, so a user someone happened to call "forge" isn't enough.
func (e *AppEnv) otherPanel() string {
	f, err := os.Open(e.path(passwdFile))
	if err != nil {
		return ""
	}
	defer f.Close()
	homes := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(f, passwdMax))
	for sc.Scan() {
		// name:password:uid:gid:gecos:home:shell
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 7 {
			continue
		}
		if fields[0] == panelForge || fields[0] == panelPloi {
			homes[fields[0]] = fields[5]
		}
	}
	for _, name := range []string{panelForge, panelPloi} {
		home, ok := homes[name]
		if !ok || home != "/home/"+name {
			continue
		}
		if fi, err := os.Stat(e.path(home)); err == nil && fi.IsDir() {
			return name
		}
	}
	return ""
}

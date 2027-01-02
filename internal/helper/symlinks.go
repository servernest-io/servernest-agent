// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Nginx can read every app's files, so without this rule one app could link to
// another app's file and fetch it through its own domain.
const (
	siteConfOld = "    server_tokens off;\n"
	siteConfNew = siteConfOld + "    disable_symlinks if_not_owner;\n"
)

// HardenSiteConfigs adds the rule to sites made by older agents. If Nginx
// rejects the result, every file goes back as it was.
func HardenSiteConfigs(ctx context.Context, e *AppEnv) error {
	files, _ := filepath.Glob(filepath.Join(e.path(nginxAvail), "servernest-*.conf"))
	old := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if c := string(b); strings.Contains(c, siteConfOld) && !strings.Contains(c, siteConfNew) {
			old[f] = c
		}
	}
	if len(old) == 0 {
		return nil
	}
	restore := func() {
		for f, c := range old {
			_ = writeAtomic(f, c, 0o644)
		}
	}
	for f, c := range old {
		if err := writeAtomic(f, strings.ReplaceAll(c, siteConfOld, siteConfNew), 0o644); err != nil {
			restore()
			return err
		}
	}
	if out, err := e.Run(ctx, "nginx", "-t"); err != nil {
		restore()
		return fmt.Errorf("nginx rejected the change: %s", lastLine(out, err))
	}
	if out, err := e.Run(ctx, "systemctl", "reload", "nginx"); err != nil {
		return fmt.Errorf("nginx could not reload: %s", lastLine(out, err))
	}
	return nil
}

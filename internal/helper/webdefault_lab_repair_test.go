// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

//go:build labweb

package helper

import (
	"context"
	"testing"
)

// labRepair runs what the new helper runs at start-up on a server whose apps an
// older agent made (servernest.io#280). It is in its own file so the lab test also
// builds from origin/main, with a stub in place of this file, for the "before" run.
func labRepair(ctx context.Context, t *testing.T, e *AppEnv) {
	t.Helper()
	for _, a := range labApps {
		if _, err := e.readApp(a.name); err != nil {
			t.Fatalf("upgrade path: the old agent's app %s is missing: %v", a.name, err)
		}
	}
	warnings, err := e.RepairDefaultSite(ctx)
	if err != nil {
		t.Fatalf("RepairDefaultSite: %v", err)
	}
	for _, w := range warnings {
		t.Logf("repair warning: %s", w)
	}
	t.Logf("upgrade path: default site added by the new helper at start-up")
}

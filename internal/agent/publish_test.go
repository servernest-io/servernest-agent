// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The agent module is published as open source (servernest.io#513). These checks keep it fit to publish: every Go
// file carries the licence line and the licence files are present. Internal IP/hostname deny-list checks live in
// scripts/agent-export.sh so internal addresses never appear in the exported tree.
func TestModuleIsFitToPublish(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, f := range []string{"LICENSE", "NOTICE"} {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Errorf("%s is missing: %v", f, err)
		}
	}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && path != root || d.Name() == "testdata" || d.Name() == "dist" {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if strings.HasSuffix(path, ".go") && !strings.HasPrefix(string(b), "// SPDX-License-Identifier: Apache-2.0\n") {
			t.Errorf("%s: first line must be the SPDX licence line", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

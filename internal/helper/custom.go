// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Own web server rules per site (servernest.io#327). Each site has folders that
// ServerNest includes in its config but never writes, changes or deletes:
//
//	/etc/servernest/custom/<app>/nginx/*.conf    inside the site's Nginx server blocks, after ours
//	/etc/servernest/custom/<app>/apache/*.conf   inside the site's Apache vhosts, before ours
//	/etc/servernest/custom/<app>/varnish.vcl     sn_custom_recv and sn_custom_backend_response
//
// Order: ServerNest's safety rules win where the web server lets them. Nginx tries
// regex locations in file order, so ours come first; Apache merges sections of the
// same kind in order, the later one winning, so ours come last; Varnish calls the
// own subroutines after the safety checks (purge, host, client address).
//
// The web servers read these files as root, so a file someone else can write would
// give them root. Before every config write the helper checks that the folders and
// files belong to root and that nobody else can write them, and that none is a
// symlink; otherwise nothing changes and the message names the file.
const customRoot = "/etc/servernest/custom"

func customDir(app string) string       { return filepath.Join(customRoot, app) }
func customNginxDir(app string) string  { return filepath.Join(customDir(app), "nginx") }
func customApacheDir(app string) string { return filepath.Join(customDir(app), "apache") }
func customVCL(app string) string       { return filepath.Join(customDir(app), "varnish.vcl") }

const customReadme = `Your own web server rules for this site (ServerNest).

ServerNest includes these files in the site's config and never changes or deletes them.
  nginx/*.conf    inside the site's Nginx server blocks (after ServerNest's own rules)
  apache/*.conf   inside the site's Apache vhosts (before ServerNest's own rules)
  varnish.vcl     the page cache: fill in sn_custom_recv and sn_custom_backend_response

Files must belong to root and only root may write them. If a file breaks the web
server's config test, ServerNest changes nothing and names the file. Fix it, then try again.
After changing a file, use "Check and apply my rules" on the site's Domains & HTTPS page.

Careful: an Nginx "location ^~ /path/" here stops Nginx from looking at ServerNest's own
rules for that path (for example "no PHP in uploads"). Use plain or "=" locations instead.
`

const customVCLStub = `# Your own page cache rules for this site (ServerNest). ServerNest never changes this file.
# sn_custom_recv runs in vcl_recv after ServerNest's safety checks; sn_custom_backend_response
# at the start of vcl_backend_response. Both must stay defined.
sub sn_custom_recv {
}

sub sn_custom_backend_response {
}
`

// ensureCustom creates the site's folders and the empty page cache file when
// they are missing. It never touches a file that exists.
func (e *AppEnv) ensureCustom(app string) error {
	for _, d := range []string{customRoot, customDir(app), customNginxDir(app), customApacheDir(app)} {
		if err := os.MkdirAll(e.path(d), 0o755); err != nil {
			return err
		}
	}
	for p, body := range map[string]string{filepath.Join(customDir(app), "README"): customReadme, customVCL(app): customVCLStub} {
		f, err := os.OpenFile(e.path(p), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		_, werr := f.WriteString(body)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return werr
		}
	}
	return nil
}

// checkCustom creates the folders if needed, then checks the site's own files
// before they reach a web server (see customRoot).
func (e *AppEnv) checkCustom(app string) error {
	if err := e.ensureCustom(app); err != nil {
		return fmt.Errorf("could not create the folder for your own rules: %w", err)
	}
	check := func(p string, dir bool) error {
		fi, err := os.Lstat(e.path(p))
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("%s is a link. Put the rules in the file itself, then try again", p)
		case dir != fi.IsDir():
			return fmt.Errorf("%s has the wrong type. Remove it, then try again", p)
		case fi.Mode().Perm()&0o022 != 0:
			return fmt.Errorf("%s can be changed by users other than root. Run: chmod go-w %s", p, p)
		}
		if e.Root == "" {
			if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
				return fmt.Errorf("%s must belong to root. Run: chown root:root %s", p, p)
			}
		}
		return nil
	}
	for _, d := range []string{customRoot, customDir(app), customNginxDir(app), customApacheDir(app)} {
		if err := check(d, true); err != nil {
			return err
		}
	}
	if err := check(customVCL(app), false); err != nil {
		return err
	}
	for _, d := range []string{customNginxDir(app), customApacheDir(app)} {
		files, err := filepath.Glob(e.path(filepath.Join(d, "*.conf")))
		if err != nil {
			return err
		}
		for _, f := range files {
			if err := check(filepath.Join(d, filepath.Base(f)), false); err != nil {
				return err
			}
		}
	}
	return nil
}

// customFiles lists the own rule files in use (names only, never contents).
// The page cache file counts only when it is more than the empty one we wrote.
func (e *AppEnv) customFiles(app string) map[string][]string {
	out := map[string][]string{}
	for kind, d := range map[string]string{"nginx": customNginxDir(app), "apache": customApacheDir(app)} {
		files, _ := filepath.Glob(e.path(filepath.Join(d, "*.conf")))
		for _, f := range files {
			out[kind] = append(out[kind], filepath.Base(f))
		}
	}
	if b, err := os.ReadFile(e.path(customVCL(app))); err == nil && string(b) != customVCLStub {
		out["varnish"] = []string{"varnish.vcl"}
	}
	return out
}

// removeCustom keeps a deleted site's own rules out of the way: a new site with
// the same name must not pick them up, but they are not thrown away.
func (e *AppEnv) removeCustom(app string) error {
	src := e.path(customDir(app))
	if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	dst := e.path(filepath.Join(customRoot, ".removed", app+"-"+time.Now().UTC().Format("20060102-150405")))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	return os.Rename(src, dst)
}

// customTestError points at the own file when it is what the config test refused.
func customTestError(server, out string) error {
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, customRoot+"/"); i >= 0 {
			return fmt.Errorf("ServerNest didn't change this site: your own rules fail the %s check (%s). Fix the file, then try again", server, clip(strings.TrimSpace(l), 300))
		}
	}
	return nil
}

// nginxCustom is the include line for the site's own Nginx rules, at the end of its server blocks.
func nginxCustom(r appRecord) string {
	return "\n    # Your own rules for this site (servernest.io#327). ServerNest never changes these files.\n" +
		"    include " + customNginxDir(r.Name) + "/*.conf;\n"
}

// apacheCustom is the include line for the site's own Apache rules, at the start of its vhosts.
func apacheCustom(r appRecord) string {
	return "    # Your own rules for this site (servernest.io#327). ServerNest never changes these files.\n" +
		"    IncludeOptional " + customApacheDir(r.Name) + "/*.conf\n"
}

// CustomActions: the site's own rules (servernest.io#327).
func CustomActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{"app.rules.apply": e.rulesApply}
}

// rulesApply checks the site's own rules and puts them in force: the web config is
// written, tested and reloaded (or put back, naming the file), and a page cache
// gets its VCL checked and restarted (which empties it). Only file names come back.
func (e *AppEnv) rulesApply(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if !appNameRe.MatchString(p.Name) {
		return nil, errors.New("unknown app")
	}
	rec, err := e.readApp(p.Name)
	if err != nil {
		return nil, err
	}
	web, err := e.openWeb(ctx, rec.Name, false)
	if err != nil {
		return nil, err
	}
	if err := e.applyWeb(ctx, web, rec, "your own rules"); err != nil {
		return nil, err
	}
	cache := false
	if rec.Varnish != nil {
		stack, err := e.webStack()
		if err != nil {
			return nil, err
		}
		vcl, err := varnishVCL(rec, stack)
		if err != nil {
			return nil, err
		}
		path := e.path(varnishVCLPath(rec.Name))
		snap, err := snapFile(path)
		if err != nil {
			return nil, err
		}
		if err := writeAtomic(path, vcl, 0o644); err != nil {
			return nil, err
		}
		if err := e.checkVarnishVCL(ctx, rec.Name); err != nil {
			_ = snap.restore()
			return nil, err
		}
		if err := e.restartVarnish(ctx, []appRecord{rec}); err != nil {
			return nil, err
		}
		cache = true
	}
	return map[string]any{"folder": customDir(rec.Name), "files": e.customFiles(rec.Name), "cache_restarted": cache}, nil
}

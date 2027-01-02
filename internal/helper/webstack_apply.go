// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"servernest.io/agent/internal/ops"
)

// Changing the stack on a live server. One operation: write everything, test it,
// switch the services, check every site. Any failure puts all files and services
// back. The preview answers what would change, without touching anything.

const maxStackApps = 200

// StackActions returns the web server stack handlers.
func StackActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"web.stack.status":  e.stackStatus,
		"web.stack.preview": e.stackPreview,
		"web.stack.set":     e.afterAppChange(e.stackSet),
	}
}

func (e *AppEnv) stackStatus(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct{}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	s, err := e.webStack()
	if err != nil {
		return nil, err
	}
	return map[string]any{"stack": s, "default_site": e.DefaultSiteWarnings(ctx, s)}, nil
}

func (e *AppEnv) stackPreview(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Stack string `json:"stack"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	plan, err := e.planStack(ctx, p.Stack)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"stack": plan.current, "target": plan.target, "changed": plan.current != plan.target,
		"apps": len(plan.apps), "interruption": plan.interrupts(), "install": plan.install(),
		"blocked": plan.blocked, "changes": plan.changes(), "warnings": nonNil(plan.warnings),
	}, nil
}

// stackPlan is what a change would do, worked out without changing anything.
type stackPlan struct {
	current, target       string
	apps                  []appRecord
	needApache, needNginx bool
	blocked               string
	warnings              []string
}

func (p *stackPlan) interrupts() bool {
	return p.current != p.target && (p.current == stackApache || p.target == stackApache)
}

func (p *stackPlan) install() []string {
	out := []string{}
	if p.needApache {
		out = append(out, "apache2")
	}
	if p.needNginx {
		out = append(out, "nginx")
	}
	return out
}

func (p *stackPlan) changes() []string {
	if p.current == p.target {
		return []string{"This is already the web server in use. Nothing changes."}
	}
	var c []string
	if p.needApache {
		c = append(c, "Apache will be installed. It never loads PHP itself: PHP keeps running in each app's own pool.")
	}
	switch p.target {
	case stackNginx:
		c = append(c, "Nginx will answer visitors and talk to PHP directly. Apache will be stopped.")
	case stackApache:
		c = append(c, "Apache will answer visitors on ports 80 and 443 and talk to PHP. Nginx will be stopped.")
		c = append(c, "Certificates will be renewed for Apache.")
	case stackCombined:
		c = append(c, "Nginx will keep answering visitors, handle HTTPS and send web assets (images, CSS, fonts) itself. All other requests go to Apache, which only listens on this server and reads .htaccess files.")
		c = append(c, "Each app's PHP version and settings stay the same. Visitor addresses are passed on to Apache and PHP.")
	}
	c = append(c, fmt.Sprintf("The settings of %d app(s) will be rewritten and tested before anything goes live.", len(p.apps)))
	c = append(c, "Every site is checked afterwards. If one stops working, the old setup is put back automatically.")
	return c
}

var (
	htPHPLineRe = regexp.MustCompile(`(?im)^\s*php_(?:value|flag|admin_value|admin_flag)\b`)
	htFollowRe  = regexp.MustCompile(`(?i)\+?FollowSymLinks`)
)

// readHtaccess reads an app's .htaccess only to look for known problems. Nothing from the file is
// sent anywhere. The app's user owns the folder, so it is read through an os.Root of the app's home
// (no link out of it), a link at the file is refused, and only a regular file is read: O_NONBLOCK
// and the type check mean a FIFO can't hold the operation (servernest.io#520).
func (e *AppEnv) readHtaccess(app string) ([]byte, bool) {
	if !appNameRe.MatchString(app) {
		return nil, false
	}
	root, err := os.OpenRoot(e.path(filepath.Join(appsDir, app)))
	if err != nil {
		return nil, false
	}
	defer root.Close()
	const rel = "public/.htaccess"
	fi, err := root.Lstat(rel)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || !os.SameFile(fi, st) {
		return nil, false // swapped for something else since we looked
	}
	b, err := io.ReadAll(io.LimitReader(f, 256<<10))
	return b, err == nil
}

// planStack works out what a change would do. It only reads.
func (e *AppEnv) planStack(ctx context.Context, target string) (*stackPlan, error) {
	if !validStack(target) {
		return nil, errors.New("choose Nginx, Apache, or Nginx in front of Apache")
	}
	cur, err := e.webStack()
	if err != nil {
		return nil, err
	}
	p := &stackPlan{current: cur, target: target}
	for _, a := range e.allApps() {
		if !appNameRe.MatchString(a.Name) || !domainRe.MatchString(a.Domain) || (a.Runtime == "php" && !phpVerRe.MatchString(a.PHPVersion)) || !proxyRecordOK(a) {
			return nil, fmt.Errorf("the record of app %q on the server is damaged", a.Name)
		}
		p.apps = append(p.apps, a)
	}
	if len(p.apps) > maxStackApps {
		return nil, errors.New("this server has too many apps to change at once")
	}
	if _, err := os.Stat(e.path(apacheBin)); err != nil && stackUsesApache(target) {
		p.needApache = true
	}
	if _, err := os.Stat(e.path(nginxBin)); err != nil && stackUsesNginx(target) {
		p.needNginx = true
	}
	if !p.needApache && stackUsesApache(target) && cur == stackNginx {
		// Sites somebody set up by hand are not ours to take over.
		ents, _ := os.ReadDir(e.path(apacheEnable))
		for _, x := range ents {
			if n := x.Name(); n != apacheDistroSite && !ourApacheFile(n) {
				p.blocked = "Apache already has a site set up by hand (" + clip(n, 80) + "). Remove it first, or keep Nginx."
				break
			}
		}
	}
	if !p.needApache && p.blocked == "" && proxyNeedsApacheWebSockets(target, p.apps...) {
		// Apache would have to pass WebSockets on itself (servernest.io#588).
		if err := e.apacheWebSocketsOK(ctx); err != nil {
			p.blocked = err.Error()
		}
	}
	if target == stackCombined && cur != stackCombined && e.Dial != nil && p.blocked == "" {
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		c, err := e.Dial(dctx, "tcp", apacheBackend)
		cancel()
		if err == nil {
			_ = c.Close()
			p.blocked = "Port " + apacheBackendPort + " on this server is already in use, and Apache needs it. Free the port first, or choose another option."
		}
	}
	if cur != target && p.blocked == "" && anyVarnish(p.apps) {
		port := ""
		if target == stackNginx {
			port = nginxBackendPort
		} else if target == stackApache && cur != stackCombined {
			port = apacheBackendPort // when coming from the combined stack, Apache itself holds it
		}
		if port != "" && e.portInUse(ctx, port) {
			p.blocked = "Port " + port + " on this server is already in use, and the page cache needs it. Free the port first, or choose another option."
		}
	}
	if cur != target {
		p.warnings = e.htaccessWarnings(p.apps, target)
		if target == stackCombined {
			p.warnings = append(p.warnings, "Nginx serves images, CSS, JavaScript and fonts straight from disk, so .htaccess rules don't apply to those files.")
		}
	}
	return p, nil
}

func (e *AppEnv) htaccessWarnings(apps []appRecord, target string) []string {
	var w []string
	for _, a := range apps {
		b, ok := e.readHtaccess(a.Name)
		if !ok {
			continue
		}
		if target == stackNginx {
			w = append(w, a.Domain+" has a .htaccess file. Nginx doesn't read those, so its rules will stop applying.")
			continue
		}
		if htPHPLineRe.Match(b) {
			w = append(w, a.Domain+": the php_value lines in .htaccess don't work with PHP-FPM and cause an error. Use the PHP settings on the Apps page instead.")
		}
		if htFollowRe.Match(b) {
			w = append(w, a.Domain+": FollowSymLinks in .htaccess is not allowed, for safety, and causes an error. Use SymLinksIfOwnerMatch instead.")
		}
	}
	return w
}

func (e *AppEnv) stackSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Stack string `json:"stack"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	plan, err := e.planStack(ctx, p.Stack)
	if err != nil {
		return nil, err
	}
	if plan.current == plan.target {
		return map[string]any{"stack": plan.current, "changed": false}, nil
	}
	if plan.blocked != "" {
		return nil, errors.New(plan.blocked)
	}
	if err := e.applyStack(ctx, plan); err != nil {
		return nil, err
	}
	return map[string]any{"stack": plan.target, "previous": plan.current, "changed": true}, nil
}

// applyStack runs the change. Nothing about the old setup is removed until the
// new one has passed every check.
func (e *AppEnv) applyStack(ctx context.Context, plan *stackPlan) error {
	if plan.needApache {
		if err := e.installApache(ctx); err != nil {
			return err
		}
	}
	// Checked again here: a freshly installed Apache had no version to check in the plan.
	if proxyNeedsApacheWebSockets(plan.target, plan.apps...) {
		if err := e.apacheWebSocketsOK(ctx); err != nil {
			return err
		}
	}
	if plan.needNginx {
		if err := aptInstall(ctx, e.Run, "nginx"); err != nil {
			return err
		}
	}
	if stackUsesApache(plan.target) {
		if err := e.prepareApache(ctx); err != nil {
			return err
		}
	}
	// Reachable before the change? Only those sites must still answer afterwards.
	type siteCheck struct {
		a  appRecord
		ok bool
	}
	checks := make([]siteCheck, 0, len(plan.apps))
	for _, a := range plan.apps {
		ok, _ := e.siteAnswers(ctx, a.Domain)
		checks = append(checks, siteCheck{a, ok})
	}
	snaps, err := e.snapStack(plan.apps)
	if err != nil {
		return err
	}
	rollback := func(cause error) error {
		var rerrs []string
		for _, s := range snaps {
			if err := s.restore(); err != nil {
				rerrs = append(rerrs, err.Error())
			}
		}
		if err := e.switchServices(ctx, plan.current, plan.target); err != nil {
			rerrs = append(rerrs, err.Error())
		}
		if err := e.restartVarnish(ctx, plan.apps); err != nil {
			rerrs = append(rerrs, err.Error())
		}
		if len(rerrs) > 0 {
			return fmt.Errorf("%v. Putting the old setup back also had problems: %s", cause, clip(strings.Join(rerrs, "; "), 300))
		}
		return fmt.Errorf("%v. The old setup was put back", cause)
	}

	next, err := e.stackRecords(ctx, plan)
	if err != nil {
		return err
	}
	def := e.planDefaultSite(plan.target, e.readNginxFacts(ctx, plan.target), e.nginxSiteContents(plan.target, next...), anyVarnish(next))
	// Only the Nginx default site is best effort here. Putting Apache's default
	// files back as they were before the change would bring Apache's own
	// 000-default.conf back, or no default at all after a switch from Nginx, and
	// on Apache alone unknown names on 443 would reach the first app again
	// (servernest.io#292). Apache's default is part of the new setup: if the setup
	// fails with it, the whole change is rolled back.
	nginxDefSnaps, err := e.snapPaths(nginxDefaultPaths())
	if err != nil {
		return err
	}
	if err := e.writeStackFiles(plan.target, next, def); err != nil {
		return rollback(err)
	}
	notes := siteNotesFrom(ctx)
	if err := e.configTest(ctx, plan.target, "the new setup"); err != nil {
		for _, s := range nginxDefSnaps {
			_ = s.restore()
		}
		if e.configTest(ctx, plan.target, "the new setup") != nil {
			return rollback(err)
		}
		notes.add("The default site for unknown names was left out: " + err.Error())
	}
	notes.add(def.warnings...)
	if err := e.switchServices(ctx, plan.target, plan.current); err != nil {
		return rollback(err)
	}
	// The web server the cache talks to may have moved to another port.
	if err := e.restartVarnish(ctx, next); err != nil {
		return rollback(err)
	}
	if plan.target == stackCombined {
		if err := e.checkApacheLocalOnly(ctx); err != nil {
			return rollback(err)
		}
	}
	for i := 0; i < probeRounds; i++ {
		time.Sleep(probeSettle)
		for _, c := range checks {
			if !c.ok {
				continue
			}
			if ok, status := e.siteAnswers(ctx, c.a.Domain); !ok {
				return rollback(fmt.Errorf("%s stopped working after the change (%s)", c.a.Domain, status))
			}
		}
	}
	if e.TLSProbe != nil {
		for _, a := range next {
			if a.SSL == nil {
				continue
			}
			if err := e.TLSProbe(ctx, a.Domain); err != nil {
				return rollback(fmt.Errorf("HTTPS for %s did not answer after the change (%v)", a.Domain, err))
			}
		}
	}
	// Everything works: keep it.
	for _, a := range next {
		if err := e.saveApp(a); err != nil {
			return rollback(err)
		}
	}
	if err := e.saveWebStack(plan.target); err != nil {
		return rollback(err)
	}
	e.cleanupOldStack(plan.target, next)
	return nil
}

// installApache installs the package without letting it start: its first start
// would fail while Nginx holds port 80, and that breaks the package install.
func (e *AppEnv) installApache(ctx context.Context) error {
	return e.installNoStart(ctx, "Apache must not start during its install.", "apache2")
}

// unwantedModules are never left on: other MPMs and mod_php (which does not work
// with event), plus the status page that loopback traffic could otherwise reach.
var unwantedModuleRe = regexp.MustCompile(`^(mpm_prefork|mpm_worker|status|cgi|cgid|php[0-9.]*)$`)

// prepareApache enables exactly the modules the stacks need. Modules are not put
// back on a failure: Apache is stopped again then, so they do nothing.
func (e *AppEnv) prepareApache(ctx context.Context) error {
	loads, _ := filepath.Glob(e.path("/etc/apache2/mods-enabled/*.load"))
	var off []string
	for _, f := range loads {
		if m := strings.TrimSuffix(filepath.Base(f), ".load"); unwantedModuleRe.MatchString(m) {
			off = append(off, m)
		}
	}
	if len(off) > 0 {
		if out, err := e.Run(ctx, "a2dismod", append([]string{"-f", "-q"}, off...)...); err != nil {
			return fmt.Errorf("could not turn off Apache modules: %s", lastLine(out, err))
		}
	}
	if out, err := e.Run(ctx, "a2enmod", append([]string{"-q"}, apacheModules...)...); err != nil {
		return fmt.Errorf("could not turn on Apache modules: %s", lastLine(out, err))
	}
	return nil
}

// stackRecords are the app records for the new stack (Nginx's HTTP/2 syntax may differ).
func (e *AppEnv) stackRecords(ctx context.Context, plan *stackPlan) ([]appRecord, error) {
	out := slices.Clone(plan.apps)
	if !stackUsesNginx(plan.target) {
		return out, nil
	}
	ver, _ := e.Run(ctx, "nginx", "-v")
	for i, a := range out {
		if a.SSL != nil {
			s := *a.SSL
			s.HTTP2Directive = nginxHTTP2Directive(ver)
			out[i].SSL = &s
		}
	}
	return out, nil
}

// stackPaths is every file a change can touch, so all of it can be put back.
func (e *AppEnv) stackPaths(apps []appRecord) []string {
	paths := []string{apachePortsFile, filepath.Join(apacheConfAvail, apacheConfName), filepath.Join(apacheConfEnable, apacheConfName),
		filepath.Join(apacheAvail, apacheDefaultSite), filepath.Join(apacheEnable, apacheDefaultSite), filepath.Join(apacheEnable, apacheDistroSite),
		filepath.Join(nginxAvail, nginxDefaultSite), filepath.Join(nginxEnable, nginxDefaultSite)}
	for _, a := range apps {
		n := siteFile(a.Name)
		paths = append(paths, filepath.Join(nginxAvail, n), filepath.Join(nginxEnable, n),
			filepath.Join(letsencrypt, "renewal", certName(a.Name)+".conf"), varnishVCLPath(a.Name))
		for _, id := range domainCertIDs(a) {
			paths = append(paths, filepath.Join(letsencrypt, "renewal", certName(id)+".conf"))
		}
		for _, an := range apacheSiteNames(a.Name) {
			paths = append(paths, filepath.Join(apacheAvail, an), filepath.Join(apacheEnable, an))
		}
	}
	return paths
}

func (e *AppEnv) snapStack(apps []appRecord) ([]fileSnap, error) {
	var snaps []fileSnap
	for _, p := range e.stackPaths(apps) {
		s, err := snapFile(e.path(p))
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, s)
	}
	s, err := snapFile(e.webStackPath())
	if err != nil {
		return nil, err
	}
	return append(snaps, s), nil
}

func (e *AppEnv) linkSite(enable, avail string) error {
	p := e.path(enable)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Symlink(avail, p)
}

func (e *AppEnv) writeStackFiles(stack string, apps []appRecord, def defaultSite) error {
	if err := os.MkdirAll(e.path(filepath.Join(acmeRoot, ".well-known", "acme-challenge")), 0o755); err != nil {
		return err
	}
	if stackUsesApache(stack) {
		for _, f := range []struct{ p, c string }{
			{apachePortsFile, apachePorts(stack, anyVarnish(apps))},
			{filepath.Join(apacheConfAvail, apacheConfName), apacheGlobalConf(stack)},
		} {
			if err := writeAtomic(e.path(f.p), f.c, 0o644); err != nil {
				return err
			}
		}
		if err := e.linkSite(filepath.Join(apacheConfEnable, apacheConfName), filepath.Join(apacheConfAvail, apacheConfName)); err != nil {
			return err
		}
		// Apache's own site goes when Apache is chosen (planStack counts it as ours to take over).
		if err := os.Remove(e.path(filepath.Join(apacheEnable, apacheDistroSite))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if _, err := e.applyDefaultSite(def); err != nil {
		return err
	}
	for _, a := range apps {
		if err := e.checkCustom(a.Name); err != nil {
			return fmt.Errorf("%s: %w", a.Name, err)
		}
		files := e.siteFiles(stack, a, false)
		for _, f := range files {
			if err := writeAtomic(e.path(f.avail), f.content, 0o644); err != nil {
				return err
			}
			if err := e.linkSite(f.enable, f.avail); err != nil {
				return err
			}
		}
		if stackUsesApache(stack) {
			// A zz- file the app no longer needs (or one from an older agent) goes.
			if err := e.syncApacheFiles(a.Name, files, false); err != nil {
				return err
			}
		}
		if a.SSL != nil {
			for _, id := range append([]string{a.Name}, domainCertIDs(a)...) {
				if err := e.setRenewalHook(id, stack); err != nil {
					return err
				}
			}
		}
	}
	return e.writeVarnishFor(stack, apps)
}

var renewHookRe = regexp.MustCompile(`(?m)^renew_hook\s*=.*$`)

// setRenewalHook makes the app's certificate renewal reload the right web server.
func (e *AppEnv) setRenewalHook(app, stack string) error {
	p := e.path(filepath.Join(letsencrypt, "renewal", certName(app)+".conf"))
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	line := "renew_hook = " + certbotHook(stack)
	var next string
	switch {
	case renewHookRe.Match(b):
		next = renewHookRe.ReplaceAllString(string(b), line)
	case strings.Contains(string(b), "[renewalparams]"):
		next = strings.Replace(string(b), "[renewalparams]", "[renewalparams]\n"+line, 1)
	default:
		next = string(b) + "\n[renewalparams]\n" + line + "\n"
	}
	return writeAtomic(p, next, 0o644)
}

// switchServices moves the services from one stack to another. Used forwards and
// to go back, so the order avoids port clashes in both directions.
func (e *AppEnv) switchServices(ctx context.Context, to, from string) error {
	run := func(verb, unit string) error {
		if out, err := e.Run(ctx, "systemctl", verb, unit); err != nil {
			return fmt.Errorf("could not %s %s: %s", verb, unit, lastLine(out, err))
		}
		return nil
	}
	has := func(p string) bool { _, err := os.Stat(e.path(p)); return err == nil }
	stopIf := func(unit, bin string) error {
		if has(bin) {
			return run("stop", unit)
		}
		return nil
	}
	var steps []func() error
	switch to {
	case stackApache:
		steps = []func() error{
			func() error { return stopIf("nginx", nginxBin) },
			func() error { return run("restart", "apache2") },
		}
	case stackCombined:
		steps = []func() error{
			func() error { return run("restart", "apache2") },
			func() error { return run("reload-or-restart", "nginx") },
		}
	default: // Nginx alone
		if from == stackApache {
			steps = []func() error{
				func() error { return stopIf("apache2", apacheBin) },
				func() error { return run("reload-or-restart", "nginx") },
			}
		} else {
			steps = []func() error{
				func() error { return run("reload-or-restart", "nginx") },
				func() error { return stopIf("apache2", apacheBin) },
			}
		}
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return err
		}
	}
	// Start at boot only what this stack uses.
	bootSet := func(unit, bin string, on bool) {
		if !has(bin) {
			return
		}
		verb := "disable"
		if on {
			verb = "enable"
		}
		_, _ = e.Run(ctx, "systemctl", verb, unit)
	}
	bootSet("nginx", nginxBin, stackUsesNginx(to))
	bootSet("apache2", apacheBin, stackUsesApache(to))
	return nil
}

// checkApacheLocalOnly refuses a setup where Apache also listens to the outside.
func (e *AppEnv) checkApacheLocalOnly(ctx context.Context) error {
	out, err := e.Run(ctx, "ss", "-H", "-ltnp")
	if err != nil {
		return fmt.Errorf("could not check Apache's ports: %s", lastLine(out, err))
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && strings.Contains(l, "\"apache2\"") && !strings.HasPrefix(f[3], "127.0.0.1:") {
			return fmt.Errorf("Apache is listening on %s, but it must only listen on this server", clip(f[3], 60))
		}
	}
	return nil
}

// cleanupOldStack removes the config the new stack no longer uses. Failures are harmless.
func (e *AppEnv) cleanupOldStack(stack string, apps []appRecord) {
	drop := func(p string) { _ = os.Remove(e.path(p)) }
	for _, a := range apps {
		n := siteFile(a.Name)
		if !stackUsesNginx(stack) {
			drop(filepath.Join(nginxEnable, n))
			drop(filepath.Join(nginxAvail, n))
		}
		if !stackUsesApache(stack) {
			for _, an := range apacheSiteNames(a.Name) {
				drop(filepath.Join(apacheEnable, an))
				drop(filepath.Join(apacheAvail, an))
			}
		}
	}
}

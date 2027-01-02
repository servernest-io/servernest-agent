// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestIsFedora(t *testing.T) {
	if !isFedora("NAME=x\nID=fedora\nVERSION_ID=43\n") || isFedora("ID=\"rocky\"\nID_LIKE=\"rhel fedora\"\n") {
		t.Fatal("wrong Fedora detection")
	}
}

// #77: Remi's source and the PHP routing follow the Enterprise Linux major version.
func TestEPELHintOnlyOnRedHat(t *testing.T) {
	old, oldPHP, oldMajor := rhelRedHat, rhelPHP, rhelMajor
	t.Cleanup(func() { rhelRedHat, rhelPHP, rhelMajor = old, oldPHP, oldMajor })
	for _, c := range []struct {
		osr  string
		hint bool
	}{
		{"ID=\"rhel\"\nVERSION_ID=\"9.6\"\n", true},
		{"ID=\"rhel\"\nVERSION_ID=\"10.0\"\n", true},
		{"ID=\"rocky\"\nVERSION_ID=\"9.6\"\n", false},
		{"ID=\"almalinux\"\nVERSION_ID=\"10.0\"\n", false},
		{"ID=\"centos\"\nVERSION_ID=\"9\"\n", false},
	} {
		applyRHELRelease(c.osr)
		if got := strings.Contains(epelHint(), "CodeReady Builder and EPEL"); got != c.hint {
			t.Errorf("%q: hint %q", c.osr, epelHint())
		}
	}
}

func TestApplyRHELReleasePerMajor(t *testing.T) {
	oldPHP, oldVers, oldMajor, oldEPEL, oldLayout := rhelPHP, rhelPHPVersions, rhelMajor, rhelNoEPEL, rhelLayout
	t.Cleanup(func() {
		rhelPHP, rhelPHPVersions, rhelMajor, rhelNoEPEL, rhelLayout = oldPHP, oldVers, oldMajor, oldEPEL, oldLayout
	})
	cases := []struct {
		osr, major, php string
	}{
		{"ID=\"rocky\"\nVERSION_ID=\"8.10\"\n", "8", ""},
		{"ID=\"almalinux\"\nVERSION_ID=\"9.6\"\n", "9", ""},
		{"ID=\"centos\"\nVERSION_ID=\"9\"\n", "9", ""},
		{"ID=\"rhel\"\nVERSION_ID=\"10.1\"\n", "10", "8.3"},
		{"ID=\"centos\"\nVERSION_ID=\"8\"\n", "10", "8.3"}, // Stream 8 is end of life: defaults stay
	}
	for _, c := range cases {
		rhelPHP, rhelMajor, rhelLayout = "8.3", "10", true
		applyRHELRelease(c.osr)
		if rhelMajor != c.major || rhelPHP != c.php {
			t.Errorf("%q: major=%q php=%q, want %q %q", c.osr, rhelMajor, rhelPHP, c.major, c.php)
		}
		conf := remiRepoConf()
		if !strings.Contains(conf, "baseurl=https://rpms.remirepo.net/enterprise/"+c.major+"/safe/$basearch/\n") || !strings.Contains(conf, "gpgcheck=1") {
			t.Errorf("%q: remi source %q", c.osr, conf)
		}
		// On EL 8/9 every offered PHP version, 8.3 included, must come from Remi.
		if c.php == "" && (!rhelRemi("8.3") || rhelPackageName("php8.3-fpm") != "php83-php-fpm") {
			t.Errorf("%q: PHP 8.3 not routed to Remi", c.osr)
		}
	}
	rhelPHP, rhelPHPVersions, rhelNoEPEL = "8.3", []string{"7.4", "8.2", "8.3", "8.4", "8.5"}, false
	applyRHELRelease("ID=fedora\nVERSION_ID=43\n")
	if rhelPHP != "8.4" || !rhelNoEPEL {
		t.Errorf("fedora: php=%q noEPEL=%v", rhelPHP, rhelNoEPEL)
	}
}

func TestELSupported(t *testing.T) {
	for _, c := range []struct {
		id, major string
		want      bool
	}{
		{"rocky", "8", true}, {"rocky", "9", true}, {"rocky", "10", true}, {"rocky", "7", false},
		{"almalinux", "9", true}, {"rhel", "8", true}, {"centos", "9", true}, {"centos", "10", true},
		{"centos", "8", false}, {"fedora", "9", false}, {"debian", "12", false}, {"rocky", "", false},
	} {
		if got := elSupported(c.id, c.major); got != c.want {
			t.Errorf("%s %s: got %v", c.id, c.major, got)
		}
	}
}

// #77: Valkey needs EPEL on EL 8 only; on EL 9 and 10 it is in AppStream.
func TestValkeyNeedsEPELOnlyOnEL8(t *testing.T) {
	old, oldLayout, oldSUSE, oldNoEPEL := rhelMajor, rhelLayout, suseLayout, rhelNoEPEL
	t.Cleanup(func() { rhelMajor, rhelLayout, suseLayout, rhelNoEPEL = old, oldLayout, oldSUSE, oldNoEPEL })
	rhelLayout, suseLayout, rhelNoEPEL = true, false, false
	for major, wantEPEL := range map[string]bool{"8": true, "9": false, "10": false} {
		rhelMajor = major
		var calls []string
		run := func(_ context.Context, name string, args ...string) (string, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			return "", nil
		}
		if err := aptInstall(context.Background(), run, "valkey"); err != nil {
			t.Fatal(err)
		}
		all := strings.Join(calls, "\n")
		if strings.Contains(all, "dnf install -y epel-release") != wantEPEL || !strings.Contains(all, "dnf install -y --setopt=install_weak_deps=False valkey") {
			t.Errorf("EL %s: calls\n%s", major, all)
		}
	}
	for major, want := range map[string]bool{"8": true, "9": false, "10": false} {
		rhelMajor = major
		if got := rhelNeedsEPEL("valkey"); got != want {
			t.Errorf("EL %s: valkey needs EPEL = %v", major, got)
		}
		if !rhelNeedsEPEL("certbot") || rhelNeedsEPEL("nginx") {
			t.Errorf("EL %s: the fixed EPEL list changed", major)
		}
	}
}

// #77: on EL 8 and 9 the first PHP comes from Remi (the system's own PHP is end of life), with
// that version's key, and only PHP apps start PHP-FPM, by its real name.
func TestRHELStackPHPFromRemiOnEL8And9(t *testing.T) {
	oldR, oldS, oldPHP, oldMajor, oldEPEL := rhelLayout, suseLayout, rhelPHP, rhelMajor, rhelNoEPEL
	t.Cleanup(func() { rhelLayout, suseLayout, rhelPHP, rhelMajor, rhelNoEPEL = oldR, oldS, oldPHP, oldMajor, oldEPEL })
	for _, c := range []struct {
		major, native, fpm string
		key                []byte
	}{
		{"8", "", "php84-php-fpm", remiKeyEL8},
		{"9", "", "php84-php-fpm", remiKeyEL9},
		{"10", "8.3", "php-fpm", nil}, // EL 10: the system's own PHP, no Remi source
	} {
		rhelLayout, suseLayout, rhelPHP, rhelMajor, rhelNoEPEL = true, false, c.native, c.major, false
		for _, php := range []bool{false, true} {
			f, env := newFakeSys(t, true, false)
			var calls []string
			env.Run = func(_ context.Context, name string, args ...string) (string, error) {
				line := name + " " + strings.Join(args, " ")
				calls = append(calls, line)
				if strings.Contains(line, "dnf install") && strings.Contains(line, "php84-php-fpm") {
					_ = os.MkdirAll(filepath.Join(f.root, "/opt/remi/php84/root/usr/sbin"), 0o755)
					_ = os.WriteFile(filepath.Join(f.root, "/opt/remi/php84/root/usr/sbin/php-fpm"), nil, 0o755)
				}
				if strings.Contains(line, "dnf install") && strings.Contains(line, " php-fpm") {
					_ = os.MkdirAll(filepath.Join(f.root, "/usr/sbin"), 0o755)
					_ = os.WriteFile(filepath.Join(f.root, "/usr/sbin/php-fpm"), nil, 0o755)
				}
				return "", nil
			}
			if err := env.ensureStack(context.Background(), php); err != nil {
				t.Fatalf("EL %s php=%v: %v\n%s", c.major, php, err, strings.Join(calls, "\n"))
			}
			all := strings.Join(calls, "\n")
			wantUnits := "systemctl enable --now nginx"
			if php {
				wantUnits += " " + c.fpm
			}
			if !strings.Contains(all, wantUnits+"\n") && !strings.HasSuffix(all, wantUnits) {
				t.Errorf("EL %s php=%v: want %q in\n%s", c.major, php, wantUnits, all)
			}
			usedRemi := f.exists(remiRepoFile)
			if usedRemi != (php && c.key != nil) {
				t.Errorf("EL %s php=%v: Remi source written = %v", c.major, php, usedRemi)
			}
			if usedRemi {
				if f.read(t, remiKeyFile) != string(c.key) {
					t.Errorf("EL %s: wrong Remi key pinned", c.major)
				}
				if !strings.Contains(f.read(t, remiRepoFile), "/enterprise/"+c.major+"/safe/") {
					t.Errorf("EL %s: wrong Remi tree", c.major)
				}
			}
		}
	}
	if string(remiKeyFor("8")) == string(remiKeyFor("9")) || string(remiKeyFor("9")) == string(remiKeyFor("10")) || len(remiKeyEL8) == 0 {
		t.Fatal("each EL version needs its own Remi key")
	}
}

// #77: Remi's gd needs EPEL for every version from Remi, 8.3 included on EL 8 and 9
// ("nothing provides libraqm.so.0 needed by gd3php" in the lab); EL 10's own 8.3 does not.
func TestRemiGDNeedsEPEL(t *testing.T) {
	oldR, oldPHP := rhelLayout, rhelPHP
	t.Cleanup(func() { rhelLayout, rhelPHP = oldR, oldPHP })
	rhelLayout = true
	for _, c := range []struct {
		native, pkg string
		want        bool
	}{
		{"", "php8.3-gd", true}, {"", "php8.4-gd", true}, {"", "php8.3-intl", false},
		{"8.3", "php8.3-gd", false}, {"8.3", "php8.5-gd", true},
	} {
		rhelPHP = c.native
		if got := rhelNeedsEPEL(c.pkg); got != c.want {
			t.Errorf("native %q, %s: EPEL = %v", c.native, c.pkg, got)
		}
	}
}

// servernest.io#282: on the Red Hat family a static site can be the first app. Its set-up
// starts Nginx alone, because PHP-FPM isn't installed yet ("Unit php-fpm.service does not
// exist"); a later PHP app installs PHP and starts PHP-FPM by its real name.
func TestRHELStaticFirstAppThenPHPApp(t *testing.T) {
	oldR, oldS, oldPHP, oldMajor, oldEPEL := rhelLayout, suseLayout, rhelPHP, rhelMajor, rhelNoEPEL
	t.Cleanup(func() { rhelLayout, suseLayout, rhelPHP, rhelMajor, rhelNoEPEL = oldR, oldS, oldPHP, oldMajor, oldEPEL })
	for _, c := range []struct {
		name, major, native, ver, fpm, fpmBin string
	}{
		{"EL 9 (PHP from Remi)", "9", "", "8.4", "php84-php-fpm", "/opt/remi/php84/root/usr/sbin/php-fpm"},
		{"EL 10 (its own PHP)", "10", "8.3", "8.3", "php-fpm", "/usr/sbin/php-fpm"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rhelLayout, suseLayout, rhelPHP, rhelMajor, rhelNoEPEL = true, false, c.native, c.major, false
			f, env := newFakeSys(t, false, false)
			put := func(p string) {
				_ = os.MkdirAll(filepath.Join(f.root, filepath.Dir(p)), 0o755)
				_ = os.WriteFile(filepath.Join(f.root, p), nil, 0o755)
			}
			fpmBins := map[string]string{"php-fpm": "/usr/sbin/php-fpm", "php84-php-fpm": "/opt/remi/php84/root/usr/sbin/php-fpm"}
			fake := env.Run
			env.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				line := name + " " + strings.Join(args, " ") + " "
				// Like systemd: a unit whose package isn't installed can't be started.
				if strings.HasPrefix(line, "systemctl enable --now ") {
					for _, u := range args[2:] {
						if bin, ok := fpmBins[u]; u != "nginx" && (!ok || !f.exists(bin)) {
							return "Failed to enable unit: Unit " + u + ".service does not exist.", errors.New("exit 1")
						}
					}
				}
				if strings.Contains(line, " dnf install ") {
					if strings.Contains(line, " nginx ") {
						put(nginxBin)
					}
					if strings.Contains(line, " "+c.fpm+" ") {
						put(c.fpmBin)
					}
				}
				return fake(ctx, name, args...)
			}
			h := AppActions(env)
			if _, err := h["app.create"](context.Background(), appOp(`{"name":"docs","domain":"docs.example.org","runtime":"static"}`)); err != nil {
				t.Fatalf("static first app: %v\n%s", err, strings.Join(f.calls, "\n"))
			}
			if !slices.Contains(f.calls, "systemctl enable --now nginx") {
				t.Errorf("static first app must start Nginx alone:\n%s", strings.Join(f.calls, "\n"))
			}
			for _, call := range f.calls {
				if strings.Contains(call, "php") {
					t.Errorf("static first app touched PHP: %q", call)
				}
			}
			f.calls = nil
			out, err := h["app.create"](context.Background(), appOp(`{"name":"shop","domain":"shop.example.org","runtime":"php"}`))
			if err != nil {
				t.Fatalf("PHP app after a static one: %v\n%s", err, strings.Join(f.calls, "\n"))
			}
			if v := out.(map[string]any)["php_version"]; v != c.ver {
				t.Errorf("PHP version %v, want %s", v, c.ver)
			}
			if !slices.Contains(f.calls, "systemctl enable --now nginx "+c.fpm) {
				t.Errorf("PHP app must start %s:\n%s", c.fpm, strings.Join(f.calls, "\n"))
			}
			if !f.exists(poolFile(c.ver, "shop")) || !strings.Contains(f.read(t, nginxAvail+"/servernest-shop.conf"), "fastcgi") {
				t.Error("the PHP app has no pool or no PHP in its site")
			}
			if strings.Contains(f.read(t, nginxAvail+"/servernest-docs.conf"), "fastcgi") {
				t.Error("the static app now passes to PHP")
			}
		})
	}
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func smartSample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "smartctl", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ip(v int) *int       { return &v }
func ip64(v int64) *int64 { return &v }
func bp(v bool) *bool     { return &v }

func TestParseSmartScan(t *testing.T) {
	for _, tc := range []struct {
		file    string
		want    []smartDev
		version string
	}{
		{"scan-scsi.json", []smartDev{{"/dev/sda", "scsi", "SCSI"}, {"/dev/sdb", "scsi", "SCSI"}, {"/dev/sdc", "scsi", "SCSI"}, {"/dev/sdd", "scsi", "SCSI"},
			{"/dev/sde", "scsi", "SCSI"}, {"/dev/sdf", "scsi", "SCSI"}, {"/dev/sdg", "scsi", "SCSI"}}, "7.0"},
		{"scan-nvme.json", []smartDev{{"/dev/nvme0", "nvme", "NVMe"}}, "7.0"},
		// MegaRAID: one controller name, one type per disk behind it.
		{"scan-megaraid.json", []smartDev{{"/dev/bus/0", "megaraid,0", "SCSI"}, {"/dev/bus/0", "megaraid,1", "SCSI"}}, "7.1"},
		// A virtual server with a virtio disk: smartctl sees nothing.
		{"scan-vm.json", nil, "7.4"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			got, v, err := parseSmartScan(smartSample(t, tc.file))
			if err != nil || !reflect.DeepEqual(got, tc.want) || v != tc.version {
				t.Errorf("parseSmartScan = %v, %q, %v; want %v, %q", got, v, err, tc.want, tc.version)
			}
		})
	}
}

func TestParseSmartScanRefusesOddDevices(t *testing.T) {
	in := `{"smartctl":{"version":[7,3]},"devices":[
		{"name":"/dev/sda","type":"sat","protocol":"ATA"},
		{"name":"/dev/sda","type":"sat","protocol":"ATA"},
		{"name":"/dev/../etc/passwd","type":"sat"},
		{"name":"/dev/sdb; reboot","type":"sat"},
		{"name":"-a","type":"sat"},
		{"name":"/dev/sdc","type":"sat --all"},
		{"name":"/dev/sdd","type":"-d"},
		{"name":"/dev/nvme0","type":"nvme","protocol":"weird"},
		{"name":"/dev/bus/0","type":"sat+megaraid,1","protocol":"ATA"}]}`
	got, _, err := parseSmartScan([]byte(in))
	want := []smartDev{{"/dev/sda", "sat", "ATA"}, {"/dev/nvme0", "nvme", ""}, {"/dev/bus/0", "sat+megaraid,1", "ATA"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("parseSmartScan = %v, %v; want %v", got, err, want)
	}
	if _, _, err := parseSmartScan([]byte("smartctl 6.6 2016-05-31 r4324\n=======> UNRECOGNIZED OPTION: j")); !errors.Is(err, errSmartTooOld) {
		t.Errorf("old smartctl: err = %v, want errSmartTooOld", err)
	}
	if _, _, err := parseSmartScan([]byte("{not json")); err == nil {
		t.Error("bad JSON: no error")
	}
	if _, _, err := parseSmartScan(nil); err == nil {
		t.Error("empty: no error")
	}
}

func TestParseSmartScanLimitsDisks(t *testing.T) {
	var devs []string
	for i := range 40 {
		devs = append(devs, `{"name":"/dev/sd`+string(rune('a'+i%26))+string(rune('a'+i/26))+`","type":"sat"}`)
	}
	got, _, err := parseSmartScan([]byte(`{"devices":[` + strings.Join(devs, ",") + `]}`))
	if err != nil || len(got) != smartMaxDisks {
		t.Errorf("parseSmartScan kept %d disks (%v), want %d", len(got), err, smartMaxDisks)
	}
}

func TestParseSmartDisk(t *testing.T) {
	for _, tc := range []struct {
		file string
		dev  smartDev
		want DiskInfo
	}{
		{"sata-ssd.json", smartDev{"/dev/sda", "sat", "ATA"}, DiskInfo{Name: "/dev/sda", Type: "sat", Protocol: "ATA", State: "ok",
			Model: "Samsung SSD 860 EVO 500GB", Serial: "S3YZNB0KB00864E", Firmware: "RVT02B6Q", CapacityBytes: 500107862016, RPM: ip(0),
			Passed: bp(true), TempC: ip(36), TempLimitC: ip(70), PowerOnHours: ip64(14551), WearPct: ip(19), Reallocated: ip64(0), Uncorrectable: nil}},
		{"hdd.json", smartDev{"/dev/sdb", "sat", "ATA"}, DiskInfo{Name: "/dev/sdb", Type: "sat", Protocol: "ATA", State: "ok",
			Model: "WDC WD140EDFZ-11A0VA0", Serial: "9RK1XXXX", Firmware: "81.00A81", CapacityBytes: 14000519643136, RPM: ip(5400),
			Passed: bp(true), TempC: ip(32), PowerOnHours: ip64(1730), Reallocated: ip64(0), Pending: ip64(0), Uncorrectable: ip64(0)}},
		// SMART says it is failing: reallocated sectors past their limit, and 8 sectors waiting.
		{"hdd-failing.json", smartDev{"/dev/sdc", "usbjmicron", "ATA"}, DiskInfo{Name: "/dev/sdc", Type: "usbjmicron", Protocol: "ATA", State: "ok",
			Model: "Hitachi HDS721050DLE630", Serial: "MSK423Y20S3HBC", Firmware: "MS1OA650", CapacityBytes: 500107862016, RPM: ip(7200),
			Passed: bp(false), TempC: ip(25), PowerOnHours: ip64(65592), Reallocated: ip64(1975), Pending: ip64(8), Uncorrectable: ip64(0),
			FailingNow: []string{"Reallocated_Sector_Ct"}}},
		{"nvme.json", smartDev{"/dev/nvme0", "nvme", "NVMe"}, DiskInfo{Name: "/dev/testfoobarpass", Type: "nvme", Protocol: "NVMe", State: "ok",
			Model: "INTEL SSDPEKNW010T8", Serial: "BTNH93710FS91P0B", Firmware: "002C", CapacityBytes: 1024209543168,
			Passed: bp(true), TempC: ip(36), PowerOnHours: ip64(2401), WearPct: ip(0), MediaErrors: ip64(0), CriticalWarn: ip(0), SparePct: ip(100), SpareMinPct: ip(10)}},
		{"nvme-media-errors.json", smartDev{"/dev/nvme0", "nvme", "NVMe"}, DiskInfo{Name: "/dev/nvme0", Type: "nvme", Protocol: "NVMe", State: "ok",
			Model: "Samsung SSD 970 EVO 500GB", Serial: "S466NX0M776250H", Firmware: "2B2QEXE7", CapacityBytes: 500107862016,
			Passed: bp(true), TempC: ip(35), PowerOnHours: ip64(12798), WearPct: ip(3), MediaErrors: ip64(7), CriticalWarn: ip(0), SparePct: ip(99), SpareMinPct: ip(10)}},
		// SAS: grown defects count as reallocated sectors; the drive's trip temperature is its limit.
		{"scsi.json", smartDev{"/dev/sdg", "scsi", "SCSI"}, DiskInfo{Name: "/dev/sdg", Type: "scsi", Protocol: "SCSI", State: "ok",
			Model: "SEAGATE ST4000NM0043", Serial: "Z1Z5DWJK0000XXXXXXXX", CapacityBytes: 4000787030016, RPM: ip(7200),
			Passed: bp(true), TempC: ip(34), TempLimitC: ip(68), PowerOnHours: ip64(43549), Reallocated: ip64(56)}},
		// Left asleep with -n standby.
		{"asleep.json", smartDev{"/dev/sr0", "sat", "ATA"}, DiskInfo{Name: "/dev/sr0", Type: "sat", Protocol: "ATA", State: "asleep"}},
		// A virtio disk: smartctl can't tell what it is.
		{"vm-virtio.json", smartDev{"/dev/vda", "auto", ""}, DiskInfo{Name: "/dev/vda", Type: "auto", State: "error"}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			got := parseSmartDisk(smartSample(t, tc.file), tc.dev)
			got.Name = tc.want.Name // the sample's own name is not used; keep the scan's
			if tc.file == "nvme.json" {
				got.Name = "/dev/testfoobarpass"
			}
			if !reflect.DeepEqual(got, tc.want) {
				g, _ := json.Marshal(got)
				w, _ := json.Marshal(tc.want)
				t.Errorf("parseSmartDisk(%s) =\n%s\nwant\n%s", tc.file, g, w)
			}
		})
	}
}

func TestParseSmartDiskNoSmart(t *testing.T) {
	// A QEMU disk behind virtio-scsi: the device answers but has no SMART. Both forms smartctl has used.
	for _, s := range []string{`{"smart_support":{"available":false}}`, `{"smart_support":false}`, `{"smart_support":{"available":true,"enabled":false}}`} {
		got := parseSmartDisk([]byte(`{"smartctl":{"version":[7,2],"exit_status":4},"device":{"protocol":"SCSI"},"model_name":"QEMU HARDDISK",`+s[1:]), smartDev{"/dev/sda", "scsi", "SCSI"})
		if got.State != "no_smart" || got.Model != "QEMU HARDDISK" {
			t.Errorf("parseSmartDisk(%s) = %+v, want no_smart", s, got)
		}
	}
	for _, in := range []string{"", "garbage", `{"smartctl":{"exit_status":1}}`, `{"smartctl":{"exit_status":2,"messages":[{"string":"open failed"}]}}`} {
		if got := parseSmartDisk([]byte(in), smartDev{"/dev/sda", "sat", "ATA"}); got.State != "error" {
			t.Errorf("parseSmartDisk(%q) state %q, want error", in, got.State)
		}
	}
}

func TestSmartCountPackedRaw(t *testing.T) {
	a := smartAttr{}
	a.Raw.Value = 1 << 40
	a.Raw.String = "12 (Average 3)"
	if got := smartCount(a); got == nil || *got != 12 {
		t.Errorf("smartCount = %v, want 12", got)
	}
	a.Raw.String = "x"
	if got := smartCount(a); got != nil {
		t.Errorf("smartCount = %v, want nil", *got)
	}
}

// fakeSmart answers systemd-run calls with sample files and records the arguments.
type fakeSmart struct {
	calls [][]string
	disks map[string]string // device name -> sample file
	scan  string
}

func (f *fakeSmart) run(t *testing.T) Exec {
	return func(_ context.Context, name string, args ...string) (string, error) {
		f.calls = append(f.calls, append([]string{name}, args...))
		if name != "systemd-run" {
			t.Errorf("ran %s, want systemd-run", name)
		}
		i := slices.Index(args, "--")
		if i < 0 || args[i+1] != smartctlPath {
			t.Fatalf("no -- %s in %v", smartctlPath, args)
		}
		rest := args[i+2:]
		if rest[0] == "--scan-open" {
			return string(smartSample(t, f.scan)), nil
		}
		dev := rest[len(rest)-1]
		file, ok := f.disks[dev]
		if !ok {
			return "", errors.New("exit status 2")
		}
		return string(smartSample(t, file)), errors.New("exit status 4") // smartctl's bit field; ignored
	}
}

func installSmartctl(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "usr/sbin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, smartctlPath), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestDiskHealthCollect(t *testing.T) {
	root := t.TempDir()
	now := time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)
	f := &fakeSmart{scan: "scan-nvme.json", disks: map[string]string{"/dev/nvme0": "nvme-media-errors.json"}}
	out := filepath.Join(root, "disk-health.json")
	d := &DiskHealth{Cmd: f.run(t), Root: root, Out: out, GID: os.Getgid(), Now: func() time.Time { return now }}

	// Not installed: nothing runs, and the report says so.
	if err := d.Write(t.Context()); err != nil {
		t.Fatal(err)
	}
	var r DiskReport
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &r); err != nil || r.State != "not_installed" || len(f.calls) != 0 {
		t.Fatalf("report %+v (%v), calls %v; want not_installed and no calls", r, err, f.calls)
	}
	if fi, _ := os.Stat(out); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode %v, want 0640", fi.Mode().Perm())
	}
	if d.due() {
		t.Error("due right after a run with nothing installed")
	}
	installSmartctl(t, root)
	if !d.due() {
		t.Error("not due after smartmontools was installed")
	}

	r = d.Collect(t.Context())
	if r.State != "ok" || r.Version != "7.0" || len(r.Disks) != 1 || r.Disks[0].MediaErrors == nil || *r.Disks[0].MediaErrors != 7 || r.Disks[0].ReadAt != "2026-11-15T12:00:00Z" {
		t.Fatalf("Collect = %+v", r)
	}
	// Every call: the limited unit, then the fixed program; standby disks are left asleep.
	last := f.calls[len(f.calls)-1]
	if !slices.Contains(last, "CapabilityBoundingSet=CAP_SYS_RAWIO CAP_SYS_ADMIN") || !slices.Contains(last, "PrivateNetwork=yes") {
		t.Errorf("call %v", last)
	}
	if got := last[slices.Index(last, "--"):]; !slices.Equal(got, []string{"--", smartctlPath, "-a", "-j", "-n", "standby", "-d", "nvme", "/dev/nvme0"}) {
		t.Errorf("smartctl args %v", got)
	}
	if d.due() {
		t.Error("due again right away")
	}

	// Later the disk is asleep: it keeps its last reading and says so.
	now = now.Add(diskHealthEvery)
	if !d.due() {
		t.Error("not due after 30 minutes")
	}
	f.disks["/dev/nvme0"] = "asleep.json"
	r = d.Collect(t.Context())
	if len(r.Disks) != 1 || r.Disks[0].State != "asleep" || r.Disks[0].Model != "Samsung SSD 970 EVO 500GB" || r.Disks[0].ReadAt != "2026-11-15T12:00:00Z" {
		t.Errorf("asleep disk = %+v", r.Disks)
	}
}

func TestDiskHealthCollectStates(t *testing.T) {
	root := t.TempDir()
	installSmartctl(t, root)
	now := func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		name, scan, want string
	}{
		{"virtual server", "scan-vm.json", "no_disks"},
		{"ata disk gets devstat", "scan-megaraid.json", "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSmart{scan: tc.scan, disks: map[string]string{"/dev/bus/0": "hdd.json"}}
			d := &DiskHealth{Cmd: f.run(t), Root: root, Now: now}
			if r := d.Collect(t.Context()); r.State != tc.want {
				t.Errorf("state %q, want %q", r.State, tc.want)
			}
		})
	}
	old := &DiskHealth{Root: root, Now: now, Cmd: func(context.Context, string, ...string) (string, error) {
		return "smartctl 6.6 2016-05-31 r4324\nUNRECOGNIZED OPTION: j", errors.New("exit status 1")
	}}
	if r := old.Collect(t.Context()); r.State != "too_old" {
		t.Errorf("old smartctl: state %q, want too_old", r.State)
	}
	broken := &DiskHealth{Root: root, Now: now, Cmd: func(context.Context, string, ...string) (string, error) {
		return "Failed to start transient service unit", errors.New("exit status 1")
	}}
	if r := broken.Collect(t.Context()); r.State != "error" {
		t.Errorf("systemd-run failed: state %q, want error", r.State)
	}
}

func TestDiskHealthATAAsksForDevstat(t *testing.T) {
	root := t.TempDir()
	installSmartctl(t, root)
	in := `{"smartctl":{"version":[7,4]},"devices":[{"name":"/dev/sda","type":"sat","protocol":"ATA"}]}`
	var got []string
	d := &DiskHealth{Root: root, Now: time.Now, Cmd: func(ctx context.Context, name string, args ...string) (string, error) {
		if slices.Contains(args, "--scan-open") {
			return in, nil
		}
		got = args[slices.Index(args, "--"):]
		return string(smartSample(t, "sata-ssd.json")), nil
	}}
	r := d.Collect(t.Context())
	want := []string{"--", smartctlPath, "-a", "-j", "-n", "standby", "-d", "sat", "-l", "devstat", "/dev/sda"}
	if !slices.Equal(got, want) || len(r.Disks) != 1 || r.Disks[0].WearPct == nil || *r.Disks[0].WearPct != 19 {
		t.Errorf("args %v, disks %+v; want %v and wear 19", got, r.Disks, want)
	}
}

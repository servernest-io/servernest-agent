// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Disk health (#195): the helper asks smartctl (smartmontools 7 or newer) how each disk is doing
// and writes the answer to a small file that only the agent's group can read, like the app stats.
// It only reads. Nothing here is reachable through the socket, so this adds no new way to ask root
// for anything.
//
// smartctl needs raw disk access (CAP_SYS_RAWIO for SATA, CAP_SYS_ADMIN for NVMe), which the
// helper's own unit drops. So each run is a short systemd-run unit that may only do that: no
// network, a read-only system, no other powers, a time limit. The program and its arguments are
// fixed; device names and types come only from smartctl's own scan and must match strict patterns.
// "-n standby" leaves sleeping disks asleep: they keep their last reading.

// DiskHealthFile is where the helper writes disk health (inside the socket folder; root:agent 0640).
const DiskHealthFile = "/run/servernest-helper/disk-health.json"

const (
	smartctlPath    = "/usr/sbin/smartctl"
	diskHealthEvery = 30 * time.Minute // disks don't change fast
	diskHealthCheck = 5 * time.Minute  // how soon a fresh install of smartmontools is noticed
	smartMaxDisks   = 24               // keeps agent.metrics well under the 64 KB message limit
	smartPerDisk    = 45 * time.Second
	smartMaxRun     = 5 * time.Minute
)

// smartUnit limits each smartctl run. Only the two powers it needs, and nothing that could reach out.
var smartUnit = []string{"--wait", "--pipe", "--quiet", "--collect",
	"--description=ServerNest: read disk health (smartctl, read-only)",
	"-p", "CapabilityBoundingSet=CAP_SYS_RAWIO CAP_SYS_ADMIN",
	"-p", "NoNewPrivileges=yes", "-p", "PrivateNetwork=yes", "-p", "IPAddressDeny=any",
	"-p", "RestrictAddressFamilies=AF_UNIX", "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes",
	"-p", "PrivateTmp=yes", "-p", "ProtectKernelModules=yes", "-p", "ProtectKernelTunables=yes",
	"-p", "ProtectControlGroups=yes", "-p", "ProtectHostname=yes", "-p", "ProtectClock=yes",
	"-p", "RestrictNamespaces=yes", "-p", "RestrictRealtime=yes", "-p", "LockPersonality=yes",
	"-p", "SystemCallArchitectures=native", "-p", "MemoryMax=64M", "-p", "RuntimeMaxSec=60"}

var (
	// Device names smartctl's scan gives: /dev/sda, /dev/nvme0, /dev/bus/0 (MegaRAID), /dev/twa0 ...
	smartDevRe = regexp.MustCompile(`^/dev/[a-z][a-z0-9]{0,15}(/[a-z0-9]{1,15})?$`)
	// Device types: sat, nvme, scsi, megaraid,0, sat+megaraid,1 ...
	smartTypeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,19}([,+][a-z0-9_]{1,19}){0,3}$`)
	smartTextRe = regexp.MustCompile(`[^A-Za-z0-9 _.,:()/+-]`)
)

// DiskReport is what the file holds.
type DiskReport struct {
	At time.Time `json:"at"`
	// ok: disks were read; no_disks: smartctl sees no disk (normal on a virtual server);
	// not_installed: smartmontools is missing; too_old: smartctl before 7.0 (no JSON); error: the scan failed.
	State   string     `json:"state"`
	Version string     `json:"version,omitempty"`
	Disks   []DiskInfo `json:"disks"`
}

// DiskInfo is one disk. Pointers are left out when the disk doesn't report that value.
type DiskInfo struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Protocol string `json:"protocol,omitempty"` // ATA, NVMe or SCSI
	// ok: read now; asleep: left asleep, the values are from the last reading; no_smart: the disk
	// has no health data (virtual disks); error: smartctl could not read it.
	State         string   `json:"state"`
	Model         string   `json:"model,omitempty"`
	Serial        string   `json:"serial,omitempty"`
	Firmware      string   `json:"firmware,omitempty"`
	CapacityBytes int64    `json:"capacity_bytes,omitempty"`
	RPM           *int     `json:"rpm,omitempty"` // 0 for SSDs
	Passed        *bool    `json:"smart_passed,omitempty"`
	TempC         *int     `json:"temp_c,omitempty"`
	TempLimitC    *int     `json:"temp_limit_c,omitempty"` // the drive's own warning limit, when it reports one
	PowerOnHours  *int64   `json:"power_on_hours,omitempty"`
	WearPct       *int     `json:"wear_pct,omitempty"` // share of the rated writes used (SSD/NVMe)
	Reallocated   *int64   `json:"reallocated,omitempty"`
	Pending       *int64   `json:"pending,omitempty"`
	Uncorrectable *int64   `json:"uncorrectable,omitempty"`
	MediaErrors   *int64   `json:"media_errors,omitempty"`     // NVMe
	CriticalWarn  *int     `json:"critical_warning,omitempty"` // NVMe bit field
	SparePct      *int     `json:"spare_pct,omitempty"`        // NVMe
	SpareMinPct   *int     `json:"spare_min_pct,omitempty"`    // NVMe
	FailingNow    []string `json:"failing_now,omitempty"`      // SMART attributes past their limit now
	ReadAt        string   `json:"read_at,omitempty"`          // when the values were read (differs from "at" while asleep)
}

// DiskHealth runs smartctl now and then and writes DiskHealthFile.
type DiskHealth struct {
	Cmd  Exec // like SystemExecLarge: the full JSON output
	Root string
	Out  string
	GID  int
	Log  *slog.Logger
	Now  func() time.Time

	last    map[string]DiskInfo // the last good reading per disk, for disks that are asleep now
	lastRun time.Time
	state   string
}

// Run collects at start-up, then every 30 minutes, and soon after smartmontools gets installed.
func (d *DiskHealth) Run(ctx context.Context) {
	select { // let the socket folder be created first, and keep start-up quick
	case <-ctx.Done():
		return
	case <-time.After(45 * time.Second):
	}
	t := time.NewTicker(diskHealthCheck)
	defer t.Stop()
	for {
		if d.due() {
			if err := d.Write(ctx); err != nil && d.Log != nil {
				d.Log.Warn("disk health", "error", err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (d *DiskHealth) due() bool {
	if d.lastRun.IsZero() || d.Now().Sub(d.lastRun) >= diskHealthEvery {
		return true
	}
	return d.state == "not_installed" && d.installed()
}

func (d *DiskHealth) installed() bool {
	fi, err := os.Stat(d.Root + smartctlPath)
	return err == nil && fi.Mode().IsRegular()
}

// Write collects once and replaces the file.
func (d *DiskHealth) Write(ctx context.Context) error {
	r := d.Collect(ctx)
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeForAgent(d.Out, d.GID, b)
}

// Collect asks smartctl about every disk it finds.
func (d *DiskHealth) Collect(ctx context.Context) DiskReport {
	now := d.Now().UTC()
	d.lastRun = now
	r := DiskReport{At: now, Disks: []DiskInfo{}}
	defer func() { d.state = r.State }()
	if !d.installed() {
		r.State = "not_installed"
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, smartMaxRun)
	defer cancel()
	sctx, scancel := context.WithTimeout(ctx, smartPerDisk)
	out, _ := d.smartctl(sctx, "--scan-open", "-j") // the exit code is a bit field; the JSON says what happened
	scancel()
	devs, version, err := parseSmartScan([]byte(out))
	r.Version = version
	switch {
	case errors.Is(err, errSmartTooOld):
		r.State = "too_old"
		return r
	case err != nil:
		r.State = "error"
		return r
	case len(devs) == 0:
		r.State = "no_disks"
		return r
	}
	r.State = "ok"
	if d.last == nil {
		d.last = map[string]DiskInfo{}
	}
	for _, dev := range devs {
		if ctx.Err() != nil {
			break
		}
		args := []string{"-a", "-j", "-n", "standby", "-d", dev.Type}
		if dev.Protocol == "ATA" {
			args = append(args, "-l", "devstat") // SSD wear ("Percentage Used Endurance Indicator")
		}
		dctx, dcancel := context.WithTimeout(ctx, smartPerDisk)
		out, _ := d.smartctl(dctx, append(args, dev.Name)...)
		dcancel()
		info := parseSmartDisk([]byte(out), dev)
		key := dev.Name + "|" + dev.Type
		switch info.State {
		case "ok":
			info.ReadAt = now.Format(time.RFC3339)
			d.last[key] = info
		case "asleep":
			if prev, ok := d.last[key]; ok {
				prev.State = "asleep"
				info = prev
			}
		}
		r.Disks = append(r.Disks, info)
	}
	return r
}

// smartctl runs the fixed program in its limited unit. Arguments are fixed words or checked device names.
func (d *DiskHealth) smartctl(ctx context.Context, args ...string) (string, error) {
	cmd := append(append(append([]string{}, smartUnit...), "--", smartctlPath), args...)
	return d.Cmd(ctx, "systemd-run", cmd...)
}

type smartDev struct {
	Name, Type, Protocol string
}

var (
	errSmartTooOld = errors.New("smartctl is older than 7.0")
	errSmartNoJSON = errors.New("no JSON from smartctl")
)

type smartHead struct {
	Smartctl struct {
		Version    []int `json:"version"`
		ExitStatus int   `json:"exit_status"`
		Messages   []struct {
			String string `json:"string"`
		} `json:"messages"`
	} `json:"smartctl"`
}

func (h smartHead) version() string {
	if len(h.Smartctl.Version) < 2 {
		return ""
	}
	return strconv.Itoa(h.Smartctl.Version[0]) + "." + strconv.Itoa(h.Smartctl.Version[1])
}

// parseSmartScan reads "smartctl --scan-open -j". Only devices with a valid name and type are kept.
func parseSmartScan(b []byte) ([]smartDev, string, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		if bytes.Contains(b, []byte("smartctl 5.")) || bytes.Contains(b, []byte("smartctl 6.")) {
			return nil, "", errSmartTooOld
		}
		return nil, "", errSmartNoJSON
	}
	var v struct {
		smartHead
		Devices []struct {
			Name     string `json:"name"`
			Type     string `json:"type"`
			Protocol string `json:"protocol"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, "", errSmartNoJSON
	}
	var out []smartDev
	seen := map[string]bool{}
	for _, d := range v.Devices {
		if len(out) >= smartMaxDisks {
			break
		}
		if !smartDevRe.MatchString(d.Name) || !smartTypeRe.MatchString(d.Type) || strings.Contains(d.Name, "..") || seen[d.Name+"|"+d.Type] {
			continue
		}
		seen[d.Name+"|"+d.Type] = true
		p := d.Protocol
		if p != "ATA" && p != "NVMe" && p != "SCSI" {
			p = ""
		}
		out = append(out, smartDev{Name: d.Name, Type: d.Type, Protocol: p})
	}
	return out, v.version(), nil
}

type smartAttr struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	Value      int    `json:"value"`
	Thresh     int    `json:"thresh"`
	WhenFailed string `json:"when_failed"`
	Flags      struct {
		Prefailure bool `json:"prefailure"`
	} `json:"flags"`
	Raw struct {
		Value  int64  `json:"value"`
		String string `json:"string"`
	} `json:"raw"`
}

type smartDisk struct {
	smartHead
	Device struct {
		Protocol string `json:"protocol"`
	} `json:"device"`
	ModelName       string                `json:"model_name"`
	ModelFamily     string                `json:"model_family"`
	SerialNumber    string                `json:"serial_number"`
	FirmwareVersion string                `json:"firmware_version"`
	UserCapacity    struct{ Bytes int64 } `json:"user_capacity"`
	NVMeCapacity    int64                 `json:"nvme_total_capacity"`
	RotationRate    *int                  `json:"rotation_rate"`
	SmartSupport    json.RawMessage       `json:"smart_support"`
	SmartStatus     *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature struct {
		Current    *int `json:"current"`
		OpLimitMax *int `json:"op_limit_max"`
		DriveTrip  *int `json:"drive_trip"`
	} `json:"temperature"`
	PowerOnTime struct {
		Hours *int64 `json:"hours"`
	} `json:"power_on_time"`
	Attributes struct {
		Table []smartAttr `json:"table"`
	} `json:"ata_smart_attributes"`
	DevStat struct {
		Pages []struct {
			Number int `json:"number"`
			Table  []struct {
				Name  string `json:"name"`
				Value *int64 `json:"value"`
				Flags struct {
					Valid bool `json:"valid"`
				} `json:"flags"`
			} `json:"table"`
		} `json:"pages"`
	} `json:"ata_device_statistics"`
	NVMe *struct {
		CriticalWarning *int   `json:"critical_warning"`
		Temperature     *int   `json:"temperature"`
		AvailableSpare  *int   `json:"available_spare"`
		SpareThreshold  *int   `json:"available_spare_threshold"`
		PercentageUsed  *int   `json:"percentage_used"`
		MediaErrors     *int64 `json:"media_errors"`
		PowerOnHours    *int64 `json:"power_on_hours"`
	} `json:"nvme_smart_health_information_log"`
	NVMeTempLimit *struct {
		Warning *int `json:"warning"`
	} `json:"nvme_composite_temperature_threshold"`
	SCSIGrownDefects *int64 `json:"scsi_grown_defect_list"`
	SCSIWear         *int   `json:"scsi_percentage_used_endurance_indicator"`
}

// SSD attributes whose normalized value is the life left in percent (vendors name them differently).
var lifeLeftAttrs = map[string]bool{"Wear_Leveling_Count": true, "Media_Wearout_Indicator": true, "SSD_Life_Left": true,
	"Percent_Lifetime_Remain": true, "Remaining_Lifetime_Perc": true, "Percent_Life_Remaining": true}

// parseSmartDisk reads "smartctl -a -j" for one disk. It never fails: odd output gives state "error".
func parseSmartDisk(b []byte, dev smartDev) DiskInfo {
	info := DiskInfo{Name: dev.Name, Type: dev.Type, Protocol: dev.Protocol, State: "error"}
	var v smartDisk
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &v) != nil {
		return info
	}
	if v.Smartctl.ExitStatus&2 != 0 { // the device could not be opened, or it is asleep and was left alone
		for _, m := range v.Smartctl.Messages {
			if strings.Contains(m.String, "STANDBY") || strings.Contains(m.String, "SLEEP") || strings.Contains(m.String, "IDLE") {
				info.State = "asleep"
			}
		}
		return info
	}
	if v.Smartctl.ExitStatus&1 != 0 {
		return info
	}
	if p := v.Device.Protocol; p == "ATA" || p == "NVMe" || p == "SCSI" {
		info.Protocol = p
	}
	model := v.ModelName
	if model == "" {
		model = v.ModelFamily
	}
	info.Model = smartText(model, 64)
	info.Serial = smartText(v.SerialNumber, 40)
	info.Firmware = smartText(v.FirmwareVersion, 24)
	info.CapacityBytes = max(0, v.UserCapacity.Bytes, v.NVMeCapacity)
	if v.RotationRate != nil && *v.RotationRate >= 0 && *v.RotationRate < 100000 {
		info.RPM = v.RotationRate
	}
	if smartUnsupported(v.SmartSupport) {
		info.State = "no_smart"
		return info
	}
	info.State = "ok"
	if v.SmartStatus != nil {
		info.Passed = v.SmartStatus.Passed
	}
	info.TempC = smartInt(v.Temperature.Current, -40, 200)
	info.PowerOnHours = smartInt64(v.PowerOnTime.Hours, 0, 1<<31)
	if t := smartInt(v.Temperature.OpLimitMax, 30, 150); t != nil {
		info.TempLimitC = t
	} else if t := smartInt(v.Temperature.DriveTrip, 30, 150); t != nil {
		info.TempLimitC = t
	}

	ssd := v.RotationRate != nil && *v.RotationRate == 0
	for _, a := range v.Attributes.Table {
		count := smartCount(a)
		switch a.ID {
		case 5:
			info.Reallocated = count
		case 197:
			info.Pending = count
		case 198:
			info.Uncorrectable = count
		}
		if ssd && info.WearPct == nil && lifeLeftAttrs[a.Name] && a.Value >= 0 && a.Value <= 100 {
			used := 100 - a.Value
			info.WearPct = &used
		}
		if a.WhenFailed == "now" && a.Flags.Prefailure && len(info.FailingNow) < 8 {
			info.FailingNow = append(info.FailingNow, smartText(a.Name, 40))
		}
	}
	for _, p := range v.DevStat.Pages {
		for _, s := range p.Table {
			if p.Number == 7 && s.Name == "Percentage Used Endurance Indicator" && s.Flags.Valid && s.Value != nil && *s.Value >= 0 && *s.Value <= 255 {
				w := int(*s.Value)
				info.WearPct = &w
			}
		}
	}
	if n := v.NVMe; n != nil {
		info.CriticalWarn = smartInt(n.CriticalWarning, 0, 255)
		if info.TempC == nil {
			info.TempC = smartInt(n.Temperature, -40, 200)
		}
		info.SparePct = smartInt(n.AvailableSpare, 0, 255)
		info.SpareMinPct = smartInt(n.SpareThreshold, 0, 255)
		info.WearPct = smartInt(n.PercentageUsed, 0, 255) // may pass 100 when a drive outlives its rating
		info.MediaErrors = smartInt64(n.MediaErrors, 0, 1<<53)
		if info.PowerOnHours == nil {
			info.PowerOnHours = smartInt64(n.PowerOnHours, 0, 1<<31)
		}
	}
	if t := v.NVMeTempLimit; t != nil && info.TempLimitC == nil {
		info.TempLimitC = smartInt(t.Warning, 30, 150)
	}
	if v.SCSIGrownDefects != nil {
		info.Reallocated = smartInt64(v.SCSIGrownDefects, 0, 1<<40)
	}
	if v.SCSIWear != nil {
		info.WearPct = smartInt(v.SCSIWear, 0, 255)
	}
	return info
}

// smartUnsupported is true when the disk says it has no SMART, or has it switched off.
// Older smartctl versions wrote a bool here, newer ones an object.
func smartUnsupported(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return !b
	}
	var o struct {
		Available *bool `json:"available"`
		Enabled   *bool `json:"enabled"`
	}
	if json.Unmarshal(raw, &o) != nil {
		return false
	}
	return (o.Available != nil && !*o.Available) || (o.Enabled != nil && !*o.Enabled)
}

// smartCount reads a counter from the raw value. Some drives pack extra data into the high bytes;
// then the first number of the text form is the count.
func smartCount(a smartAttr) *int64 {
	if a.Raw.Value >= 0 && a.Raw.Value < 1<<32 {
		v := a.Raw.Value
		return &v
	}
	f := strings.Fields(a.Raw.String)
	if len(f) == 0 {
		return nil
	}
	n, err := strconv.ParseInt(f[0], 10, 64)
	if err != nil || n < 0 || n >= 1<<32 {
		return nil
	}
	return &n
}

func smartInt(v *int, lo, hi int) *int {
	if v == nil || *v < lo || *v > hi {
		return nil
	}
	n := *v
	return &n
}

func smartInt64(v *int64, lo, hi int64) *int64 {
	if v == nil || *v < lo || *v > hi {
		return nil
	}
	n := *v
	return &n
}

// smartText keeps short plain text from a disk (model, serial, firmware).
func smartText(s string, n int) string {
	s = strings.TrimSpace(smartTextRe.ReplaceAllString(s, ""))
	if len(s) > n {
		s = strings.TrimSpace(s[:n])
	}
	return s
}

// writeForAgent replaces a file the agent's group may read (root:agent 0640).
func writeForAgent(out string, gid int, b []byte) error {
	tmp := out + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(tmp, 0, gid); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, out)
}

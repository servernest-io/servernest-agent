// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"servernest.io/agent/internal/ops"
)

// ImunifyAV / Imunify360 status and on-demand malware scanning (servernest.io#590).
// All CLI invocations use fixed binary paths and --json arguments with no shell execution.

const (
	imunify360Bin       = "/usr/bin/imunify360-agent"
	imunifyAVBin        = "/usr/bin/imunify-antivirus"
	imunify360Svc       = "imunify360"
	imunifyAVSvc        = "imunify-antivirus"
	imunifyMaxMalicious = 50
	imunifyMaxPathLen   = 256
)

var imunifySegRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type imunifyDetect struct {
	installed bool
	bin       string
	name      string
	service   string
	edition   string
}

func (e *AppEnv) imunifyDetect() imunifyDetect {
	if _, err := os.Stat(e.path(imunify360Bin)); err == nil {
		return imunifyDetect{
			installed: true,
			bin:       imunify360Bin,
			name:      "imunify360-agent",
			service:   imunify360Svc,
			edition:   "imunify360",
		}
	}
	if _, err := os.Stat(e.path(imunifyAVBin)); err == nil {
		return imunifyDetect{
			installed: true,
			bin:       imunifyAVBin,
			name:      "imunify-antivirus",
			service:   imunifyAVSvc,
			edition:   "imunifyav",
		}
	}
	return imunifyDetect{edition: "none"}
}

type imunifyScanSummary struct {
	ScanID         string `json:"scan_id,omitempty"`
	Status         string `json:"status,omitempty"`
	Path           string `json:"path,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	CompletedAt    string `json:"completed_at,omitempty"`
	TotalFiles     int    `json:"total_files"`
	MaliciousCount int    `json:"malicious_count"`
	Running        bool   `json:"running"`
}

type imunifyMaliciousFile struct {
	Path      string `json:"path"`
	Signature string `json:"signature,omitempty"`
	Status    string `json:"status,omitempty"`
	ScanID    string `json:"scan_id,omitempty"`
}

type imunifyStatusResult struct {
	Installed      bool                   `json:"installed"`
	Edition        string                 `json:"edition"`
	Binary         string                 `json:"binary,omitempty"`
	Service        string                 `json:"service,omitempty"`
	ServiceActive  bool                   `json:"service_active"`
	ServiceStatus  string                 `json:"service_status,omitempty"`
	Licensed       bool                   `json:"licensed"`
	LicenseType    string                 `json:"license_type,omitempty"`
	LicenseExpires string                 `json:"license_expires_at,omitempty"`
	LastScan       *imunifyScanSummary    `json:"last_scan,omitempty"`
	MaliciousTotal int                    `json:"malicious_total"`
	MaliciousFiles []imunifyMaliciousFile `json:"malicious_files"`
	Truncated      bool                   `json:"truncated,omitempty"`
	Warnings       []string               `json:"warnings,omitempty"`
}

// validateImunifyScanPath accepts only canonical paths under /srv/apps/<name> or /var/www.
// Keep in sync with validImunifyScanPath in services/signer/internal/signer/payload.go.
func validateImunifyScanPath(p string) error {
	if p == "" || len(p) > imunifyMaxPathLen || !strings.HasPrefix(p, "/") || filepath.Clean(p) != p {
		return errors.New("that scan path is not allowed")
	}
	if p == "/var/www" {
		return nil
	}
	if rest, ok := strings.CutPrefix(p, "/var/www/"); ok {
		return validateImunifySegments(rest)
	}
	if rest, ok := strings.CutPrefix(p, "/srv/apps/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) == 0 || !appNameRe.MatchString(parts[0]) {
			return errors.New("that scan path is not allowed")
		}
		for _, seg := range parts[1:] {
			if !imunifySegRe.MatchString(seg) {
				return errors.New("that scan path is not allowed")
			}
		}
		return nil
	}
	return errors.New("scan path must be under /srv/apps/<name> or /var/www")
}

func validateImunifySegments(rest string) error {
	if rest == "" {
		return errors.New("that scan path is not allowed")
	}
	for _, seg := range strings.Split(rest, "/") {
		if !imunifySegRe.MatchString(seg) {
			return errors.New("that scan path is not allowed")
		}
	}
	return nil
}

func imunifyRunJSON(ctx context.Context, run Exec, bin string, args ...string) (string, error) {
	if run == nil {
		run = SystemExec
	}
	return run(ctx, bin, args...)
}

func imunifyTimestamp(raw any) string {
	switch v := raw.(type) {
	case float64:
		if v <= 0 {
			return ""
		}
		return time.Unix(int64(v), 0).UTC().Format(time.RFC3339)
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return ""
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			return time.Unix(n, 0).UTC().Format(time.RFC3339)
		}
		return clamEscape(s)
	default:
		return ""
	}
}

func imunifyEditionFromLicense(licType, fallback string) string {
	l := strings.ToLower(strings.TrimSpace(licType))
	switch {
	case strings.Contains(l, "360"):
		return "imunify360"
	case strings.Contains(l, "av+") || strings.Contains(l, "plus"):
		return "imunifyav+"
	case strings.Contains(l, "av") || strings.Contains(l, "free"):
		return "imunifyav"
	default:
		return fallback
	}
}

func parseImunifyRstatus(raw string, res *imunifyStatusResult) error {
	var top map[string]any
	if err := json.Unmarshal([]byte(raw), &top); err != nil {
		return err
	}
	obj := top
	if items, ok := top["items"].(map[string]any); ok {
		obj = items
	}
	if st, ok := obj["status"].(bool); ok {
		res.Licensed = st
	} else if st, ok := obj["status"].(string); ok {
		l := strings.ToLower(strings.TrimSpace(st))
		res.Licensed = l == "ok" || l == "active" || l == "valid" || l == "true"
	}
	if lt, ok := obj["license_type"].(string); ok && strings.TrimSpace(lt) != "" {
		res.LicenseType = clamEscape(strings.TrimSpace(lt))
	} else if lt, ok := obj["license"].(string); ok && strings.TrimSpace(lt) != "" {
		res.LicenseType = clamEscape(strings.TrimSpace(lt))
	}
	if res.LicenseType != "" {
		res.Edition = imunifyEditionFromLicense(res.LicenseType, res.Edition)
	}
	if exp := imunifyTimestamp(obj["expiration"]); exp != "" {
		res.LicenseExpires = exp
	}
	return nil
}

func parseImunifyScanList(raw string) (*imunifyScanSummary, error) {
	var payload struct {
		Items []struct {
			ScanID         string `json:"scan_id"`
			ID             string `json:"id"`
			Status         string `json:"status"`
			Path           string `json:"path"`
			Started        any    `json:"started"`
			Completed      any    `json:"completed"`
			TotalFiles     int    `json:"total_files"`
			TotalMalicious int    `json:"total_malicious"`
			MaliciousCount int    `json:"malicious_count"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, err
	}
	if len(payload.Items) == 0 {
		return nil, nil
	}
	it := payload.Items[0]
	id := it.ScanID
	if id == "" {
		id = it.ID
	}
	mal := it.TotalMalicious
	if mal == 0 {
		mal = it.MaliciousCount
	}
	st := strings.ToLower(strings.TrimSpace(it.Status))
	return &imunifyScanSummary{
		ScanID:         clamEscape(id),
		Status:         clamEscape(st),
		Path:           clamEscape(it.Path),
		StartedAt:      imunifyTimestamp(it.Started),
		CompletedAt:    imunifyTimestamp(it.Completed),
		TotalFiles:     it.TotalFiles,
		MaliciousCount: mal,
		Running:        st == "running" || st == "in_progress" || st == "queued" || st == "started",
	}, nil
}

func parseImunifyMaliciousList(raw string) ([]imunifyMaliciousFile, int, bool, error) {
	var payload struct {
		Items []struct {
			File          string `json:"file"`
			Path          string `json:"path"`
			MaliciousType string `json:"malicious_type"`
			Signature     string `json:"signature"`
			Status        string `json:"status"`
			ScanID        string `json:"scan_id"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		return nil, 0, false, err
	}
	total := len(payload.Items)
	truncated := total > imunifyMaxMalicious
	limit := total
	if limit > imunifyMaxMalicious {
		limit = imunifyMaxMalicious
	}
	out := make([]imunifyMaliciousFile, 0, limit)
	for _, it := range payload.Items[:limit] {
		p := it.File
		if p == "" {
			p = it.Path
		}
		sig := it.MaliciousType
		if sig == "" {
			sig = it.Signature
		}
		out = append(out, imunifyMaliciousFile{
			Path:      clamEscape(p),
			Signature: clamEscape(sig),
			Status:    clamEscape(it.Status),
			ScanID:    clamEscape(it.ScanID),
		})
	}
	return out, total, truncated, nil
}

func (e *AppEnv) imunifyStatus(ctx context.Context, op *ops.Operation) (any, error) {
	if err := emptyPayload(op); err != nil {
		return nil, err
	}
	det := e.imunifyDetect()
	res := imunifyStatusResult{
		Installed:      det.installed,
		Edition:        det.edition,
		Binary:         det.name,
		Service:        det.service,
		MaliciousFiles: []imunifyMaliciousFile{},
	}
	if !det.installed {
		return res, nil
	}

	svcOut, svcErr := imunifyRunJSON(ctx, e.Run, "systemctl", "is-active", det.service)
	svcState := strings.TrimSpace(svcOut)
	if svcState == "" && svcErr != nil {
		svcState = "inactive"
	}
	res.ServiceStatus = clamEscape(svcState)
	res.ServiceActive = svcState == "active"

	if out, err := imunifyRunJSON(ctx, e.Run, det.bin, "rstatus", "--json"); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("rstatus failed: %s", lastLine(out, err)))
	} else if err := parseImunifyRstatus(out, &res); err != nil {
		res.Warnings = append(res.Warnings, "rstatus returned invalid JSON")
	}

	if out, err := imunifyRunJSON(ctx, e.Run, det.bin, "malware", "scan", "list", "--json"); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("scan list failed: %s", lastLine(out, err)))
	} else if scan, err := parseImunifyScanList(out); err != nil {
		res.Warnings = append(res.Warnings, "scan list returned invalid JSON")
	} else {
		res.LastScan = scan
	}

	if out, err := imunifyRunJSON(ctx, e.Run, det.bin, "malware", "malicious", "list", "--json"); err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("malicious list failed: %s", lastLine(out, err)))
	} else if files, total, truncated, err := parseImunifyMaliciousList(out); err != nil {
		res.Warnings = append(res.Warnings, "malicious list returned invalid JSON")
	} else {
		res.MaliciousFiles = files
		res.MaliciousTotal = total
		res.Truncated = truncated
	}

	return res, nil
}

func (e *AppEnv) imunifyCheckTargetDir(p string) error {
	hostPath := e.path(p)
	fi, err := os.Lstat(hostPath)
	if err != nil {
		return fmt.Errorf("scan path does not exist: %s", p)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("scan path must be a real directory")
	}
	resolved, err := filepath.EvalSymlinks(hostPath)
	if err != nil {
		return errors.New("could not resolve scan path")
	}
	rootPrefix := e.path("/srv/apps")
	wwwPrefix := e.path("/var/www")
	if resolved != wwwPrefix && !strings.HasPrefix(resolved, wwwPrefix+string(filepath.Separator)) &&
		!strings.HasPrefix(resolved, rootPrefix+string(filepath.Separator)) {
		return errors.New("scan path resolves outside allowed roots")
	}
	return nil
}

func (e *AppEnv) imunifyScan(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Path string `json:"path"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if err := validateImunifyScanPath(p.Path); err != nil {
		return nil, err
	}
	det := e.imunifyDetect()
	if !det.installed {
		return nil, errors.New("Imunify is not installed on this server")
	}
	if err := e.imunifyCheckTargetDir(p.Path); err != nil {
		return nil, err
	}

	out, err := imunifyRunJSON(ctx, e.Run, det.bin, "malware", "on-demand", "start", "--path", p.Path, "--json")
	if err != nil {
		return nil, fmt.Errorf("could not start Imunify scan: %s", lastLine(out, err))
	}

	var scanID, scanStatus string
	var top map[string]any
	if json.Unmarshal([]byte(out), &top) == nil {
		obj := top
		if items, ok := top["items"].(map[string]any); ok {
			obj = items
		}
		if id, ok := obj["scan_id"].(string); ok {
			scanID = clamEscape(id)
		}
		if st, ok := obj["status"].(string); ok {
			scanStatus = clamEscape(st)
		}
	}
	if scanStatus == "" {
		scanStatus = "started"
	}

	return map[string]any{
		"started": true,
		"binary":  det.name,
		"edition": det.edition,
		"path":    p.Path,
		"scan_id": scanID,
		"status":  scanStatus,
	}, nil
}

// ImunifyActions returns the ImunifyAV / Imunify360 handlers.
func ImunifyActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"imunify.status": e.imunifyStatus,
		"imunify.scan":   e.imunifyScan,
	}
}

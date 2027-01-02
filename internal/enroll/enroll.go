// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package enroll exchanges a one-time install code for this server's certificate.
//
// The private key is created locally (identity.Init) and never sent anywhere:
// only the CSR and the install code go to the API, over verified HTTPS.
package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"servernest.io/agent/internal/identity"
	"servernest.io/agent/internal/ops"
)

var tokenRe = regexp.MustCompile(`^snet_[A-Za-z0-9_-]{20,100}$`)

// nameRe matches a server name as the dashboard asks for it (the API checks it again).
var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// hostname is os.Hostname; tests replace it.
var hostname = os.Hostname

// Options change how a server enrolls.
type Options struct {
	// Force replaces an existing certificate.
	Force bool
	// Name is the server name to ask for. Only fleet install codes use it; empty means
	// the API names the server after this machine's hostname.
	Name string
}

// Result describes a successful enrollment.
type Result struct {
	ServerID   string
	GatewayURL string
	// WaitingForApproval is true when a fleet install code added the server and someone
	// has to approve it in the dashboard before it runs any actions.
	WaitingForApproval bool
}

type response struct {
	ServerID      string `json:"server_id"`
	Certificate   string `json:"certificate"`
	CACertificate string `json:"ca_certificate"`
	GatewayURL    string `json:"gateway_url"`
	OpsPublicKey  string `json:"operation_public_key"`
	Waiting       bool   `json:"waiting_for_approval"`
}

type apiError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// ReadToken reads the install code from r (first line), without echoing it anywhere.
func ReadToken(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 512))
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
	if !tokenRe.MatchString(tok) {
		return "", errors.New("that does not look like an install code (it starts with snet_)")
	}
	return tok, nil
}

// ValidName reports whether name can be asked for as a server name.
func ValidName(name string) bool {
	return nameRe.MatchString(name)
}

// Run enrolls the server. It refuses to replace an existing certificate unless force is set.
func Run(ctx context.Context, client *http.Client, apiURL, stateDir, token string, force bool) (*Result, error) {
	return RunWith(ctx, client, apiURL, stateDir, token, Options{Force: force})
}

// RunWith enrolls the server with the given options. The hostname is sent too, so a fleet
// install code can name the new server after this machine.
func RunWith(ctx context.Context, client *http.Client, apiURL, stateDir, token string, opts Options) (*Result, error) {
	if opts.Name != "" && !ValidName(opts.Name) {
		return nil, errors.New("the server name can only have lowercase letters, numbers and dashes (for example web-1)")
	}
	crtPath := filepath.Join(stateDir, identity.CrtFile)
	if _, err := os.Stat(crtPath); err == nil && !opts.Force {
		return nil, errors.New("this server is already enrolled (use -force to enroll again)")
	}
	csrPath, err := identity.Init(stateDir)
	if err != nil {
		return nil, fmt.Errorf("create key: %w", err)
	}
	csr, err := os.ReadFile(csrPath)
	if err != nil {
		return nil, err
	}

	in := map[string]string{"token": token, "csr": string(csr)}
	if h, err := hostname(); err == nil && h != "" && len(h) <= 253 {
		in["hostname"] = h
	}
	if opts.Name != "" {
		in["name"] = opts.Name
	}
	body, _ := json.Marshal(in)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiURL, "/")+"/api/v1/agent/enroll", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("content-type", "application/json")
	req.Header.Set("accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach ServerNest: %w", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusCreated {
		var e apiError
		if json.Unmarshal(data, &e) == nil && e.Error.Message != "" {
			return nil, errors.New(e.Error.Message)
		}
		return nil, fmt.Errorf("enrollment failed (HTTP %d)", res.StatusCode)
	}
	var r response
	if err := json.Unmarshal(data, &r); err != nil || r.Certificate == "" || r.CACertificate == "" {
		return nil, errors.New("unexpected response from ServerNest")
	}
	if _, err := ops.ParsePublicKey(r.OpsPublicKey); err != nil {
		return nil, errors.New("unexpected response from ServerNest (no operation key)")
	}

	// Write certificate files, then check they match our key before keeping them.
	if err := writeAtomic(filepath.Join(stateDir, identity.CAFile), []byte(r.CACertificate)); err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(stateDir, ops.PublicKeyFile), []byte(r.OpsPublicKey+"\n")); err != nil {
		return nil, err
	}
	if err := writeAtomic(crtPath, []byte(r.Certificate)); err != nil {
		return nil, err
	}
	id, err := identity.Load(stateDir)
	if err != nil {
		os.Remove(crtPath)
		return nil, fmt.Errorf("received certificate is not usable: %w", err)
	}
	if id.ServerID != r.ServerID {
		os.Remove(crtPath)
		return nil, errors.New("received certificate is for a different server")
	}
	return &Result{ServerID: id.ServerID, GatewayURL: r.GatewayURL, WaitingForApproval: r.Waiting}, nil
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

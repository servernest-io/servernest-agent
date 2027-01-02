// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package helper

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
	"servernest.io/agent/internal/ops"
)

// An app can use a database hosted elsewhere. The password arrives sealed to this
// server's key, so only this server can open it, and is written only to a
// private file in the app's folder.

var (
	extDBHostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9a-fA-F:]{2,39}$`)
	extDBNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	extDBUserRe = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)
	extDBConn   = map[string]string{"mysql": "mysql", "mariadb": "mysql", "postgresql": "pgsql"}
)

const extDBDialTimeout = 5 * time.Second

func extDBFile(app string) string {
	return filepath.Join(appsDir, app, ".servernest", "external-database.env")
}

// extDBBlockedIP refuses this server itself, link-local, cloud metadata and reserved addresses.
// A database on a private network is fine. Same rule as every other outbound target (egress.go).
func extDBBlockedIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	return !ok || egressCheck(a, true) != nil
}

// envQuote writes a value so .env readers take it literally.
func envQuote(v string) string {
	if !strings.Contains(v, "'") {
		return "'" + v + "'"
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(v) + `"`
}

func ExternalDBActions(e *AppEnv) map[string]ops.Handler {
	return map[string]ops.Handler{
		"app.extdb.key":    e.extDBKey,
		"app.extdb.set":    e.extDBSet,
		"app.extdb.remove": e.extDBRemove,
	}
}

func (e *AppEnv) extDBApp(name string) (appRecord, error) {
	if !appNameRe.MatchString(name) {
		return appRecord{}, errors.New("unknown app")
	}
	return e.readApp(name)
}

func (e *AppEnv) extDBKey(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if _, err := e.extDBApp(p.Name); err != nil {
		return nil, err
	}
	pub, _, err := e.boxKey()
	if err != nil {
		return nil, err
	}
	return map[string]any{"public_key": base64.StdEncoding.EncodeToString(pub[:])}, nil
}

func (e *AppEnv) extDBSet(ctx context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name     string `json:"name"`
		Engine   string `json:"engine"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		Database string `json:"database"`
		Username string `json:"username"`
		TLS      bool   `json:"tls"`
		Sealed   string `json:"sealed_secret"`
		// AllowPrivate: the customer's "on a private network" box (servernest.io#524).
		// Defaults to false (fail closed) when omitted (servernest.io#663 F5).
		AllowPrivate *bool `json:"allow_private"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	rec, err := e.extDBApp(p.Name)
	if err != nil {
		return nil, err
	}
	conn, ok := extDBConn[p.Engine]
	if !ok || !extDBHostRe.MatchString(p.Host) || p.Port < 1 || p.Port > 65535 || !extDBNameRe.MatchString(p.Database) || !extDBUserRe.MatchString(p.Username) {
		return nil, errors.New("the connection details are not valid")
	}
	// One lookup, every address checked; the reachability test below connects to that address only
	// (servernest.io#281). A name that can't be looked up now is still saved, as before.
	addr, lookupErr := e.egressResolve(ctx, p.Host, p.AllowPrivate != nil && *p.AllowPrivate)
	switch {
	case errors.Is(lookupErr, errEgressPrivate):
		return nil, egressMessage(p.Host, "database", lookupErr)
	case lookupErr != nil && !errors.Is(lookupErr, errEgressLookup):
		return nil, errors.New("this address points at the server itself or a reserved network, so it can't be used")
	}
	sealed, err := base64.StdEncoding.DecodeString(p.Sealed)
	if err != nil || len(sealed) > 1024 {
		return nil, errors.New("invalid sealed secret")
	}
	pub, priv, err := e.boxKey()
	if err != nil {
		return nil, err
	}
	secret, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok || len(secret) < 1 || len(secret) > 256 || bytes.ContainsAny(secret, "\r\n\x00") {
		return nil, errors.New("the password could not be opened on this server")
	}
	content := "# Managed by ServerNest. Keep this file private.\n" +
		"DB_CONNECTION=" + conn + "\nDB_HOST=" + p.Host + "\nDB_PORT=" + strconv.Itoa(p.Port) +
		"\nDB_DATABASE=" + p.Database + "\nDB_USERNAME=" + p.Username + "\nDB_PASSWORD=" + envQuote(string(secret)) +
		"\nDB_TLS=" + strconv.FormatBool(p.TLS) + "\n"
	if err := e.writeAppPrivate(rec, extDBFile(p.Name), content); err != nil {
		return nil, err
	}
	reachable := false
	if lookupErr == nil && e.Dial != nil {
		dctx, cancel := context.WithTimeout(ctx, extDBDialTimeout)
		c, derr := e.Dial(dctx, "tcp", netip.AddrPortFrom(addr, uint16(p.Port)).String()) // #nosec G115 -- port checked 1..65535 above
		cancel()
		if derr == nil {
			_ = c.Close()
			reachable = true
		}
	}
	return map[string]any{"name": p.Name, "reachable": reachable, "credentials_file": extDBFile(p.Name)}, nil
}

func (e *AppEnv) extDBRemove(_ context.Context, op *ops.Operation) (any, error) {
	var p struct {
		Name string `json:"name"`
	}
	if err := strictPayload(op, &p); err != nil {
		return nil, err
	}
	if _, err := e.extDBApp(p.Name); err != nil {
		return nil, err
	}
	if err := e.removeAppPrivate(p.Name, extDBFile(p.Name)); err != nil { // servernest.io#516, #520
		return nil, err
	}
	return map[string]any{"name": p.Name}, nil
}

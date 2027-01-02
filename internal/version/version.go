// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

// Package version holds build information, set at link time:
//
//	go build -ldflags "-X servernest.io/agent/internal/version.Version=0.1.0 -X servernest.io/agent/internal/version.Commit=abc123"
package version

import (
	"fmt"
	"runtime"
)

var (
	Version = "0.0.0-dev"
	Commit  = "unknown"
)

// ProtocolVersion is the agent message-envelope version (AGENT_SPECIFICATION §5).
const ProtocolVersion = "1"

func String() string {
	return fmt.Sprintf("servernest-agent %s (commit %s, protocol %s, %s/%s, %s)",
		Version, Commit, ProtocolVersion, runtime.GOOS, runtime.GOARCH, runtime.Version())
}

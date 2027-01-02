// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The ServerNest authors

package ops

import (
	"context"
	"time"
)

// Handler runs one operation type and returns structured output.
type Handler func(ctx context.Context, op *Operation) (any, error)

// Handlers returns the operation types this agent version supports.
// Read-only only for now; every new type needs a schema, tests and a security review.
func Handlers(certExpiry time.Time) map[string]Handler {
	return map[string]Handler{
		"system.health.check": func(ctx context.Context, _ *Operation) (any, error) {
			return HealthCheck(ctx, SystemDeps(certExpiry)), nil
		},
	}
}

// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package wgengine

import (
	"fmt"
	"log/slog"
	"runtime"
)

// NewUserspace is not available on this system yet: on macOS the interface and firewall go
// through the privileged helper (stage T5).
func NewUserspace(*slog.Logger) (Engine, error) {
	return nil, fmt.Errorf("%w (%s: planned for stage T5)", ErrUnsupported, runtime.GOOS)
}

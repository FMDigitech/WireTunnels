// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package netcfg

import "log/slog"

// NewNftables is Linux only; macOS gets pf through the helper in stage T5.
func NewNftables(*slog.Logger) (Firewall, error) { return nil, ErrUnsupported }

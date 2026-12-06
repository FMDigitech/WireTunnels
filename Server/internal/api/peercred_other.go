// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix && !linux && !darwin

package api

import "net"

func peerUID(net.Conn) (int, bool) { return 0, false }

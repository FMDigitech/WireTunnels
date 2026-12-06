// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package api

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerUID returns the user id of the process on the other side of a Unix socket.
func peerUID(c net.Conn) (int, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var uid int
	var got bool
	raw.Control(func(fd uintptr) {
		if cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			uid, got = int(cred.Uid), true
		}
	})
	return uid, got
}

// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package wgengine

import (
	"encoding/binary"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

// Docker Desktop hands containers TCP packets, forwarded from the Mac's network, with a wrong
// checksum. wtd would encrypt them as they are and every device would drop them: "internet" and
// "home network" through a server on a Mac would carry no TCP. There only, wtd computes the TCP
// checksum again before encrypting. Anywhere else a wrong checksum is a corrupted packet and
// must stay one (Prove-wtd/mac-locale in the private repository).

// brokenTCPChecksums says whether the kernel with this release string is Docker Desktop's.
func brokenTCPChecksums(release string) bool { return strings.Contains(release, "linuxkit") }

type checksumTUN struct{ tun.Device }

func (t checksumTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		fillTCPChecksum(bufs[i][offset : offset+sizes[i]])
	}
	return n, err
}

// fillTCPChecksum rewrites the checksum of an unfragmented IPv4 TCP packet; anything else is
// left as it is.
func fillTCPChecksum(p []byte) {
	if len(p) < 20 || p[0]>>4 != 4 || p[9] != 6 || binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 {
		return
	}
	header, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:4]))
	if header < 20 || total > len(p) || total < header+20 {
		return
	}
	segment := p[header:total]
	segment[16], segment[17] = 0, 0
	sum := uint32(6) + uint32(len(segment))
	add := func(b []byte) {
		for ; len(b) >= 2; b = b[2:] {
			sum += uint32(binary.BigEndian.Uint16(b))
		}
		if len(b) == 1 {
			sum += uint32(b[0]) << 8
		}
	}
	add(p[12:20]) // source and destination address
	add(segment)
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(segment[16:18], ^uint16(sum))
}

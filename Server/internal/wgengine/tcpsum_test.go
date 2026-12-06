// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package wgengine

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// packet builds an IPv4 packet carrying payload, with a deliberately wrong TCP checksum.
func packet(protocol byte, payload int, options int) []byte {
	header := 20 + options
	p := make([]byte, header+20+payload)
	p[0] = 0x40 | byte(header/4)
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, protocol
	copy(p[12:16], []byte{10, 66, 0, 1})
	copy(p[16:20], []byte{10, 66, 0, 2})
	tcp := p[header:]
	binary.BigEndian.PutUint16(tcp[0:2], 443)
	binary.BigEndian.PutUint16(tcp[2:4], 50000)
	tcp[12] = 5 << 4
	binary.BigEndian.PutUint16(tcp[16:18], 0xf75a)
	for i := range tcp[20:] {
		tcp[20+i] = byte(i*7 + 3)
	}
	return p
}

// valid checks the way a receiver does: pseudo-header and segment add up to all ones.
func valid(p []byte) bool {
	header, total := int(p[0]&0x0f)*4, int(binary.BigEndian.Uint16(p[2:4]))
	segment := p[header:total]
	data := append(append([]byte{}, p[12:20]...), 0, 6, byte(len(segment)>>8), byte(len(segment)))
	data = append(data, segment...)
	if len(data)%2 == 1 {
		data = append(data, 0)
	}
	var sum uint32
	for i := 0; i < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return sum == 0xffff
}

func TestFillTCPChecksum(t *testing.T) {
	for _, c := range []struct{ payload, options int }{{0, 0}, {1, 0}, {1380, 0}, {37, 8}} {
		p := packet(6, c.payload, c.options)
		if valid(p) {
			t.Fatalf("%+v: the test packet must start wrong", c)
		}
		fillTCPChecksum(p)
		if !valid(p) {
			t.Errorf("%+v: checksum still wrong", c)
		}
	}
	// Bytes after the IP total length are padding, not part of the segment.
	p := append(packet(6, 10, 0), 0xaa, 0xbb)
	fillTCPChecksum(p)
	if !valid(p) {
		t.Error("padded packet: checksum wrong")
	}
}

func TestFillTCPChecksumLeavesTheRest(t *testing.T) {
	udp := packet(17, 40, 0)
	fragment := packet(6, 40, 0)
	binary.BigEndian.PutUint16(fragment[6:8], 0x2000)
	ipv6 := packet(6, 40, 0)
	ipv6[0] = 0x60
	truncated := packet(6, 40, 0)[:30]
	noSegment := packet(6, 40, 0)
	binary.BigEndian.PutUint16(noSegment[2:4], 28)
	for name, p := range map[string][]byte{"udp": udp, "fragment": fragment, "ipv6": ipv6,
		"truncated": truncated, "short segment": noSegment, "empty": {}} {
		before := bytes.Clone(p)
		fillTCPChecksum(p)
		if !bytes.Equal(before, p) {
			t.Errorf("%s: changed", name)
		}
	}
}

func TestBrokenTCPChecksums(t *testing.T) {
	if !brokenTCPChecksums("7.0.14-linuxkit\n") {
		t.Error("Docker Desktop's kernel must be recognised")
	}
	for _, release := range []string{"5.14.0-570.49.1.el9_6.x86_64", "6.8.0-45-generic", ""} {
		if brokenTCPChecksums(release) {
			t.Errorf("%q must keep its checksums", release)
		}
	}
}

func BenchmarkFillTCPChecksum(b *testing.B) {
	p := packet(6, 1380, 0)
	b.SetBytes(int64(len(p)))
	for b.Loop() {
		fillTCPChecksum(p)
	}
}

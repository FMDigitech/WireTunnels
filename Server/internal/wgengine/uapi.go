// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package wgengine

import (
	"bytes"
	"encoding/hex"
	"strconv"
	"time"
)

// uapiReader parses the WireGuard text protocol ("key=value" lines) into peer statistics.
// It never keeps the private_key or preshared_key lines: they are skipped without being copied.
type uapiReader struct {
	pending []byte // an incomplete line (never a key line: those are dropped at once)
	peers   []PeerStats
	cur     *PeerStats
	sec     int64
	nsec    int64
}

func (r *uapiReader) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			if !isSecretLine(append(r.pending, p...)) {
				r.pending = append(r.pending, p...)
			} else {
				r.pending = r.pending[:0]
			}
			break
		}
		line := p[:i]
		if len(r.pending) > 0 {
			line = append(r.pending, line...)
			r.line(line)
			// Our own copy: clear it, in case it held part of a key line.
			for j := range line {
				line[j] = 0
			}
			r.pending = r.pending[:0]
		} else {
			r.line(line)
		}
		p = p[i+1:]
	}
	return n, nil
}

func isSecretLine(l []byte) bool {
	return bytes.HasPrefix(l, []byte("private_key=")) || bytes.HasPrefix(l, []byte("preshared_key="))
}

func (r *uapiReader) line(l []byte) {
	if isSecretLine(l) {
		return
	}
	k, v, ok := bytes.Cut(l, []byte("="))
	if !ok {
		return
	}
	switch string(k) {
	case "public_key":
		r.flush()
		b, err := hex.DecodeString(string(v))
		if err != nil || len(b) != 32 {
			r.cur = nil
			return
		}
		r.cur = &PeerStats{}
		copy(r.cur.PublicKey[:], b)
	case "endpoint":
		if r.cur != nil {
			r.cur.Endpoint = string(v)
		}
	case "last_handshake_time_sec":
		r.sec, _ = strconv.ParseInt(string(v), 10, 64)
	case "last_handshake_time_nsec":
		r.nsec, _ = strconv.ParseInt(string(v), 10, 64)
	case "rx_bytes":
		if r.cur != nil {
			r.cur.RxBytes, _ = strconv.ParseUint(string(v), 10, 64)
		}
	case "tx_bytes":
		if r.cur != nil {
			r.cur.TxBytes, _ = strconv.ParseUint(string(v), 10, 64)
		}
	}
}

func (r *uapiReader) flush() {
	if r.cur == nil {
		return
	}
	if r.sec != 0 || r.nsec != 0 {
		r.cur.LastHandshake = time.Unix(r.sec, r.nsec).UTC()
	}
	r.peers = append(r.peers, *r.cur)
	r.cur, r.sec, r.nsec = nil, 0, 0
}

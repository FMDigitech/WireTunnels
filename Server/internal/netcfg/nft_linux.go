// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

package netcfg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// nftPaths are the only places wtd looks for nft: never $PATH.
var nftPaths = []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"}

const forwardSysctl = "/proc/sys/net/ipv4/ip_forward"

type nftables struct {
	bin  string
	log  *slog.Logger
	mu   sync.Mutex
	last string
}

// NewNftables returns the Linux firewall. It fails if nft is missing or cannot talk to the
// kernel (no CAP_NET_ADMIN).
func NewNftables(log *slog.Logger) (Firewall, error) {
	bin := ""
	for _, p := range nftPaths {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			bin = p
			break
		}
	}
	if bin == "" {
		return nil, errors.New("nft not found (install the nftables package)")
	}
	f := &nftables{bin: bin, log: log}
	if _, err := f.run("list tables\n"); err != nil {
		return nil, fmt.Errorf("nft cannot reach the kernel: %w", err)
	}
	return f, nil
}

func (f *nftables) Name() string { return "nftables" }

func (f *nftables) run(script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, f.bin, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = []string{}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

// Apply replaces the wtd table in one nft transaction, after making sure the kernel forwards
// packets when some network needs it.
func (f *nftables) Apply(nets []Network) error {
	script, err := Ruleset(nets)
	if err != nil {
		return err
	}
	for _, n := range nets {
		if n.NeedsForwarding() {
			if err := ensureForwarding(); err != nil {
				return err
			}
			break
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if script == f.last {
		// Same rules as last time: nothing to do, unless the table vanished (someone ran
		// "nft flush ruleset", or a firewall service reloaded).
		if _, err := f.run(fmt.Sprintf("list table inet %s\n", Table)); err == nil || len(nets) == 0 {
			return nil
		}
		f.log.Warn("the wtd firewall table disappeared; applying it again")
	}
	if _, err := f.run(script); err != nil {
		return fmt.Errorf("applying the firewall rules: %w", err)
	}
	f.last = script
	return nil
}

// ensureForwarding turns IPv4 forwarding on, or explains what to do when wtd cannot (inside a
// container /proc/sys is read-only; Docker sets the value with --sysctl).
func ensureForwarding() error {
	b, err := os.ReadFile(forwardSysctl)
	if err != nil {
		return fmt.Errorf("reading %s: %w", forwardSysctl, err)
	}
	if strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	if err := os.WriteFile(forwardSysctl, []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("IP forwarding is off and wtd cannot turn it on (%v): in a container, start it with --sysctl net.ipv4.ip_forward=1", err)
	}
	return nil
}

// Close removes the wtd table.
func (f *nftables) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = ""
	_, err := f.run(fmt.Sprintf("table inet %s\ndelete table inet %s\n", Table, Table))
	return err
}

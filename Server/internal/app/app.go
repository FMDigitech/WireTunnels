// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

// Package app wires configuration, key, store and API together for the wtd commands.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	"wtd/internal/api"
	"wtd/internal/auth"
	"wtd/internal/config"
	"wtd/internal/domain"
	"wtd/internal/netcfg"
	"wtd/internal/reconcile"
	"wtd/internal/secrets"
	"wtd/internal/store"
	"wtd/internal/wgengine"
)

// ErrDataDir is returned when the data directory is missing or not private.
var ErrDataDir = errors.New("the data directory must exist, be owned by the user running wtd and have mode 0700")

// Init prepares a new installation: private directories, a new encryption key (before the
// store exists, see PROGETTO-WTD.md 6.1) and an empty encrypted store.
func Init(ctx context.Context, cfg *config.Config, log *slog.Logger) error {
	syscall.Umask(0o077)
	for _, d := range []string{cfg.DataDir, filepath.Dir(cfg.KeyFile)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := checkPrivateDir(d); err != nil {
			return fmt.Errorf("%w: %s", err, d)
		}
	}
	if _, err := os.Lstat(cfg.StorePath()); err == nil {
		return fmt.Errorf("%w: %s", store.ErrExists, cfg.StorePath())
	}
	if err := secrets.GenerateKeyFile(cfg.KeyFile); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("a key already exists at %s: refusing to replace it", cfg.KeyFile)
		}
		return fmt.Errorf("generating the key: %w", err)
	}
	key, err := secrets.LoadKeyFile(cfg.KeyFile)
	if err != nil {
		return err
	}
	defer key.Zero()
	s, err := store.Create(ctx, cfg.StorePath(), key)
	if err != nil {
		return err
	}
	defer s.Close()
	v, _ := s.SchemaVersion(ctx)
	log.Info("store created", "path", cfg.StorePath(), "key_file", cfg.KeyFile, "schema", v)
	return nil
}

// Serve runs wtd until ctx is cancelled. ready, if not nil, receives the API address once the
// listener is open.
func Serve(ctx context.Context, cfg *config.Config, version string, log *slog.Logger, ready chan<- string) error {
	syscall.Umask(0o077)
	if err := checkPrivateDir(cfg.DataDir); err != nil {
		return fmt.Errorf("%w: %s", err, cfg.DataDir)
	}
	lock, err := lockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()

	key, err := secrets.LoadKeyFile(cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("encryption key %s: %w", cfg.KeyFile, err)
	}
	s, err := store.Open(ctx, cfg.StorePath(), key)
	key.Zero() // the store keeps its own copy for as long as it is open
	if err != nil {
		return err
	}
	defer s.Close()
	v, _ := s.SchemaVersion(ctx)
	log.Info("store opened", "path", s.Path(), "schema", v, "integrity", "ok")

	keysDir := filepath.Dir(cfg.KeyFile)
	svc := domain.NewService(s, keysDir)
	eng, err := wgengine.NewUserspace(log)
	if err != nil {
		// No engine on this system yet (macOS until T5): wtd still runs, networks stay
		// unapplied and /v1/health reports the engine as failed.
		log.Warn("no WireGuard engine", "error", err)
		eng = nil
	} else {
		defer eng.Close()
	}
	var fw netcfg.Firewall
	if eng != nil {
		// No firewall, no networks: the reconciler keeps them down and health says why.
		if fw, err = netcfg.NewNftables(log); err != nil {
			log.Error("no firewall: networks stay down", "error", err)
			fw = nil
		} else {
			defer fw.Close()
		}
	}
	rec := reconcile.New(svc, eng, fw, cfg.NetworkAPIPort, log)

	health := &healthState{rec: rec}
	health.storeOK.Store(true)
	control := api.NewControl(svc, rec, health, version, log)
	netAPI := api.NewNetListeners(cfg.NetworkAPIPort, auth.New(svc, log).Middleware(control), log)
	rec.OnPass(netAPI.Ensure)
	defer netAPI.Shutdown(context.Background())
	go periodicIntegrity(ctx, s, cfg.IntegrityCheckInterval.Duration, health, log)
	if err := rec.Sync(ctx); err != nil {
		log.Error("initial reconciliation failed; retrying in the background", "error", err)
	}
	go rec.Run(ctx, ReconcileInterval)

	ln, err := net.Listen("tcp", cfg.APIListen)
	if err != nil {
		return fmt.Errorf("API listener: %w", err)
	}
	cln, err := api.ListenControl(cfg.ControlSocket)
	if err != nil {
		ln.Close()
		return fmt.Errorf("control socket %s: %w", cfg.ControlSocket, err)
	}
	defer os.Remove(cfg.ControlSocket)
	srv := api.NewServer(api.NewHandler(version, health))
	srv.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelWarn)
	csrv := api.NewServer(control)
	csrv.ErrorLog = srv.ErrorLog
	csrv.ConnContext = api.ConnContext
	errc := make(chan error, 2)
	go func() { errc <- srv.Serve(ln) }()
	go func() { errc <- csrv.Serve(cln) }()
	log.Info("API listening", "addr", ln.Addr().String(), "engine", rec.EngineName())
	log.Info("control socket listening", "path", cfg.ControlSocket)
	if ready != nil {
		ready <- ln.Addr().String()
	}

	select {
	case <-ctx.Done():
	case err := <-errc:
		return fmt.Errorf("API server: %w", err)
	}
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	csrv.Shutdown(sctx)
	return srv.Shutdown(sctx)
}

// ReconcileInterval is how often the interfaces are compared with the store when nothing
// changes.
const ReconcileInterval = 30 * time.Second

type healthState struct {
	storeOK atomic.Bool
	rec     *reconcile.Reconciler
}

func (h *healthState) EngineOK() bool { return h.rec == nil || h.rec.OK() }

func (h *healthState) StoreOK() bool { return h.storeOK.Load() }

func periodicIntegrity(ctx context.Context, s *store.Store, every time.Duration, h *healthState, log *slog.Logger) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.IntegrityCheck(ctx); err != nil {
				if ctx.Err() != nil {
					return
				}
				h.storeOK.Store(false)
				log.Error("store integrity check failed", "error", err)
			} else if !h.storeOK.Load() {
				log.Warn("store integrity check passes again; restart wtd to clear the degraded state")
			}
		}
	}
}

func checkPrivateDir(d string) error {
	st, err := os.Lstat(d)
	if err != nil {
		return ErrDataDir
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode().Perm()&0o077 != 0 || !ok || int(sys.Uid) != os.Geteuid() {
		return ErrDataDir
	}
	return nil
}

// lockDataDir prevents two wtd processes from using the same data directory.
func lockDataDir(d string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(d, "wtd.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another wtd process is already using this data directory")
	}
	return f, nil
}

// Ensure the health state satisfies the API interface.
var _ api.Health = (*healthState)(nil)

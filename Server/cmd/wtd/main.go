// Copyright (C) the wtd authors (see AUTHORS)
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

// Command wtd is the WireTunnels server daemon.
//
//	wtd init  -config /etc/wtd/wtd.json   create the encryption key and the store
//	wtd serve -config /etc/wtd/wtd.json   run the server
//	wtd start -config /etc/wtd/wtd.json   init on first run, then serve (container entry point)
//	wtd healthcheck -config ...           ask the running server for its health (exit 0 if ok)
//	wtd backup  -config ... [-name n] [-keep k]   verified backup, wtd stopped
//	wtd restore -config ... -from <file>          restore a backup, wtd stopped
//	wtd export-kit -config ...    print the recovery kit, wtd stopped
//	wtd import-kit -config ...    replace the data with a recovery kit read on stdin, wtd stopped
//	wtd api -config ... METHOD /v1/path         one request to the local socket (body on stdin)
//	wtd version
//
// Secrets are never accepted as command-line arguments or environment variables.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"wtd/internal/app"
	"wtd/internal/config"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `usage:
  wtd init  -config <file>          create the encryption key and an empty encrypted store
  wtd serve -config <file>          run the server
  wtd start -config <file>          create key and store on the first run, then serve
  wtd healthcheck -config <file>    print the health of the running server (exit 1 if degraded)
  wtd backup -config <file> [-name <name>] [-keep <n>]
                                    write a verified backup (wtd must be stopped); prints its path
  wtd restore -config <file> -from <backup>
                                    replace the store with a backup (wtd must be stopped)
  wtd export-kit -config <file>     print the recovery kit: store key, backup and network keys
                                    (secrets: only for a program that seals them; wtd stopped)
  wtd import-kit -config <file>     replace this server's data with the recovery kit on stdin
                                    (wtd must be stopped)
  wtd api -config <file> <METHOD> <path>
                                    one request to the local control socket, body on stdin;
                                    prints the answer, exit 1 unless it is 2xx
  wtd version                       print the version
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "wtd", version)
		return 0
	case "init", "serve", "start", "healthcheck", "backup", "restore", "export-kit", "import-kit", "api":
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n%s", cmd, usage)
		return 2
	}

	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "configuration file (required)")
	name := fs.String("name", "manual", "backup: name prefix of the file")
	keep := fs.Int("keep", 0, "backup: keep only the newest n backups with this name (0: all)")
	from := fs.String("from", "", "restore: the backup file")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	if (cmd == "restore") != (*from != "") {
		fmt.Fprint(stderr, usage)
		return 2
	}
	wantArgs := 0
	if cmd == "api" {
		wantArgs = 2
	}
	if *cfgPath == "" || fs.NArg() != wantArgs {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "wtd:", err)
		return 1
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: cfg.Level()}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch cmd {
	case "init":
		err = app.Init(ctx, cfg, log)
	case "serve":
		log.Info("starting", "version", version, "config", *cfgPath)
		err = app.Serve(ctx, cfg, version, log, nil)
	case "start":
		log.Info("starting", "version", version, "config", *cfgPath)
		err = app.Start(ctx, cfg, version, log)
	case "healthcheck":
		var line string
		line, err = app.Healthcheck(ctx, cfg)
		if line != "" {
			fmt.Fprintln(stdout, line)
		}
		if err != nil {
			fmt.Fprintln(stderr, "wtd:", err)
			return 1
		}
		return 0
	case "backup":
		var path string
		path, err = app.Backup(ctx, cfg, *name, *keep, log)
		if err == nil {
			fmt.Fprintln(stdout, path)
		}
	case "restore":
		err = app.Restore(ctx, cfg, *from, log)
	case "export-kit":
		err = app.ExportKit(ctx, cfg, stdout, log)
	case "import-kit":
		if err = app.ImportKit(ctx, cfg, os.Stdin, log); err == nil {
			fmt.Fprintln(stdout, "restore=ok")
		}
	case "api":
		var code int
		code, err = app.API(ctx, cfg, fs.Arg(0), fs.Arg(1), os.Stdin, stdout)
		if err != nil {
			fmt.Fprintln(stderr, "wtd:", err)
			return 1
		}
		if code < 200 || code > 299 {
			return 1
		}
		return 0
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Error("wtd stopped", "error", err)
		return 1
	}
	return 0
}

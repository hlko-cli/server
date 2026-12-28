// Command hlko-server is the HLKO account server: one account, credentials
// stored encrypted in SQLite, served over plain HTTP on a local port. Put a
// cloudflared tunnel in front of it for the domain name and HTTPS.
//
//	hlko-server              run the server (the service runs exactly this)
//	hlko-server --install    install as a systemd service that starts at boot (root)
//	hlko-server --login      local admin screen: create the account or sign in,
//	                         see stored credentials, change or reset the password
//	hlko-server --status     is it running, on which port
//	hlko-server --log        show the log (-f to follow, -n lines)
//	hlko-server --uninstall  remove the service (--purge also deletes the data)
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/saumyadip/hlko-server/internal/config"
	"github.com/saumyadip/hlko-server/internal/logx"
	"github.com/saumyadip/hlko-server/internal/service"
	"github.com/saumyadip/hlko-server/internal/store"
	"github.com/saumyadip/hlko-server/internal/supervisor"
	"github.com/saumyadip/hlko-server/internal/tui"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() { os.Exit(run()) }

func run() int {
	var (
		login, status, showLog, install, uninstall, purge, follow, showVersion bool
		lines                                                                  int
		dataDir, listen                                                        string
	)
	flag.BoolVar(&login, "login", false, "local admin screen: create the account or sign in")
	flag.BoolVar(&status, "status", false, "show whether the server is running and on which port")
	flag.BoolVar(&showLog, "log", false, "show the log")
	flag.BoolVar(&follow, "follow", false, "with --log: keep printing new lines")
	flag.BoolVar(&follow, "f", false, "same as --follow")
	flag.IntVar(&lines, "n", 100, "with --log: how many lines to show")
	flag.BoolVar(&install, "install", false, "install as a systemd service that starts at boot (needs root)")
	flag.BoolVar(&uninstall, "uninstall", false, "remove the service")
	flag.BoolVar(&purge, "purge", false, "with --uninstall: also delete the data, configuration and service user")
	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.StringVar(&dataDir, "data-dir", "", "data directory (default "+config.DefaultDataDir+")")
	flag.StringVar(&listen, "listen", "", "local address to listen on (default "+config.DefaultListen+"); with --install it is saved")
	flag.Parse()

	if showVersion {
		fmt.Println("hlko-server", version)
		return 0
	}
	actions := 0
	for _, b := range []bool{login, status, showLog, install, uninstall} {
		if b {
			actions++
		}
	}
	if actions > 1 {
		fmt.Fprintln(os.Stderr, "error: use only one of --login, --status, --log, --install, --uninstall")
		return 2
	}

	switch {
	case install:
		if listen != "" {
			c := config.Config{DataDir: config.DefaultDataDir, Listen: listen, AllowPublic: os.Getenv("HLKO_ALLOW_PUBLIC") == "1"}
			if err := c.Validate(); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				return 2
			}
		}
		if err := service.Install(listen, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Print(nextSteps)
		return 0
	case uninstall:
		if err := service.Uninstall(purge, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		return 0
	}

	// The service runs as the hlko user. Run by root for administration, drop
	// to that user first so database files keep the right owner.
	if login || status {
		if err := dropToServiceUser(); err != nil {
			fmt.Fprintln(os.Stderr, "error: could not switch to the service user:", err)
			return 1
		}
	}
	loadEnvFile(service.EnvPath)

	cfg := config.Default()
	if dataDir != "" {
		cfg.DataDir = dataDir
	}
	if listen != "" {
		cfg.Listen = listen
	}
	cfg.Finish()
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "invalid configuration:", err)
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch {
	case showLog:
		return printLog(ctx, cfg, lines, follow)
	case status:
		return printStatus(cfg)
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		if os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "hint: run with sudo so the service's database can be opened")
		}
		return 1
	}
	defer st.Close()

	if login {
		prog := tea.NewProgram(tui.New(ctx, cfg, st), tea.WithAltScreen(), tea.WithContext(ctx))
		if _, err := prog.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		return 0
	}

	// Server mode: log to stderr (journald) and to the rotating log file.
	var w io.Writer = os.Stderr
	rot, err := logx.Open(cfg.LogPath, 5<<20)
	if err == nil {
		defer rot.Close()
		w = io.MultiWriter(os.Stderr, rot)
	}
	log := slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err != nil {
		log.Warn("log file unavailable, logging to stderr only", "err", err)
	}
	log.Info("starting", "version", version, "data_dir", cfg.DataDir, "listen", cfg.Listen)
	if err := supervisor.Run(ctx, cfg, st, log); err != nil {
		log.Error("stopped", "err", err)
		return 1
	}
	log.Info("stopped")
	return 0
}

const nextSteps = `
Next:
  1. Create the account (username, password, authenticator app):
       sudo hlko-server --login
  2. Put a Cloudflare tunnel in front of the local port. For a quick test:
       cloudflared tunnel --url http://127.0.0.1:8787
     For your own domain, point a named tunnel's ingress at http://127.0.0.1:8787.
  3. In the HLKO client: Add Server with the tunnel's https:// address, then sign in.

Check on it any time:  hlko-server --status     hlko-server --log -f
`

func printStatus(cfg config.Config) int {
	account, known := "", true
	if _, err := os.Stat(cfg.DBPath); err == nil {
		if st, err := store.Open(cfg.DBPath); err != nil {
			known = false
		} else {
			if a, err := st.Account(context.Background()); err != nil {
				known = false
			} else if a != nil {
				account = a.Username
			}
			st.Close()
		}
	}
	fmt.Println("HLKO server", version)
	lines, running := service.StatusLines(cfg, account, known)
	for _, l := range lines {
		fmt.Println(l)
	}
	if running {
		return 0
	}
	return 3
}

func printLog(ctx context.Context, cfg config.Config, n int, follow bool) int {
	off, err := logx.Tail(os.Stdout, cfg.LogPath, n)
	if err != nil {
		switch {
		case os.IsNotExist(err):
			fmt.Fprintln(os.Stderr, "no log yet:", cfg.LogPath)
		case os.IsPermission(err):
			fmt.Fprintln(os.Stderr, "cannot read the log: run with sudo")
		default:
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		return 1
	}
	if follow {
		_ = logx.Follow(ctx, os.Stdout, cfg.LogPath, off)
	}
	return 0
}

// loadEnvFile reads KEY=VALUE lines (the systemd EnvironmentFile format) so
// --login, --status and --log see the same settings as the service. Variables
// already set in the environment win.
func loadEnvFile(path string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if _, set := os.LookupEnv(k); !set && strings.HasPrefix(k, "HLKO_") {
			_ = os.Setenv(k, v)
		}
	}
}

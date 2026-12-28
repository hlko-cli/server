// Package config holds the server's runtime configuration.
package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Defaults. The server speaks plain HTTP on a loopback port only; a tunnel
// (cloudflared) in front of it provides the domain name and HTTPS.
const (
	DefaultDataDir = "/var/lib/hlko-server"
	DefaultListen  = "127.0.0.1:8787"
)

// Config is the server configuration. Defaults come from HLKO_* environment
// variables (the service's /etc/hlko-server/hlko-server.env); flags override them.
type Config struct {
	DataDir     string
	DBPath      string
	LogPath     string
	Listen      string // host:port, loopback unless AllowPublic
	AllowPublic bool   // HLKO_ALLOW_PUBLIC=1: accept a non-loopback listen address
	SessionTTL  time.Duration
}

// Default reads the environment.
func Default() Config {
	return Config{
		DataDir:     env("HLKO_DATA_DIR", DefaultDataDir),
		Listen:      env("HLKO_LISTEN", DefaultListen),
		AllowPublic: os.Getenv("HLKO_ALLOW_PUBLIC") == "1",
		SessionTTL:  7 * 24 * time.Hour,
	}
}

// Finish derives paths. Call it after flags are applied.
func (c *Config) Finish() {
	c.DBPath = filepath.Join(c.DataDir, "hlko-server.db")
	c.LogPath = filepath.Join(c.DataDir, "hlko-server.log")
}

// Port returns the listening port.
func (c Config) Port() string {
	_, p, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return "8787"
	}
	return p
}

// Validate reports configuration problems.
func (c Config) Validate() error {
	var errs []error
	if !filepath.IsAbs(c.DataDir) {
		errs = append(errs, errors.New("data dir must be an absolute path"))
	}
	host, port, err := net.SplitHostPort(c.Listen)
	switch {
	case err != nil:
		errs = append(errs, fmt.Errorf("invalid listen address %q (use host:port, e.g. %s): %w", c.Listen, DefaultListen, err))
	default:
		if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 {
			errs = append(errs, fmt.Errorf("invalid port %q", port))
		}
		if !c.AllowPublic && !isLoopback(host) {
			errs = append(errs, fmt.Errorf("listen address %q is not local: this server speaks plain HTTP and must sit behind a tunnel or proxy; bind 127.0.0.1 (or set HLKO_ALLOW_PUBLIC=1 if you really mean it)", c.Listen))
		}
	}
	return errors.Join(errs...)
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

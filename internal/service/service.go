// Package service installs hlko-server as a systemd service from the binary
// itself (so there is nothing else to ship), reports its status and removes it.
package service

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/saumyadip/hlko-server/internal/config"
)

// Fixed locations of an installed service.
const (
	Name        = "hlko-server"
	User        = "hlko"
	InstallPath = "/usr/local/bin/hlko-server"
	UnitPath    = "/etc/systemd/system/hlko-server.service"
	ConfDir     = "/etc/hlko-server"
	EnvPath     = ConfDir + "/hlko-server.env"
)

// UnitText is the systemd unit: starts at boot, restarts on failure, runs as an
// unprivileged user with the data directory as its only writable path.
func UnitText(binary string) string {
	return fmt.Sprintf(`[Unit]
Description=HLKO account server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%[2]s
Group=%[2]s
EnvironmentFile=-%[3]s
ExecStart=%[1]s
Restart=on-failure
RestartSec=3

NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=true
LockPersonality=true
StateDirectory=%[4]s
StateDirectoryMode=0700
ReadWritePaths=%[5]s

[Install]
WantedBy=multi-user.target
`, binary, User, EnvPath, Name, config.DefaultDataDir)
}

// Install copies this binary to /usr/local/bin, creates the service user, the
// data directory and the env file, installs the unit and starts it (and
// enables it at boot). listen, if not empty, is saved as the listen address.
func Install(listen string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("installing a service needs root: run  sudo ./hlko-server --install")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd (systemctl) is required to install the service")
	}
	say := func(format string, a ...any) { fmt.Fprintf(out, "==> "+format+"\n", a...) }

	u, err := user.Lookup(User)
	if err != nil {
		say("creating the %s system user", User)
		nologin := "/usr/sbin/nologin"
		if p, lerr := exec.LookPath("nologin"); lerr == nil {
			nologin = p
		}
		if b, err := exec.Command("useradd", "--system", "--home-dir", config.DefaultDataDir,
			"--no-create-home", "--shell", nologin, User).CombinedOutput(); err != nil {
			return fmt.Errorf("useradd: %v: %s", err, bytes.TrimSpace(b))
		}
		if u, err = user.Lookup(User); err != nil {
			return err
		}
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)

	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return err
	}
	if self != InstallPath {
		say("installing %s", InstallPath)
		if err := copyFile(self, InstallPath, 0o755); err != nil {
			return fmt.Errorf("install the binary: %w", err)
		}
	}

	if err := os.MkdirAll(config.DefaultDataDir, 0o700); err != nil {
		return err
	}
	if err := os.Chown(config.DefaultDataDir, uid, gid); err != nil {
		return err
	}

	if err := os.MkdirAll(ConfDir, 0o755); err != nil {
		return err
	}
	if err := writeEnv(EnvPath, listen); err != nil {
		return err
	}
	if err := os.Chown(EnvPath, 0, gid); err != nil {
		return err
	}
	if err := os.Chmod(EnvPath, 0o640); err != nil {
		return err
	}

	say("installing the systemd unit")
	if err := os.WriteFile(UnitPath, []byte(UnitText(InstallPath)), 0o644); err != nil {
		return err
	}
	for _, args := range [][]string{{"daemon-reload"}, {"enable", Name}, {"restart", Name}} {
		if b, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(b))
		}
	}
	time.Sleep(1500 * time.Millisecond)
	if active, _ := State(); active != "active" {
		return fmt.Errorf("the service did not start (state: %s). See: hlko-server --log", active)
	}
	say("hlko-server is running and will start at every boot")
	return nil
}

// Uninstall stops and removes the service. With purge it also deletes the data
// directory, the configuration and the service user.
func Uninstall(purge bool, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("removing the service needs root: run  sudo hlko-server --uninstall")
	}
	say := func(format string, a ...any) { fmt.Fprintf(out, "==> "+format+"\n", a...) }
	say("stopping and removing the service")
	_ = exec.Command("systemctl", "disable", "--now", Name).Run()
	_ = os.Remove(UnitPath)
	_ = os.Remove(InstallPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	if purge {
		say("deleting %s, %s and the %s user", config.DefaultDataDir, ConfDir, User)
		_ = os.RemoveAll(config.DefaultDataDir)
		_ = os.RemoveAll(ConfDir)
		_ = exec.Command("userdel", User).Run()
	} else {
		say("kept %s and %s (use --purge to delete them)", config.DefaultDataDir, ConfDir)
	}
	return nil
}

// State returns systemd's view of the service: "active", "inactive", "failed",
// "not installed" or "unknown", and whether it starts at boot ("enabled").
func State() (active, enabled string) {
	if _, err := os.Stat(UnitPath); err != nil {
		return "not installed", ""
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "unknown", ""
	}
	a, _ := exec.Command("systemctl", "is-active", Name).Output()
	e, _ := exec.Command("systemctl", "is-enabled", Name).Output()
	return strings.TrimSpace(string(a)), strings.TrimSpace(string(e))
}

// Probe checks the listening port: whether a connection is accepted and
// whether it answers as hlko-server.
func Probe(listen string) (open, healthy bool) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false, false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	addr := net.JoinHostPort(host, port)
	c, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return false, false
	}
	c.Close()
	client := http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return true, false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return true, resp.StatusCode == http.StatusOK && bytes.Contains(b, []byte(`"hlko-server"`))
}

// StatusLines describes the server for --status and the admin screen. running
// reports whether the server is up. account is the account name ("" = none);
// accountKnown is false when the database could not be read.
func StatusLines(cfg config.Config, account string, accountKnown bool) (lines []string, running bool) {
	active, enabled := State()
	open, healthy := Probe(cfg.Listen)
	hasAccount := accountKnown && account != ""

	var svc string
	switch {
	case active == "active" && healthy:
		svc, running = "running", true
	case active == "active" && !open && accountKnown && !hasAccount:
		svc, running = "running, waiting for an account (the port opens once one is created: hlko-server --login)", true
	case active == "active":
		svc, running = "running, but the port is not answering (see: hlko-server --log)", true
	case healthy:
		svc, running = "running (not under systemd)", true
	case active == "not installed":
		svc = "not running (not installed: sudo ./hlko-server --install)"
	default:
		svc = "not running (systemd: " + active + ")"
	}
	if enabled == "enabled" && active != "not installed" {
		svc += "; starts at boot"
	}
	lines = append(lines, "Service:  "+svc)

	switch {
	case healthy:
		lines = append(lines, "Port:     open on "+cfg.Listen+", answering requests")
	case open:
		lines = append(lines, "Port:     something is listening on "+cfg.Listen+" but it is not hlko-server")
	default:
		lines = append(lines, "Port:     closed ("+cfg.Listen+")")
	}
	switch {
	case !accountKnown:
		lines = append(lines, "Account:  unknown (run with sudo to read the database)")
	case hasAccount:
		lines = append(lines, "Account:  "+account)
	default:
		lines = append(lines, "Account:  none yet")
	}
	lines = append(lines,
		"Data:     "+cfg.DataDir,
		"Logs:     "+cfg.LogPath+"   (hlko-server --log)",
		"Tunnel:   cloudflared tunnel --url http://"+cfg.Listen)
	return lines, running
}

// writeEnv creates the env file, or updates HLKO_LISTEN in an existing one.
func writeEnv(path, listen string) error {
	var lines []string
	if b, err := os.ReadFile(path); err == nil {
		lines = strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	} else {
		lines = []string{
			"# Settings for the hlko-server service (also read by --login, --status and --log).",
			"# The server listens only on this local address: put cloudflared in front of it.",
			"HLKO_LISTEN=" + config.DefaultListen,
		}
	}
	if listen != "" {
		lines = setEnvLine(lines, "HLKO_LISTEN", listen)
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o640)
}

func setEnvLine(lines []string, key, value string) []string {
	for i, l := range lines {
		if strings.HasPrefix(l, key+"=") {
			lines[i] = key + "=" + value
			return lines
		}
	}
	return append(lines, key+"="+value)
}

// copyFile copies src to dst atomically (temp file in the same directory, then rename).
func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".hlko-server-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

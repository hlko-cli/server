package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/saumyadip/hlko-server/internal/config"
)

func TestUnitText(t *testing.T) {
	u := UnitText(InstallPath)
	for _, want := range []string{
		"ExecStart=/usr/local/bin/hlko-server\n",
		"WantedBy=multi-user.target",
		"User=hlko",
		"EnvironmentFile=-/etc/hlko-server/hlko-server.env",
		"Restart=on-failure",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("unit is missing %q", want)
		}
	}
}

func TestSetEnvLine(t *testing.T) {
	got := setEnvLine([]string{"# c", "HLKO_LISTEN=127.0.0.1:1"}, "HLKO_LISTEN", "127.0.0.1:2")
	if got[1] != "HLKO_LISTEN=127.0.0.1:2" || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	got = setEnvLine([]string{"# c"}, "HLKO_X", "1")
	if got[len(got)-1] != "HLKO_X=1" {
		t.Fatalf("%v", got)
	}
}

func TestWriteEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e.env")
	if err := writeEnv(p, ""); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "HLKO_LISTEN="+config.DefaultListen) {
		t.Fatalf("default listen missing: %s", b)
	}
	if err := writeEnv(p, "127.0.0.1:9000"); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(p)
	if strings.Count(string(b), "HLKO_LISTEN=") != 1 || !strings.Contains(string(b), "HLKO_LISTEN=127.0.0.1:9000") {
		t.Fatalf("listen not updated in place: %s", b)
	}
}

func TestStatusLinesNotRunning(t *testing.T) {
	cfg := config.Config{DataDir: "/d", LogPath: "/d/x.log", Listen: "127.0.0.1:1"} // nothing listens on port 1
	lines, running := StatusLines(cfg, "", true)
	if running {
		t.Fatal("nothing is running")
	}
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"Service:", "Port:     closed", "Account:  none yet", "cloudflared tunnel --url http://127.0.0.1:1"} {
		if !strings.Contains(joined, want) {
			t.Errorf("status is missing %q in:\n%s", want, joined)
		}
	}
}

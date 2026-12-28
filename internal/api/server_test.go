package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/saumyadip/hlko-server/internal/auth"
	"github.com/saumyadip/hlko-server/internal/config"
	"github.com/saumyadip/hlko-server/internal/store"
)

const testPassword = "correct horse battery"

type env struct {
	srv    *httptest.Server
	secret string
}

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	hash, _ := auth.HashPassword(testPassword)
	secret, _ := auth.NewTOTPSecret()
	codes, _ := auth.NewBackupCodes(2)
	if err := st.CreateAccount(context.Background(), "alice", hash, secret,
		[]string{auth.HashBackupCode(codes[0]), auth.HashBackupCode(codes[1])}); err != nil {
		t.Fatal(err)
	}
	h := New(st, config.Config{SessionTTL: time.Hour}, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return &env{srv: srv, secret: secret}
}

// client returns an HTTPS client with its own cookie jar (like one HLKO client).
func (e *env) client() *http.Client {
	c := e.srv.Client()
	jar, _ := cookiejar.New(nil)
	return &http.Client{Transport: c.Transport, Jar: jar}
}

func (e *env) do(t *testing.T, c *http.Client, method, path string, body any) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("Origin", e.srv.URL)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *env) login(t *testing.T, c *http.Client) {
	t.Helper()
	if code, body := e.do(t, c, "POST", "/api/auth/sign-in/username", map[string]string{"username": "alice", "password": testPassword}); code != 200 || !bytes.Contains([]byte(body), []byte("twoFactorRedirect")) {
		t.Fatalf("sign-in: %d %s", code, body)
	}
	otp, _ := auth.TOTPCode(e.secret, time.Now().Unix()/30)
	if code, body := e.do(t, c, "POST", "/api/auth/two-factor/verify-totp", map[string]any{"code": otp, "trustDevice": false}); code != 200 {
		t.Fatalf("verify-totp: %d %s", code, body)
	}
}

func TestRegistrationIsClosed(t *testing.T) {
	e := setup(t)
	c := e.client()
	if code, _ := e.do(t, c, "POST", "/api/auth/sign-up/email", map[string]string{"email": "x@y.z", "password": "p"}); code != 403 {
		t.Fatalf("sign-up must be refused, got %d", code)
	}
	if code, _ := e.do(t, c, "POST", "/api/auth/two-factor/enable", map[string]string{"password": "p"}); code != 403 {
		t.Fatalf("enabling TOTP over the API must be refused, got %d", code)
	}
}

func TestLoginFlowAndData(t *testing.T) {
	e := setup(t)
	c := e.client()

	if code, _ := e.do(t, c, "GET", "/api/vault", nil); code != 401 {
		t.Fatalf("vault without a session must be 401, got %d", code)
	}
	if code, _ := e.do(t, c, "POST", "/api/auth/two-factor/verify-totp", map[string]string{"code": "123456"}); code != 401 {
		t.Fatalf("a code without the password step must be 401, got %d", code)
	}
	e.login(t, c)

	if code, _ := e.do(t, c, "GET", "/api/vault", nil); code != 404 {
		t.Fatalf("no vault yet: want 404, got %d", code)
	}
	vault := map[string]any{"wrapped": map[string]any{"v": 1, "kdf": "argon2id",
		"params": map[string]any{"time": 3, "memoryKiB": 65536, "threads": 4},
		"salt":   bytes.Repeat([]byte{1}, 16), "nonce": []byte{2, 3}, "ciphertext": []byte{4, 5}}}
	if code, body := e.do(t, c, "PUT", "/api/vault", vault); code != 200 {
		t.Fatalf("put vault: %d %s", code, body)
	}
	if code, body := e.do(t, c, "GET", "/api/vault", nil); code != 200 || !bytes.Contains([]byte(body), []byte(`"argon2id"`)) {
		t.Fatalf("get vault: %d %s", code, body)
	}
	if code, _ := e.do(t, c, "PUT", "/api/vault", map[string]any{"wrapped": map[string]any{"v": 9}}); code != 400 {
		t.Fatalf("an invalid vault must be 400, got %d", code)
	}

	rec := map[string]any{"id": "0123456789abcdef", "name": "web", "host": "10.0.0.5", "port": 22,
		"username": "ubuntu", "auth": "password", "fingerprint": "", "secretEnc": []byte{9, 9, 9}}
	if code, body := e.do(t, c, "PUT", "/api/servers/0123456789abcdef", rec); code != 200 {
		t.Fatalf("put server: %d %s", code, body)
	}
	if code, body := e.do(t, c, "PUT", "/api/servers/ffffffffffffffff", rec); code != 400 {
		t.Fatalf("id mismatch must be 400, got %d %s", code, body)
	}
	if code, body := e.do(t, c, "GET", "/api/servers", nil); code != 200 || !bytes.Contains([]byte(body), []byte(`"web"`)) {
		t.Fatalf("list: %d %s", code, body)
	}
	if code, _ := e.do(t, c, "DELETE", "/api/servers/0123456789abcdef", nil); code != 200 {
		t.Fatal("delete failed")
	}

	if code, _ := e.do(t, c, "POST", "/api/auth/sign-out", map[string]string{}); code != 200 {
		t.Fatal("sign-out failed")
	}
	if code, _ := e.do(t, c, "GET", "/api/servers", nil); code != 401 {
		t.Fatalf("after sign-out the session must be gone, got %d", code)
	}
}

func TestWrongCredentialsAndReplay(t *testing.T) {
	e := setup(t)
	c := e.client()
	if code, _ := e.do(t, c, "POST", "/api/auth/sign-in/username", map[string]string{"username": "alice", "password": "nope"}); code != 401 {
		t.Fatalf("wrong password: %d", code)
	}
	if code, _ := e.do(t, c, "POST", "/api/auth/sign-in/username", map[string]string{"username": "mallory", "password": testPassword}); code != 401 {
		t.Fatalf("wrong username: %d", code)
	}

	// A code that was already used cannot be replayed on another sign-in.
	otp, _ := auth.TOTPCode(e.secret, time.Now().Unix()/30)
	c1, c2 := e.client(), e.client()
	for _, cl := range []*http.Client{c1, c2} {
		e.do(t, cl, "POST", "/api/auth/sign-in/username", map[string]string{"username": "alice", "password": testPassword})
	}
	if code, _ := e.do(t, c1, "POST", "/api/auth/two-factor/verify-totp", map[string]string{"code": otp}); code != 200 {
		t.Fatalf("first use must work, got %d", code)
	}
	if code, _ := e.do(t, c2, "POST", "/api/auth/two-factor/verify-totp", map[string]string{"code": otp}); code != 401 {
		t.Fatalf("a replayed code must be refused, got %d", code)
	}
}

func TestOriginCheck(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/auth/sign-out", bytes.NewReader([]byte("{}")))
	req.Header.Set("Origin", "https://evil.example")
	resp, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin write must be 403, got %d", resp.StatusCode)
	}
}

func TestLimiter(t *testing.T) {
	l := newLimiter(3, time.Minute)
	for i := 0; i < 3; i++ {
		if _, locked := l.locked("ip"); locked {
			t.Fatal("locked too early")
		}
		l.fail("ip")
	}
	if _, locked := l.locked("ip"); !locked {
		t.Fatal("must lock after the third failure")
	}
	if _, locked := l.locked("other"); locked {
		t.Fatal("other addresses are unaffected")
	}
	l.reset("ip")
	if _, locked := l.locked("ip"); locked {
		t.Fatal("reset must unlock")
	}
}

func TestClientIPBehindTunnel(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:5555"
	r.Header.Set("CF-Connecting-IP", "203.0.113.9")
	if got := clientIP(r); got != "203.0.113.9" {
		t.Fatalf("behind the local tunnel the real address must be used, got %s", got)
	}
	r.RemoteAddr = "198.51.100.4:5555" // not loopback: the header must be ignored
	if got := clientIP(r); got != "198.51.100.4" {
		t.Fatalf("a spoofed header from a non-local peer must be ignored, got %s", got)
	}
}

func TestOriginMayBeForwardedHost(t *testing.T) {
	e := setup(t)
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/auth/sign-out", bytes.NewReader([]byte("{}")))
	req.Header.Set("Origin", "https://hlko.example.com")
	req.Header.Set("X-Forwarded-Host", "hlko.example.com")
	resp, err := e.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("an origin equal to X-Forwarded-Host must be accepted, got %d", resp.StatusCode)
	}
}

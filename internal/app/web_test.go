package app

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestWebStatusAndStaticAssets(t *testing.T) {
	te := newTestEnv(t)

	// Before setup, the browser is sent to the create-account screen.
	st, out := te.do(http.MethodGet, "/api/web/status", nil)
	expectStatus(t, "status before setup", st, http.StatusOK)
	if out["hasAccount"] != false || out["signedIn"] != false ||
		out["setupPending"] != false || out["totpPending"] != false || out["username"] != "" {
		t.Fatalf("unexpected status before setup: %#v", out)
	}

	// The UI and its assets are served with strict headers.
	for _, tc := range []struct {
		path     string
		ctype    string
		contains string
	}{
		{"/", "text/html", "Create your account"},
		{"/assets/app.css", "text/css", ".card"},
		{"/assets/app.js", "text/javascript", "DOMContentLoaded"},
		{"/assets/crypto.js", "text/javascript", "unwrapVault"},
		{"/assets/argon2.umd.min.js", "text/javascript", "hashwasm"},
		{"/favicon.svg", "image/svg+xml", "<svg"},
	} {
		resp, err := http.Get(te.ts.URL + tc.path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status = %d", tc.path, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, tc.ctype) {
			t.Fatalf("GET %s: Content-Type = %q, want prefix %q", tc.path, ct, tc.ctype)
		}
		if !strings.Contains(string(body), tc.contains) {
			t.Fatalf("GET %s: body does not contain %q", tc.path, tc.contains)
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "'wasm-unsafe-eval'") {
			t.Fatalf("GET %s: unexpected CSP %q", tc.path, csp)
		}
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
			resp.Header.Get("Referrer-Policy") != "no-referrer" ||
			resp.Header.Get("X-Frame-Options") != "DENY" ||
			resp.Header.Get("Cache-Control") != "no-cache" {
			t.Fatalf("GET %s: missing security headers: %v", tc.path, resp.Header)
		}
	}

	// Account creation leaves the browser in the pending-authenticator state.
	password := "correct horse battery"
	st, _ = te.do(http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"username": "Alice", "email": "alice@users.fc-launcher.invalid", "name": "Alice", "password": password,
	})
	expectStatus(t, "sign-up", st, http.StatusOK)
	st, out = te.do(http.MethodGet, "/api/web/status", nil)
	expectStatus(t, "status after sign-up", st, http.StatusOK)
	if out["hasAccount"] != true || out["setupPending"] != true ||
		out["signedIn"] != true || out["totpPending"] != true || out["username"] != "Alice" {
		t.Fatalf("unexpected status after sign-up: %#v", out)
	}

	st, out = te.do(http.MethodPost, "/api/auth/two-factor/enable", map[string]any{
		"password": password, "issuer": "HLKO",
	})
	expectStatus(t, "enable TOTP", st, http.StatusOK)
	secret, _ := parseSetup(t, out)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-totp", map[string]any{
		"code": totpNow(t, secret), "trustDevice": false,
	})
	expectStatus(t, "verify TOTP", st, http.StatusOK)

	st, out = te.do(http.MethodGet, "/api/web/status", nil)
	expectStatus(t, "status after setup", st, http.StatusOK)
	if out["hasAccount"] != true || out["setupPending"] != false ||
		out["signedIn"] != true || out["totpPending"] != false || out["username"] != "Alice" {
		t.Fatalf("unexpected status after setup: %#v", out)
	}

	// The status endpoint must never be cached.
	req, err := http.NewRequest(http.MethodGet, te.ts.URL+"/api/web/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}

	st, _ = te.do(http.MethodPost, "/api/auth/sign-out", map[string]any{})
	expectStatus(t, "sign out", st, http.StatusOK)
	st, out = te.do(http.MethodGet, "/api/web/status", nil)
	expectStatus(t, "status after sign-out", st, http.StatusOK)
	if out["hasAccount"] != true || out["setupPending"] != false ||
		out["signedIn"] != false || out["totpPending"] != false || out["username"] != "" {
		t.Fatalf("unexpected status after sign-out: %#v", out)
	}
}

func TestLoginRateLimit(t *testing.T) {
	te := newTestEnv(t)
	for i := 0; i < 10; i++ {
		st, _ := te.do(http.MethodPost, "/api/auth/sign-in/username", map[string]any{
			"username": "nobody", "password": "wrong password",
		})
		expectStatus(t, "failed sign-in", st, http.StatusUnauthorized)
	}
	st, out := te.do(http.MethodPost, "/api/auth/sign-in/username", map[string]any{
		"username": "nobody", "password": "wrong password",
	})
	expectStatus(t, "rate-limited sign-in", st, http.StatusTooManyRequests)
	if msg, _ := out["message"].(string); !strings.Contains(msg, "too many") {
		t.Fatalf("unexpected rate-limit message: %#v", out)
	}
}

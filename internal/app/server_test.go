package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pocketbase/pocketbase/apis"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tests"
)

type testEnv struct {
	t      *testing.T
	app    *tests.TestApp
	ts     *httptest.Server
	client *http.Client
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()

	oldKDF := passwordKDF
	passwordKDF = argonParams{time: 1, memory: 8 * 1024, threads: 1}
	t.Cleanup(func() { passwordKDF = oldKDF })

	testApp, err := tests.NewTestApp()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(testApp.Cleanup)

	Register(testApp)
	router, err := apis.NewRouter(testApp)
	if err != nil {
		t.Fatal(err)
	}
	serveEvent := &core.ServeEvent{App: testApp, Router: router}
	var handler http.Handler
	if err := testApp.OnServe().Trigger(serveEvent, func(e *core.ServeEvent) error {
		h, err := e.Router.BuildMux()
		if err != nil {
			return err
		}
		handler = h
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &testEnv{t: t, app: testApp, ts: ts, client: &http.Client{Jar: jar}}
}

func (te *testEnv) request(method, path string, body any, headers map[string]string) (int, map[string]any) {
	te.t.Helper()
	var r io.Reader
	switch v := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(v)
	case []byte:
		r = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			te.t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, te.ts.URL+path, r)
	if err != nil {
		te.t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", te.ts.URL)
	if r != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := te.client.Do(req)
	if err != nil {
		te.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		te.t.Fatal(err)
	}
	var out map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			te.t.Fatalf("%s %s: invalid JSON response %q: %v", method, path, raw, err)
		}
	}
	return resp.StatusCode, out
}

func (te *testEnv) do(method, path string, body any) (int, map[string]any) {
	te.t.Helper()
	return te.request(method, path, body, nil)
}

func expectStatus(t *testing.T, label string, got, want int) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: status = %d, want %d", label, got, want)
	}
}

func parseSetup(t *testing.T, out map[string]any) (secret string, codes []string) {
	t.Helper()
	uri, _ := out["totpURI"].(string)
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("invalid totpURI %q: %v", uri, err)
	}
	secret = u.Query().Get("secret")
	if secret == "" {
		t.Fatalf("totpURI has no secret: %q", uri)
	}
	if u.Query().Get("issuer") != "HLKO" {
		t.Fatalf("totpURI issuer = %q", u.Query().Get("issuer"))
	}
	if qr, _ := out["qrDataURL"].(string); !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("qrDataURL is missing or not a PNG data URL: %#v", out["qrDataURL"])
	}
	rawCodes, ok := out["backupCodes"].([]any)
	if !ok || len(rawCodes) != backupCodeCount {
		t.Fatalf("unexpected backupCodes: %#v", out["backupCodes"])
	}
	codes = make([]string, 0, len(rawCodes))
	for _, v := range rawCodes {
		c, _ := v.(string)
		if !strings.Contains(c, "-") {
			t.Fatalf("backup code %q must contain a dash", c)
		}
		codes = append(codes, c)
	}
	return secret, codes
}

func totpNow(t *testing.T, secret string) string {
	t.Helper()
	code, err := generateTOTPCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func wrongTOTP(t *testing.T, secret string) string {
	t.Helper()
	current := totpNow(t, secret)
	if current != "000000" {
		return "000000"
	}
	return "111111"
}

func TestAccountLifecycle(t *testing.T) {
	te := newTestEnv(t)

	// Unauthenticated access is rejected.
	st, _ := te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "GET vault without session", st, http.StatusUnauthorized)
	st, _ = te.do(http.MethodPut, "/api/vault", map[string]any{"wrapped": map[string]any{"v": 1}})
	expectStatus(t, "PUT vault without session", st, http.StatusUnauthorized)
	st, _ = te.do(http.MethodGet, "/api/servers", nil)
	expectStatus(t, "GET servers without session", st, http.StatusUnauthorized)
	st, _ = te.do(http.MethodDelete, "/api/servers/srv-1", nil)
	expectStatus(t, "DELETE server without session", st, http.StatusUnauthorized)

	// Cross-origin browser requests and malformed bodies are rejected.
	st, _ = te.request(http.MethodPost, "/api/auth/is-username-available",
		map[string]any{"username": "alice"}, map[string]string{"Origin": "https://evil.example"})
	expectStatus(t, "cross-origin request", st, http.StatusForbidden)
	st, _ = te.request(http.MethodPost, "/api/auth/is-username-available", "not-json", nil)
	expectStatus(t, "malformed JSON", st, http.StatusBadRequest)

	// Username availability validation.
	st, out := te.do(http.MethodPost, "/api/auth/is-username-available", map[string]any{"username": "Alice"})
	expectStatus(t, "username available", st, http.StatusOK)
	if out["available"] != true {
		t.Fatalf("Alice should be available: %v", out)
	}
	st, out = te.do(http.MethodPost, "/api/auth/is-username-available", map[string]any{"username": "ab"})
	expectStatus(t, "short username availability", st, http.StatusOK)
	if out["available"] != false {
		t.Fatalf("short username should not be available: %v", out)
	}

	// Registration validation and case-insensitive uniqueness.
	alicePassword := "correct horse battery"
	st, _ = te.do(http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"username": "Alice", "email": "alice@users.fc-launcher.invalid", "name": "Alice", "password": "short",
	})
	expectStatus(t, "weak password sign-up", st, http.StatusBadRequest)
	st, _ = te.do(http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"username": "Alice", "email": "alice@users.fc-launcher.invalid", "name": "Alice", "password": alicePassword,
	})
	expectStatus(t, "sign-up Alice", st, http.StatusOK)
	st, out = te.do(http.MethodPost, "/api/auth/is-username-available", map[string]any{"username": "alice"})
	expectStatus(t, "username availability after sign-up", st, http.StatusOK)
	if out["available"] != false {
		t.Fatalf("alice should be taken case-insensitively: %v", out)
	}
	st, _ = te.do(http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"username": "alice", "email": "alice@users.fc-launcher.invalid", "name": "alice", "password": alicePassword,
	})
	expectStatus(t, "duplicate sign-up", st, http.StatusConflict)

	// Authenticator setup.
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/enable", map[string]any{
		"password": "wrong password", "issuer": "HLKO",
	})
	expectStatus(t, "enable TOTP with wrong password", st, http.StatusUnauthorized)
	st, out = te.do(http.MethodPost, "/api/auth/two-factor/enable", map[string]any{
		"password": alicePassword, "issuer": "HLKO",
	})
	expectStatus(t, "enable TOTP", st, http.StatusOK)
	secret, codes := parseSetup(t, out)

	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-totp", map[string]any{
		"code": wrongTOTP(t, secret), "trustDevice": false,
	})
	expectStatus(t, "verify wrong setup TOTP", st, http.StatusBadRequest)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-totp", map[string]any{
		"code": totpNow(t, secret), "trustDevice": false,
	})
	expectStatus(t, "verify setup TOTP", st, http.StatusOK)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/enable", map[string]any{
		"password": alicePassword, "issuer": "HLKO",
	})
	expectStatus(t, "enable TOTP twice", st, http.StatusBadRequest)

	// Vault endpoints.
	st, _ = te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "GET missing vault", st, http.StatusNotFound)
	wrapped := map[string]any{
		"v":   1,
		"kdf": "argon2id",
		"params": map[string]any{
			"time": 3, "memoryKiB": 65536, "threads": 4,
		},
		"salt":       "c2FsdA==",
		"nonce":      "bm9uY2U=",
		"ciphertext": "Y2lwaGVy",
	}
	st, _ = te.do(http.MethodPut, "/api/vault", map[string]any{"wrapped": wrapped})
	expectStatus(t, "PUT vault", st, http.StatusOK)
	st, out = te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "GET vault", st, http.StatusOK)
	gotWrapped, ok := out["wrapped"].(map[string]any)
	if !ok {
		t.Fatalf("wrapped is not an object: %#v", out["wrapped"])
	}
	if gotWrapped["v"] != float64(1) || gotWrapped["kdf"] != "argon2id" ||
		gotWrapped["salt"] != "c2FsdA==" || gotWrapped["ciphertext"] != "Y2lwaGVy" {
		t.Fatalf("unexpected wrapped key: %#v", gotWrapped)
	}
	params, _ := gotWrapped["params"].(map[string]any)
	if params["memoryKiB"] != float64(65536) {
		t.Fatalf("unexpected wrapped params: %#v", params)
	}
	st, _ = te.do(http.MethodPut, "/api/vault", map[string]any{"wrapped": "not-an-object"})
	expectStatus(t, "PUT malformed vault", st, http.StatusBadRequest)
	// Re-store the good vault after the malformed attempt.
	st, _ = te.do(http.MethodPut, "/api/vault", map[string]any{"wrapped": wrapped})
	expectStatus(t, "PUT vault again", st, http.StatusOK)

	// Server records.
	serverRecord := map[string]any{
		"id":          "0123456789abcdef",
		"name":        "prod-1",
		"host":        "203.0.113.5",
		"port":        22,
		"username":    "root",
		"auth":        "key",
		"fingerprint": "SHA256:abc",
		"secretEnc":   base64.StdEncoding.EncodeToString([]byte("encrypted-private-key")),
	}
	st, out = te.do(http.MethodPut, "/api/servers/0123456789abcdef", serverRecord)
	expectStatus(t, "PUT server", st, http.StatusOK)
	if out["id"] != "0123456789abcdef" {
		t.Fatalf("PUT server returned id %v", out["id"])
	}
	mismatch := maps.Clone(serverRecord)
	mismatch["id"] = "other"
	st, _ = te.do(http.MethodPut, "/api/servers/0123456789abcdef", mismatch)
	expectStatus(t, "PUT server with mismatched id", st, http.StatusBadRequest)
	badPort := maps.Clone(serverRecord)
	badPort["port"] = 0
	st, _ = te.do(http.MethodPut, "/api/servers/0123456789abcdef", badPort)
	expectStatus(t, "PUT server with bad port", st, http.StatusBadRequest)
	noSecret := maps.Clone(serverRecord)
	delete(noSecret, "secretEnc")
	st, _ = te.do(http.MethodPut, "/api/servers/0123456789abcdef", noSecret)
	expectStatus(t, "PUT server without secret", st, http.StatusBadRequest)
	st, _ = te.do(http.MethodPut, "/api/servers/bad.id", serverRecord)
	expectStatus(t, "PUT server with invalid id", st, http.StatusBadRequest)

	st, out = te.do(http.MethodGet, "/api/servers", nil)
	expectStatus(t, "GET servers", st, http.StatusOK)
	list, ok := out["servers"].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("unexpected servers list: %#v", out["servers"])
	}
	item, _ := list[0].(map[string]any)
	if item["id"] != "0123456789abcdef" || item["name"] != "prod-1" || item["host"] != "203.0.113.5" ||
		item["port"] != float64(22) || item["username"] != "root" || item["auth"] != "key" ||
		item["fingerprint"] != "SHA256:abc" || item["secretEnc"] != serverRecord["secretEnc"] {
		t.Fatalf("unexpected server record: %#v", item)
	}

	renamed := maps.Clone(serverRecord)
	renamed["name"] = "prod-renamed"
	st, _ = te.do(http.MethodPut, "/api/servers/0123456789abcdef", renamed)
	expectStatus(t, "PUT server update", st, http.StatusOK)
	st, out = te.do(http.MethodGet, "/api/servers", nil)
	expectStatus(t, "GET servers after update", st, http.StatusOK)
	list, _ = out["servers"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["name"] != "prod-renamed" {
		t.Fatalf("server update not persisted: %#v", out["servers"])
	}

	st, _ = te.do(http.MethodDelete, "/api/servers/0123456789abcdef", nil)
	expectStatus(t, "DELETE server", st, http.StatusNoContent)
	st, out = te.do(http.MethodGet, "/api/servers", nil)
	expectStatus(t, "GET servers after delete", st, http.StatusOK)
	list, ok = out["servers"].([]any)
	if !ok || len(list) != 0 {
		t.Fatalf("servers should be an empty array: %#v", out["servers"])
	}
	st, _ = te.do(http.MethodDelete, "/api/servers/0123456789abcdef", nil)
	expectStatus(t, "DELETE missing server", st, http.StatusNoContent)

	// Change password.
	st, _ = te.do(http.MethodPost, "/api/auth/change-password", map[string]any{
		"currentPassword": "wrong current", "newPassword": "new correct horse battery", "revokeOtherSessions": false,
	})
	expectStatus(t, "change password with wrong current", st, http.StatusBadRequest)
	st, _ = te.do(http.MethodPost, "/api/auth/change-password", map[string]any{
		"currentPassword": alicePassword, "newPassword": "short", "revokeOtherSessions": false,
	})
	expectStatus(t, "change password to weak", st, http.StatusBadRequest)
	alicePassword = "new correct horse battery"
	st, _ = te.do(http.MethodPost, "/api/auth/change-password", map[string]any{
		"currentPassword": "correct horse battery", "newPassword": alicePassword, "revokeOtherSessions": false,
	})
	expectStatus(t, "change password", st, http.StatusOK)
	st, _ = te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "vault after password change", st, http.StatusOK)

	// Sign out and log in again with 2FA.
	st, _ = te.do(http.MethodPost, "/api/auth/sign-out", map[string]any{})
	expectStatus(t, "sign out", st, http.StatusOK)
	st, _ = te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "vault after sign out", st, http.StatusUnauthorized)

	st, _ = te.do(http.MethodPost, "/api/auth/sign-in/username", map[string]any{
		"username": "Alice", "password": "correct horse battery",
	})
	expectStatus(t, "sign-in with old password", st, http.StatusUnauthorized)
	st, out = te.do(http.MethodPost, "/api/auth/sign-in/username", map[string]any{
		"username": "alice", "password": alicePassword,
	})
	expectStatus(t, "sign-in", st, http.StatusOK)
	if out["twoFactorRedirect"] != true {
		t.Fatalf("login must ask for the second factor: %v", out)
	}
	st, _ = te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "vault with only pending 2FA cookie", st, http.StatusUnauthorized)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-totp", map[string]any{
		"code": wrongTOTP(t, secret), "trustDevice": false,
	})
	expectStatus(t, "verify wrong login TOTP", st, http.StatusBadRequest)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-totp", map[string]any{
		"code": totpNow(t, secret), "trustDevice": false,
	})
	expectStatus(t, "verify login TOTP", st, http.StatusOK)
	st, out = te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "vault after TOTP login", st, http.StatusOK)
	if _, ok := out["wrapped"].(map[string]any); !ok {
		t.Fatalf("vault lost after login: %#v", out)
	}

	// Put back a server record so isolation can be checked with another account.
	st, _ = te.do(http.MethodPut, "/api/servers/0123456789abcdef", serverRecord)
	expectStatus(t, "recreate Alice's server", st, http.StatusOK)

	// Backup code login consumes the code.
	st, _ = te.do(http.MethodPost, "/api/auth/sign-out", map[string]any{})
	expectStatus(t, "sign out before backup login", st, http.StatusOK)
	st, out = te.do(http.MethodPost, "/api/auth/sign-in/username", map[string]any{
		"username": "ALICE", "password": alicePassword,
	})
	expectStatus(t, "sign-in for backup code", st, http.StatusOK)
	if out["twoFactorRedirect"] != true {
		t.Fatalf("login must ask for the second factor: %v", out)
	}
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-backup-code", map[string]any{
		"code": "not-a-code", "trustDevice": false,
	})
	expectStatus(t, "verify bogus backup code", st, http.StatusBadRequest)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-backup-code", map[string]any{
		"code": codes[0], "trustDevice": false,
	})
	expectStatus(t, "verify backup code", st, http.StatusOK)
	st, _ = te.do(http.MethodGet, "/api/vault", nil)
	expectStatus(t, "vault after backup code login", st, http.StatusOK)

	st, _ = te.do(http.MethodPost, "/api/auth/sign-out", map[string]any{})
	expectStatus(t, "sign out after backup login", st, http.StatusOK)
	st, _ = te.do(http.MethodPost, "/api/auth/sign-in/username", map[string]any{
		"username": "alice", "password": alicePassword,
	})
	expectStatus(t, "sign-in for used backup code", st, http.StatusOK)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-backup-code", map[string]any{
		"code": codes[0], "trustDevice": false,
	})
	expectStatus(t, "verify reused backup code", st, http.StatusBadRequest)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-backup-code", map[string]any{
		"code": codes[1], "trustDevice": false,
	})
	expectStatus(t, "verify second backup code", st, http.StatusOK)

	// The server hosts exactly one account: sign-up is closed afterwards.
	st, _ = te.do(http.MethodPost, "/api/auth/sign-out", map[string]any{})
	expectStatus(t, "sign out before second sign-up", st, http.StatusOK)
	st, out = te.do(http.MethodPost, "/api/auth/is-username-available", map[string]any{"username": "bob"})
	expectStatus(t, "username availability after setup", st, http.StatusOK)
	if out["available"] != false {
		t.Fatalf("no username may be available after setup: %v", out)
	}
	st, _ = te.do(http.MethodPost, "/api/auth/sign-up/email", map[string]any{
		"username": "bob", "email": "bob@users.fc-launcher.invalid", "name": "bob", "password": "bob's long password",
	})
	expectStatus(t, "second sign-up", st, http.StatusConflict)

	// The existing account and its data are untouched.
	st, _ = te.do(http.MethodPost, "/api/auth/sign-in/username", map[string]any{
		"username": "alice", "password": alicePassword,
	})
	expectStatus(t, "alice sign-in after sign-up lock", st, http.StatusOK)
	st, _ = te.do(http.MethodPost, "/api/auth/two-factor/verify-totp", map[string]any{
		"code": totpNow(t, secret), "trustDevice": false,
	})
	expectStatus(t, "alice verify after sign-up lock", st, http.StatusOK)
	st, out = te.do(http.MethodGet, "/api/servers", nil)
	expectStatus(t, "alice GET servers after sign-up lock", st, http.StatusOK)
	list, ok = out["servers"].([]any)
	if !ok || len(list) != 1 || list[0].(map[string]any)["id"] != "0123456789abcdef" {
		t.Fatalf("Alice's server must survive the locked sign-up: %#v", out["servers"])
	}
}

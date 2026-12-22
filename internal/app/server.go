// Package app implements the HLKO account server on top of PocketBase.
//
// It provides the Better Auth compatible authentication endpoints the launcher
// talks to (username + password + TOTP) plus the /api/vault and /api/servers
// endpoints that store each account's wrapped vault key and encrypted server
// records. All encryption and decryption of credentials happens on the client;
// the server only ever sees ciphertext.
package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

const maxRequestBody = 1 << 20

// Register installs the account server schema and routes on app.
func Register(app core.App) {
	app.OnServe().BindFunc(func(e *core.ServeEvent) error {
		// Never expose PocketBase's first-superuser installer on the public
		// URL: the server is managed through its own single-user endpoints.
		e.InstallerFunc = nil
		if err := ensureSchema(e.App); err != nil {
			return err
		}
		registerRoutes(e)
		return e.Next()
	})
}

func registerRoutes(e *core.ServeEvent) {
	s := &server{
		app:           e.App,
		loginLimiter:  newAttemptLimiter(10, 15*time.Minute),
		verifyLimiter: newAttemptLimiter(10, 15*time.Minute),
	}
	r := e.Router

	// Authentication (Better Auth compatible paths used by the launcher).
	r.POST("/api/auth/is-username-available", s.usernameAvailable)
	r.POST("/api/auth/sign-up/email", s.signUp)
	r.POST("/api/auth/sign-in/username", s.signIn)
	r.POST("/api/auth/two-factor/enable", s.enableTwoFactor)
	r.POST("/api/auth/two-factor/verify-totp", s.verifyTOTP)
	r.POST("/api/auth/two-factor/verify-backup-code", s.verifyBackupCode)
	r.POST("/api/auth/sign-out", s.signOut)
	r.POST("/api/auth/change-password", s.changePassword)

	// Launcher-specific data endpoints.
	r.GET("/api/vault", s.getVault)
	r.PUT("/api/vault", s.putVault)
	r.GET("/api/servers", s.listServers)
	r.PUT("/api/servers/{id}", s.putServer)
	r.DELETE("/api/servers/{id}", s.deleteServer)

	// Browser UI and its small JSON helper.
	r.GET("/api/web/status", s.webStatus)
	registerWebRoutes(r)
}

type server struct {
	app           core.App
	loginLimiter  *attemptLimiter
	verifyLimiter *attemptLimiter
}

func fail(e *core.RequestEvent, status int, message string) error {
	return e.JSON(status, map[string]string{"message": message})
}

func (s *server) internalError(e *core.RequestEvent, err error) error {
	s.app.Logger().Error("hlko-server request failed",
		"method", e.Request.Method,
		"path", e.Request.URL.Path,
		"error", err,
	)
	return fail(e, http.StatusInternalServerError, "internal server error")
}

// decodeJSON reads a size-limited JSON request body. It uses the standard
// encoding/json decoder so JSON fields can be kept as raw bytes.
func decodeJSON(e *core.RequestEvent, dst any) error {
	body, err := io.ReadAll(io.LimitReader(e.Request.Body, maxRequestBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxRequestBody {
		return errors.New("request body too large")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	return dec.Decode(dst)
}

// checkOrigin rejects cross-origin browser requests. The launcher sends its
// own Origin header; requests without one (curl, tests) are allowed.
func checkOrigin(e *core.RequestEvent) error {
	origin := strings.TrimSpace(e.Request.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || !strings.EqualFold(u.Host, e.Request.Host) {
		return e.ForbiddenError("cross-origin request blocked", nil)
	}
	return nil
}

// jsonFieldString returns a JSON field's raw JSON text.
func jsonFieldString(rec *core.Record, field string) string {
	switch v := rec.GetRaw(field).(type) {
	case types.JSONRaw:
		return string(v)
	case []byte:
		return string(v)
	case string:
		return v
	case nil:
		return ""
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

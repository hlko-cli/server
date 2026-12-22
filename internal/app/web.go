package app

import (
	"embed"
	"net/http"
	"strconv"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/router"
)

//go:embed web
var webAssets embed.FS

const webCSP = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; " +
	"style-src 'self'; img-src 'self' data:; connect-src 'self'; " +
	"base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// webStatus tells the browser UI which screen to show. It exposes no secrets.
func (s *server) webStatus(e *core.RequestEvent) error {
	e.Response.Header().Set("Cache-Control", "no-store")

	account, err := s.findSingleUser()
	if err != nil {
		return s.internalError(e, err)
	}
	_, signedInUser, err := s.currentSession(e)
	if err != nil {
		return s.internalError(e, err)
	}

	hasAccount := account != nil
	username := ""
	if signedInUser != nil {
		username = signedInUser.GetString("username")
	}
	return e.JSON(http.StatusOK, map[string]any{
		"hasAccount":   hasAccount,
		"setupPending": hasAccount && !account.GetBool("totpEnabled"),
		"signedIn":     signedInUser != nil,
		"totpPending":  signedInUser != nil && !signedInUser.GetBool("totpEnabled"),
		"username":     username,
	})
}

func registerWebRoutes(r *router.Router[*core.RequestEvent]) {
	files := []struct {
		urlPath string
		name    string
		ctype   string
	}{
		{"/", "web/index.html", "text/html; charset=utf-8"},
		{"/assets/app.css", "web/assets/app.css", "text/css; charset=utf-8"},
		{"/assets/app.js", "web/assets/app.js", "text/javascript; charset=utf-8"},
		{"/assets/crypto.js", "web/assets/crypto.js", "text/javascript; charset=utf-8"},
		{"/assets/argon2.umd.min.js", "web/vendor/argon2.umd.min.js", "text/javascript; charset=utf-8"},
		{"/favicon.svg", "web/assets/favicon.svg", "image/svg+xml"},
	}
	for _, f := range files {
		data, err := webAssets.ReadFile(f.name)
		if err != nil {
			panic("missing embedded web asset " + f.name + ": " + err.Error())
		}
		body, ctype := data, f.ctype
		r.GET(f.urlPath, func(e *core.RequestEvent) error {
			h := e.Response.Header()
			h.Set("Content-Type", ctype)
			h.Set("Content-Length", strconv.Itoa(len(body)))
			h.Set("Cache-Control", "no-cache")
			h.Set("Content-Security-Policy", webCSP)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("X-Frame-Options", "DENY")
			e.Response.WriteHeader(http.StatusOK)
			_, _ = e.Response.Write(body)
			return nil
		})
	}
}

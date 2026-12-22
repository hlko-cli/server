package app

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/pocketbase/pocketbase/core"
)

const (
	usersCollection    = "hlko_users"
	sessionsCollection = "hlko_sessions"
	vaultCollection    = "hlko_vault"
	serversCollection  = "hlko_servers"
)

func ensureSchema(app core.App) error {
	if err := ensureCollection(app, usersCollection, func(col *core.Collection) {
		col.Fields.Add(
			&core.TextField{Name: "username", Required: true, Min: 3, Max: 32, Pattern: `^[A-Za-z0-9._-]+$`},
			&core.TextField{Name: "usernameKey", Required: true, Max: 32, Hidden: true},
			&core.TextField{Name: "passwordHash", Required: true, Max: 500, Hidden: true},
			&core.TextField{Name: "totpSecret", Max: 128, Hidden: true},
			&core.TextField{Name: "totpPendingSecret", Max: 128, Hidden: true},
			&core.BoolField{Name: "totpEnabled"},
			&core.JSONField{Name: "backupCodes", Hidden: true},
			&core.JSONField{Name: "pendingBackupCodes", Hidden: true},
		)
		col.AddIndex("idx_hlko_users_usernameKey", true, "usernameKey", "")
	}); err != nil {
		return err
	}

	if err := ensureCollection(app, sessionsCollection, func(col *core.Collection) {
		col.Fields.Add(
			&core.TextField{Name: "tokenHash", Required: true, Max: 64, Hidden: true},
			&core.TextField{Name: "userId", Required: true, Max: 15},
			&core.TextField{Name: "kind", Required: true, Max: 16, Pattern: `^(session|2fa)$`},
			&core.NumberField{Name: "expiresAt", Required: true, OnlyInt: true},
		)
		col.AddIndex("idx_hlko_sessions_tokenHash", true, "tokenHash", "")
		col.AddIndex("idx_hlko_sessions_userId", false, "userId", "")
	}); err != nil {
		return err
	}

	// The server is single-user: there is at most one vault row and one set of
	// servers, so no record carries a userId.
	if err := ensureCollection(app, vaultCollection, func(col *core.Collection) {
		col.Fields.Add(
			&core.JSONField{Name: "wrapped", Required: true, MaxSize: maxRequestBody},
		)
	}); err != nil {
		return err
	}

	// Refuse to run against the old multi-user table instead of failing with a
	// confusing validation error on the first write.
	if col, err := app.FindCollectionByNameOrId(serversCollection); err == nil && col.Fields.GetByName("userId") != nil {
		return fmt.Errorf("data directory uses the old multi-user schema; remove it and start with a fresh one")
	}
	if err := ensureCollection(app, serversCollection, func(col *core.Collection) {
		col.Fields.Add(
			&core.TextField{Name: "serverId", Required: true, Max: 64},
			&core.TextField{Name: "name", Required: true, Max: 255},
			&core.TextField{Name: "host", Required: true, Max: 255},
			&core.NumberField{Name: "port", Required: true, OnlyInt: true},
			&core.TextField{Name: "username", Required: true, Max: 255},
			&core.TextField{Name: "auth", Required: true, Max: 16, Pattern: `^(password|key)$`},
			&core.TextField{Name: "fingerprint", Max: 255},
			&core.TextField{Name: "secretEnc", Required: true, Max: 262144, Hidden: true},
		)
		col.AddIndex("idx_hlko_servers_serverId", true, "serverId", "")
	}); err != nil {
		return err
	}

	return nil
}

func ensureCollection(app core.App, name string, build func(*core.Collection)) error {
	_, err := app.FindCollectionByNameOrId(name)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	col := core.NewBaseCollection(name)
	// Base collections keep nil API rules, so PocketBase's built-in REST API
	// never exposes them; only the handlers registered in this package and
	// superusers can read or write these tables.
	build(col)
	return app.Save(col)
}

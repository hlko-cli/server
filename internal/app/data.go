package app

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/pocketbase/dbx"
	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/types"
)

type serverRecord struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	Auth        string `json:"auth"`
	Fingerprint string `json:"fingerprint"`
	SecretEnc   []byte `json:"secretEnc"`
}

func validateServerRecord(r serverRecord) error {
	switch {
	case strings.TrimSpace(r.Name) == "":
		return errors.New("server name is required")
	case len(r.Name) > 255:
		return errors.New("server name is too long")
	case strings.TrimSpace(r.Host) == "" || strings.ContainsAny(r.Host, " /@"):
		return errors.New("host must be an IP address or hostname")
	case len(r.Host) > 255:
		return errors.New("host is too long")
	case r.Port < 1 || r.Port > 65535:
		return errors.New("port must be between 1 and 65535")
	case strings.TrimSpace(r.Username) == "":
		return errors.New("username is required")
	case len(r.Username) > 255:
		return errors.New("username is too long")
	case r.Auth != "password" && r.Auth != "key":
		return errors.New(`authentication must be "password" or "key"`)
	case len(r.Fingerprint) > 255:
		return errors.New("fingerprint is too long")
	case len(r.SecretEnc) == 0:
		return errors.New("a password or private key is required")
	case len(r.SecretEnc) > 256*1024:
		return errors.New("encrypted credentials are too large")
	}
	return nil
}

func serverFromRecord(rec *core.Record) (serverRecord, error) {
	enc, err := base64.StdEncoding.DecodeString(rec.GetString("secretEnc"))
	if err != nil {
		return serverRecord{}, fmt.Errorf("decode stored secret: %w", err)
	}
	return serverRecord{
		ID:          rec.GetString("serverId"),
		Name:        rec.GetString("name"),
		Host:        rec.GetString("host"),
		Port:        rec.GetInt("port"),
		Username:    rec.GetString("username"),
		Auth:        rec.GetString("auth"),
		Fingerprint: rec.GetString("fingerprint"),
		SecretEnc:   enc,
	}, nil
}

// findVault returns the single vault row, or (nil, nil) when none was stored yet.
func (s *server) findVault() (*core.Record, error) {
	rec, err := s.app.FindFirstRecordByFilter(vaultCollection, "id != ''", nil)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return rec, nil
}

func (s *server) getVault(e *core.RequestEvent) error {
	user, err := s.requireUser(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	rec, err := s.findVault()
	if err != nil {
		return s.internalError(e, err)
	}
	if rec == nil {
		return fail(e, http.StatusNotFound, "vault not found")
	}
	raw := strings.TrimSpace(jsonFieldString(rec, "wrapped"))
	if raw == "" {
		return fail(e, http.StatusNotFound, "vault not found")
	}
	return e.JSON(http.StatusOK, map[string]any{"wrapped": types.JSONRaw(raw)})
}

func (s *server) putVault(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	user, err := s.requireUser(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	var in struct {
		Wrapped json.RawMessage `json:"wrapped"`
	}
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	raw := bytes.TrimSpace(in.Wrapped)
	var obj map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &obj) != nil || len(obj) == 0 {
		return fail(e, http.StatusBadRequest, "wrapped vault key must be a JSON object")
	}

	rec, err := s.findVault()
	if err != nil {
		return s.internalError(e, err)
	}
	if rec == nil {
		col, err := s.app.FindCollectionByNameOrId(vaultCollection)
		if err != nil {
			return s.internalError(e, err)
		}
		rec = core.NewRecord(col)
	}
	rec.Set("wrapped", types.JSONRaw(raw))
	if err := s.app.Save(rec); err != nil {
		return s.internalError(e, err)
	}
	return e.JSON(http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) listServers(e *core.RequestEvent) error {
	user, err := s.requireUser(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	records, err := s.app.FindRecordsByFilter(serversCollection,
		"id != ''", "name", 0, 0)
	if err != nil {
		return s.internalError(e, err)
	}
	out := make([]serverRecord, 0, len(records))
	for _, rec := range records {
		sr, err := serverFromRecord(rec)
		if err != nil {
			return s.internalError(e, err)
		}
		out = append(out, sr)
	}
	return e.JSON(http.StatusOK, map[string]any{"servers": out})
}

func (s *server) putServer(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	user, err := s.requireUser(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	id := e.Request.PathValue("id")
	if !validServerID(id) {
		return fail(e, http.StatusBadRequest, "invalid server id")
	}
	var in serverRecord
	if err := decodeJSON(e, &in); err != nil {
		return fail(e, http.StatusBadRequest, "invalid request body")
	}
	if in.ID != "" && in.ID != id {
		return fail(e, http.StatusBadRequest, "record id does not match the URL")
	}
	in.ID = id
	if err := validateServerRecord(in); err != nil {
		return fail(e, http.StatusBadRequest, err.Error())
	}

	rec, err := s.app.FindFirstRecordByFilter(serversCollection,
		"serverId = {:s}", dbx.Params{"s": id})
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return s.internalError(e, err)
		}
		col, err := s.app.FindCollectionByNameOrId(serversCollection)
		if err != nil {
			return s.internalError(e, err)
		}
		rec = core.NewRecord(col)
		rec.Set("serverId", id)
	}
	rec.Set("name", in.Name)
	rec.Set("host", in.Host)
	rec.Set("port", in.Port)
	rec.Set("username", in.Username)
	rec.Set("auth", in.Auth)
	rec.Set("fingerprint", in.Fingerprint)
	rec.Set("secretEnc", base64.StdEncoding.EncodeToString(in.SecretEnc))
	if err := s.app.Save(rec); err != nil {
		return s.internalError(e, err)
	}
	return e.JSON(http.StatusOK, in)
}

func (s *server) deleteServer(e *core.RequestEvent) error {
	if err := checkOrigin(e); err != nil {
		return err
	}
	user, err := s.requireUser(e)
	if err != nil {
		return s.internalError(e, err)
	}
	if user == nil {
		return fail(e, http.StatusUnauthorized, "authentication required")
	}
	id := e.Request.PathValue("id")
	if !validServerID(id) {
		return fail(e, http.StatusBadRequest, "invalid server id")
	}
	rec, err := s.app.FindFirstRecordByFilter(serversCollection,
		"serverId = {:s}", dbx.Params{"s": id})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return e.NoContent(http.StatusNoContent)
		}
		return s.internalError(e, err)
	}
	if err := s.app.Delete(rec); err != nil {
		return s.internalError(e, err)
	}
	return e.NoContent(http.StatusNoContent)
}

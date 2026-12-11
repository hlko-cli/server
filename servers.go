package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
)

const maxServersPerUser = 500

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$`)

// Credential is the client-side-encrypted SSH password or private key (opaque to the server).
type Credential struct {
	Ciphertext string          `json:"ciphertext"`
	Nonce      string          `json:"nonce"`
	Meta       json.RawMessage `json:"meta,omitempty"`
}

type serverInput struct {
	Name            string      `json:"name"`
	Host            string      `json:"host"`
	Port            int         `json:"port"`
	Username        string      `json:"username"`
	AuthMethod      string      `json:"auth_method"`
	Credential      *Credential `json:"credential"`
	HostFingerprint string      `json:"host_fingerprint"`
}

func (in *serverInput) validate() error {
	in.Name = strings.TrimSpace(in.Name)
	in.Host = strings.TrimSpace(in.Host)
	in.Username = strings.TrimSpace(in.Username)
	in.HostFingerprint = strings.TrimSpace(in.HostFingerprint)
	bad := func(m string) error { return errf(400, "invalid_server", m) }
	if in.Name == "" || len(in.Name) > 100 {
		return bad("name is required (max 100 characters).")
	}
	if net.ParseIP(in.Host) == nil && !hostRe.MatchString(in.Host) {
		return bad("host must be a valid IP address or hostname.")
	}
	if in.Port == 0 {
		in.Port = 22
	}
	if in.Port < 1 || in.Port > 65535 {
		return bad("port must be between 1 and 65535.")
	}
	if in.Username == "" || len(in.Username) > 64 || strings.ContainsAny(in.Username, " \t\r\n\x00:@/\\") {
		return bad("username is required (max 64 characters, no spaces or special separators).")
	}
	if in.AuthMethod != "password" && in.AuthMethod != "key" {
		return bad(`auth_method must be "password" or "key".`)
	}
	if len(in.HostFingerprint) > 200 || strings.ContainsAny(in.HostFingerprint, "\r\n\x00") {
		return bad("host_fingerprint is too long or malformed.")
	}
	c := in.Credential
	if c == nil || !isEncoded(c.Ciphertext, 128<<10) || !isEncoded(c.Nonce, 1024) || !normObject(&c.Meta, 4096) {
		return bad("credential must contain encrypted base64/hex ciphertext and nonce (plaintext credentials are rejected).")
	}
	return nil
}

func (a *App) listServers(w http.ResponseWriter, r *http.Request, s *Session) error {
	rows, err := a.db.Query(`SELECT id,name FROM ssh_servers WHERE user_id=? ORDER BY name COLLATE NOCASE`, s.UserID)
	if err != nil {
		return err
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return err
		}
		out = append(out, map[string]string{"id": id, "name": name})
	}
	respond(w, 200, map[string]any{"servers": out})
	return rows.Err()
}

func (a *App) getServer(w http.ResponseWriter, r *http.Request, s *Session) error {
	var id, name, host, user, method, cred, fp string
	var port int
	var created, updated int64
	err := a.db.QueryRow(`SELECT id,name,host,port,username,auth_method,credential,host_fingerprint,created_at,updated_at
		FROM ssh_servers WHERE id=? AND user_id=?`, r.PathValue("id"), s.UserID).
		Scan(&id, &name, &host, &port, &user, &method, &cred, &fp, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return errNotFound
	} else if err != nil {
		return err
	}
	respond(w, 200, map[string]any{"server": map[string]any{
		"id": id, "name": name, "host": host, "port": port, "username": user, "auth_method": method,
		"credential": json.RawMessage(cred), "host_fingerprint": fp, "created_at": created, "updated_at": updated,
	}})
	return nil
}

func (a *App) createServer(w http.ResponseWriter, r *http.Request, s *Session) error {
	var in serverInput
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	var n int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM ssh_servers WHERE user_id=?`, s.UserID).Scan(&n); err != nil {
		return err
	}
	if n >= maxServersPerUser {
		return errf(409, "limit_reached", "Saved server limit reached.")
	}
	cred, _ := json.Marshal(in.Credential)
	id := newID()
	if _, err := a.db.Exec(`INSERT INTO ssh_servers(id,user_id,name,host,port,username,auth_method,credential,host_fingerprint,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, s.UserID, in.Name, in.Host, in.Port, in.Username, in.AuthMethod, string(cred), in.HostFingerprint, now(), now()); err != nil {
		return err
	}
	respond(w, 201, map[string]any{"id": id})
	return nil
}

func (a *App) updateServer(w http.ResponseWriter, r *http.Request, s *Session) error {
	var in serverInput
	if err := decode(w, r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	cred, _ := json.Marshal(in.Credential)
	res, err := a.db.Exec(`UPDATE ssh_servers SET name=?,host=?,port=?,username=?,auth_method=?,credential=?,host_fingerprint=?,updated_at=?
		WHERE id=? AND user_id=?`, in.Name, in.Host, in.Port, in.Username, in.AuthMethod, string(cred), in.HostFingerprint, now(), r.PathValue("id"), s.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	respond(w, 200, map[string]any{"id": r.PathValue("id"), "updated": true})
	return nil
}

func (a *App) deleteServer(w http.ResponseWriter, r *http.Request, s *Session) error {
	res, err := a.db.Exec(`DELETE FROM ssh_servers WHERE id=? AND user_id=?`, r.PathValue("id"), s.UserID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errNotFound
	}
	respond(w, 200, map[string]any{"deleted": true})
	return nil
}

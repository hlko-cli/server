// Package vault is the envelope-encryption format shared with the HLKO client.
// The server never sees a vault key; this code exists so the local admin TUI
// can re-wrap the stored (already wrapped) vault key when the password is
// changed on the server itself.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const keyLen = 32

// ErrWrongPassword is returned when the vault key cannot be unwrapped.
var ErrWrongPassword = errors.New("wrong password")

var wrapAAD = []byte("fc-launcher/vault-key/v1") // must match the client

// Params are the Argon2id cost parameters.
type Params struct {
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
}

// DefaultParams follow RFC 9106's second recommended profile.
var DefaultParams = Params{Time: 3, MemoryKiB: 64 * 1024, Threads: 4}

// WrappedKey is the vault key encrypted under a password-derived key.
type WrappedKey struct {
	Version    int    `json:"v"`
	KDF        string `json:"kdf"`
	Params     Params `json:"params"`
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Unwrap recovers the vault key using the password.
func Unwrap(password string, w WrappedKey) ([]byte, error) {
	if w.Version != 1 || w.KDF != "argon2id" {
		return nil, fmt.Errorf("unsupported vault format (version %d, kdf %q)", w.Version, w.KDF)
	}
	p := w.Params
	if p.Time < 1 || p.Time > 10 || p.MemoryKiB < 8 || p.MemoryKiB > 1<<20 || p.Threads < 1 || len(w.Salt) < 16 {
		return nil, errors.New("vault parameters out of range")
	}
	kek := argon2.IDKey([]byte(password), w.Salt, p.Time, p.MemoryKiB, p.Threads, keyLen)
	defer Zero(kek)
	aead, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	key, err := aead.Open(nil, w.Nonce, w.Ciphertext, wrapAAD)
	if err != nil {
		return nil, ErrWrongPassword
	}
	return key, nil
}

// Rewrap unwraps with the old password and wraps the same vault key with the
// new one (fresh salt and nonce).
func Rewrap(oldPassword, newPassword string, w WrappedKey) (key []byte, nw WrappedKey, err error) {
	key, err = Unwrap(oldPassword, w)
	if err != nil {
		return nil, WrappedKey{}, err
	}
	nw, err = wrap(newPassword, key, DefaultParams)
	if err != nil {
		Zero(key)
		return nil, WrappedKey{}, err
	}
	return key, nw, nil
}

func wrap(password string, key []byte, p Params) (WrappedKey, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return WrappedKey{}, err
	}
	kek := argon2.IDKey([]byte(password), salt, p.Time, p.MemoryKiB, p.Threads, keyLen)
	defer Zero(kek)
	aead, err := newGCM(kek)
	if err != nil {
		return WrappedKey{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return WrappedKey{}, err
	}
	return WrappedKey{
		Version: 1, KDF: "argon2id", Params: p, Salt: salt, Nonce: nonce,
		Ciphertext: aead.Seal(nil, nonce, key, wrapAAD),
	}, nil
}

// Wrap creates a wrapped form of key under password (used by tests).
func Wrap(password string, key []byte) (WrappedKey, error) { return wrap(password, key, DefaultParams) }

// Zero overwrites b.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != keyLen {
		return nil, errors.New("key must be 256 bits")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

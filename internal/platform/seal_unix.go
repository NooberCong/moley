//go:build unix

package platform

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Sealer encrypts with a random key kept in a file of its own, away from the
// state it protects: a copy of the state (a backup, a config sent to someone)
// gives no secrets away. Like DPAPI on Windows, it is no protection from
// programs that already run as this user.
type Sealer struct{ keyFile string }

// systemKeyFile is the service's key. The service can't write to /etc, so
// InstallService creates it.
const systemKeyFile = "/etc/moley/seal.key"

// NewSealer returns the sealer for this process's state.
func NewSealer() Sealer {
	if system {
		return Sealer{systemKeyFile}
	}
	return Sealer{userKeyFile()}
}

func userKeyFile() string {
	base := os.Getenv("XDG_DATA_HOME")
	if base == "" {
		home, _ := os.UserHomeDir()
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "moley", "seal.key")
}

// sealedPrefix marks sealed data. Without it, data is from a version that
// kept it as is (0.3.1 and older).
var sealedPrefix = []byte("moley-sealed-1:")

func (s Sealer) Seal(b []byte) ([]byte, error) {
	if err := s.ensureKey(); err != nil {
		return nil, err
	}
	aead, err := s.cipher()
	if err != nil {
		return nil, err
	}
	return aead.Seal(bytes.Clone(sealedPrefix), nil, b, nil), nil
}

func (s Sealer) Unseal(b []byte) ([]byte, error) {
	sealed, ok := bytes.CutPrefix(b, sealedPrefix)
	if !ok {
		return b, nil
	}
	aead, err := s.cipher()
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nil, sealed, nil)
}

// cipher is AES-256-GCM with a random nonce in front of each message.
func (s Sealer) cipher() (cipher.AEAD, error) {
	key, err := os.ReadFile(s.keyFile)
	if err != nil {
		return nil, fmt.Errorf("seal key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("seal key %s: %w", s.keyFile, err)
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// ensureKey creates the key if there is none yet.
func (s Sealer) ensureKey() error {
	if _, err := os.Stat(s.keyFile); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.keyFile), 0o700); err != nil {
		return err
	}
	key := make([]byte, 32)
	rand.Read(key) // never fails
	tmp := s.keyFile + ".tmp"
	if err := os.WriteFile(tmp, key, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.keyFile)
}

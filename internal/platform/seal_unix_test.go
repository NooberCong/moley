//go:build unix

package platform

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestSealer(t *testing.T) {
	secret := []byte(`{"password":"hunter2"}`)
	s := Sealer{filepath.Join(t.TempDir(), "moley", "seal.key")}
	sealed, err := s.Seal(secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("hunter2")) {
		t.Error("the secret is readable once sealed")
	}
	if got, err := s.Unseal(sealed); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("unseal: %q, %v", got, err)
	}
	other := Sealer{filepath.Join(t.TempDir(), "seal.key")}
	if _, err := other.Seal(secret); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Unseal(sealed); err == nil {
		t.Error("another machine's key opened it")
	}
	// Up to 0.3.1 secrets were stored as they are.
	if got, err := s.Unseal(secret); err != nil || !bytes.Equal(got, secret) {
		t.Errorf("state from an older version: %q, %v", got, err)
	}
}

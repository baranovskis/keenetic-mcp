//go:build windows

package secret

import (
	"errors"
	"fmt"
	"os"
	"testing"
)

// Writes to the real Credential Manager, so it runs only when asked:
// KEENETIC_TEST_KEYCHAIN=1 go test ./internal/secret/
func TestCredentialManagerRoundTrip(t *testing.T) {
	if os.Getenv("KEENETIC_TEST_KEYCHAIN") != "1" {
		t.Skip("set KEENETIC_TEST_KEYCHAIN=1 to write to the real Credential Manager")
	}
	store, err := System()
	if err != nil {
		t.Fatal(err)
	}
	account := fmt.Sprintf("selftest-%d/admin@192.0.2.1", os.Getpid())
	t.Cleanup(func() { _ = store.Delete(account) })

	if _, err := store.Get(account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing entry should be ErrNotFound, got %v", err)
	}
	for _, secret := range []string{"hunter2", `пароль "q" 's' $env:X ; & | <> %PATH% 🔑`} {
		if err := store.Set(account, secret); err != nil {
			t.Fatal(err)
		}
		got, err := store.Get(account)
		if err != nil || got != secret {
			t.Fatalf("read back %q, %v; want %q", got, err, secret)
		}
	}
	if err := store.Delete(account); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(account); err != nil {
		t.Fatalf("deleting a missing entry should succeed, got %v", err)
	}
	if _, err := store.Get(account); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestAccountNamesAreChecked(t *testing.T) {
	store := credentialManager{}
	if err := store.Set("bad name with spaces", "x"); err == nil {
		t.Fatal("an account with spaces should be refused")
	}
	if err := store.Set("default/admin@192.0.2.1", ""); err == nil {
		t.Fatal("an empty password should be refused")
	}
}

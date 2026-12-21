package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEENETIC_CONFIG_DIR", dir)

	if _, err := Load(DefaultProfile); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("want ErrNoProfile, got %v", err)
	}
	p := Profile{Host: "192.168.1.1", Login: "admin", Auth: "ndw4"}
	if err := Save(DefaultProfile, p); err != nil {
		t.Fatal(err)
	}
	if err := Save("office", Profile{Host: "https://10.0.0.1", Login: "ops"}); err != nil {
		t.Fatal(err)
	}
	got, err := Load(DefaultProfile)
	if err != nil || got != p {
		t.Fatalf("got %+v, %v", got, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil || strings.Contains(strings.ToLower(string(data)), "password") {
		t.Fatalf("the file should hold no password field: %s, %v", data, err)
	}
	if err := Remove(DefaultProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(DefaultProfile); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("after Remove: %v", err)
	}
	if _, err := Load("office"); err != nil {
		t.Fatalf("Remove took the other profile too: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "config-*.json")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestBrokenFileIsNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEENETIC_CONFIG_DIR", dir)
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"profiles": {`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(DefaultProfile); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
		t.Fatalf("want a JSON error, got %v", err)
	}
	if err := Save(DefaultProfile, Profile{Host: "192.168.1.1", Login: "admin"}); err == nil {
		t.Fatal("Save should refuse to replace a broken file")
	}
	if data, _ := os.ReadFile(path); string(data) != `{"profiles": {` {
		t.Fatalf("the broken file was changed: %s", data)
	}
}

func TestNames(t *testing.T) {
	for _, ok := range []string{"default", "home", "office-2", "a_b"} {
		if err := CheckName(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Home", "-x", "../x", "a/b", "a b", strings.Repeat("a", 33)} {
		if err := CheckName(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	for _, bad := range []string{"", "a b", "a/b", "a@b", "a:b", strings.Repeat("a", 65)} {
		if err := CheckLogin(bad); err == nil {
			t.Errorf("login %q should be refused", bad)
		}
	}
	if got := Account("home", Profile{Host: "192.168.1.1", Login: "admin"}); got != "home/admin@192.168.1.1" {
		t.Fatalf("Account = %q", got)
	}
}

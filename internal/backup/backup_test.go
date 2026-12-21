package backup_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/baranovskis/keenetic-mcp/internal/backup"
)

func TestSave(t *testing.T) {
	s := backup.Store{Dir: filepath.Join(t.TempDir(), "backups")}
	now := time.Date(2026, 12, 21, 15, 4, 5, 0, time.UTC)
	first, err := s.Save("default", []byte("system\n!\n"), now)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(first) != "20261221T150405Z-startup-config.txt" {
		t.Fatalf("name: %s", first)
	}
	second, err := s.Save("default", []byte("other\n"), now)
	if err != nil || second == first {
		t.Fatalf("a second backup in the same second must get its own file: %s, %v", second, err)
	}
	if data, _ := os.ReadFile(first); string(data) != "system\n!\n" {
		t.Fatalf("the first backup was overwritten: %q", data)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(first)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("a backup holds secrets and must be private: %v %v", info.Mode(), err)
		}
	}
	if _, err := s.Save("default", nil, now); err == nil {
		t.Fatal("an empty configuration should not become a backup")
	}
	for _, name := range []string{"", ".", "..", "../outside", "a/b"} {
		if _, err := s.Save(name, []byte("x"), now); err == nil {
			t.Errorf("profile %q should not name a folder outside the backups", name)
		}
	}
	if _, err := (backup.Store{Dir: "relative"}).Save("default", []byte("x"), now); err == nil {
		t.Fatal("a relative backup folder should be refused")
	}
}

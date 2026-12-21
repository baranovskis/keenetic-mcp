package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/baranovskis/keenetic-mcp/internal/config"
)

func TestClientIsRebuiltAfterSetup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KEENETIC_CONFIG_DIR", dir)
	t.Setenv("KEENETIC_PASSWORD", "from-env") // keeps the credential store out of the test
	t.Setenv("KEENETIC_HOST", "")
	t.Setenv("KEENETIC_LOGIN", "")
	if err := config.Save("default", config.Profile{Host: "192.168.1.1", Login: "admin"}); err != nil {
		t.Fatal(err)
	}
	get := lazyClient("default")
	ctx := context.Background()
	first, err := get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := get(ctx); again != first {
		t.Fatal("the client should be kept while the profile is unchanged, with its login cooldown")
	}

	// Setup rewrites the profile; make sure its time differs even on a coarse clock.
	if err := config.Save("default", config.Profile{Host: "192.168.1.1", Login: "admin"}); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "config.json"), later, later); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rebuilt == first {
		t.Fatal("after setup the server should log in with what setup saved")
	}
}

func TestNoSetupIsAMessageNotACrash(t *testing.T) {
	t.Setenv("KEENETIC_CONFIG_DIR", t.TempDir())
	t.Setenv("KEENETIC_HOST", "")
	t.Setenv("KEENETIC_LOGIN", "")
	_, err := lazyClient("default")(context.Background())
	if err == nil || err.Error() == "" {
		t.Fatal("want an error telling the user to run setup")
	}
}

package router_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/baranovskis/keenetic-mcp/internal/router"
	"github.com/baranovskis/keenetic-mcp/internal/routertest"
)

func client(t *testing.T, f *routertest.Fake, password, scheme string) *router.Client {
	t.Helper()
	c, err := router.New(router.Config{Host: f.Host(), Login: f.Login, Password: password, Scheme: scheme})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNDW4Login(t *testing.T) {
	f := routertest.New(t)
	c := client(t, f, f.Password, "")
	model, firmware, err := c.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.Scheme() != router.SchemeNDW4 || model == "" || firmware == "" {
		t.Fatalf("scheme %q, model %q, firmware %q", c.Scheme(), model, firmware)
	}
	if f.AuthPosts != 3 || f.BadLogins != 0 {
		t.Fatalf("auth posts %d, bad logins %d", f.AuthPosts, f.BadLogins)
	}
}

func TestNDW2Login(t *testing.T) {
	f := routertest.New(t)
	f.OfferNDW4 = false
	c := client(t, f, f.Password, "")
	if _, _, err := c.Version(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.Scheme() != router.SchemeNDW2 || f.AuthPosts != 1 {
		t.Fatalf("scheme %q, auth posts %d", c.Scheme(), f.AuthPosts)
	}
}

func TestPinnedNDW4RefusesDowngrade(t *testing.T) {
	f := routertest.New(t)
	f.OfferNDW4 = false
	c := client(t, f, f.Password, router.SchemeNDW4)
	_, err := c.Get(context.Background(), "show/version")
	var auth *router.AuthError
	if !errors.As(err, &auth) || !strings.Contains(err.Error(), "downgrade") {
		t.Fatalf("want a downgrade refusal, got %v", err)
	}
	if f.AuthPosts != 0 {
		t.Fatalf("the password went out despite the downgrade: %d auth posts", f.AuthPosts)
	}
}

func TestWrongPasswordHoldsOff(t *testing.T) {
	for _, ndw4 := range []bool{true, false} {
		f := routertest.New(t)
		f.OfferNDW4 = ndw4
		c := client(t, f, "wrong", "")
		ctx := context.Background()
		var auth *router.AuthError
		if _, err := c.Get(ctx, "show/version"); !errors.As(err, &auth) {
			t.Fatalf("ndw4=%v: want an AuthError, got %v", ndw4, err)
		}
		posts := f.AuthPosts
		if f.BadLogins != 1 {
			t.Fatalf("ndw4=%v: %d bad logins", ndw4, f.BadLogins)
		}
		_, err := c.Get(ctx, "show/version")
		if !errors.As(err, &auth) || !strings.Contains(err.Error(), "holding off") {
			t.Fatalf("ndw4=%v: want the cooldown, got %v", ndw4, err)
		}
		if f.AuthPosts != posts {
			t.Fatalf("ndw4=%v: tried again during the cooldown", ndw4)
		}
	}
}

func TestSessionExpiryLogsInAgain(t *testing.T) {
	f := routertest.New(t)
	c := client(t, f, f.Password, "")
	ctx := context.Background()
	if _, err := c.Get(ctx, "show/version"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(ctx, "show/system"); err != nil {
		t.Fatal(err)
	}
	if f.AuthPosts != 3 {
		t.Fatalf("logged in more than once: %d auth posts", f.AuthPosts)
	}
	f.Expire()
	if _, err := c.Get(ctx, "show/version"); err != nil {
		t.Fatal(err)
	}
	if f.AuthPosts != 6 {
		t.Fatalf("want one more login after expiry, got %d auth posts", f.AuthPosts)
	}
}

func TestPlainHTTPStaysOnTheLAN(t *testing.T) {
	for _, host := range []string{"203.0.113.7", "8.8.8.8:80", "[2001:db8::1]"} {
		c, err := router.New(router.Config{Host: host, Login: "admin", Password: "x"})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		_, err = c.Get(ctx, "show/version")
		cancel()
		if _, ok := errors.AsType[*router.PublicAddressError](err); !ok {
			t.Fatalf("%s: want a PublicAddressError, got %v", host, err)
		}
	}
}

func TestParseHost(t *testing.T) {
	good := map[string]string{
		"192.168.1.1":          "192.168.1.1",
		" 192.168.1.1:8080 ":   "192.168.1.1:8080", //nolint:gocritic // the spaces are the input under test
		"https://router.lan":   "https://router.lan",
		"http://192.168.1.1/":  "192.168.1.1",
		"[fd00::1]":            "[fd00::1]",
		"https://10.0.0.1:443": "https://10.0.0.1:443",
	}
	for in, want := range good {
		u, err := router.ParseHost(in)
		if err != nil || router.Address(u) != want {
			t.Errorf("ParseHost(%q) = %v, %v; want %q", in, u, err, want)
		}
	}
	for _, bad := range []string{"", "ftp://x", "http://u:p@192.168.1.1", "192.168.1.1/rci", "192.168.1.1?a=b",
		"192.168.1.1:0", "192.168.1.1:99999", "http://"} {
		if _, err := router.ParseHost(bad); err == nil {
			t.Errorf("ParseHost(%q) should fail", bad)
		}
	}
}

func TestCleanPath(t *testing.T) {
	for _, ok := range []string{"show/version", "/show/ip/hotspot", "interface/Bridge0", "show/log?max-lines=50",
		"ip/policy/", "show/interface/WifiMaster0.ap"} {
		if _, err := router.CleanPath(ok); err != nil {
			t.Errorf("CleanPath(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "../auth", "show/../../auth", "show/./x", "show version", "show/%2e%2e",
		"show\\x", "show/x#y", "http://evil/", "show//version", "show/x?y=<z>"} {
		if _, err := router.CleanPath(bad); err == nil {
			t.Errorf("CleanPath(%q) should fail", bad)
		}
	}
}

func TestStatusErrorsSurface(t *testing.T) {
	f := routertest.New(t)
	c := client(t, f, f.Password, "")
	ctx := context.Background()
	_, err := c.Get(ctx, "show/fails")
	var rci *router.RCIError
	if !errors.As(err, &rci) || rci.Message != "nope" || rci.Code != "7" {
		t.Fatalf("want the status error, got %v", err)
	}
	if _, err := c.Get(ctx, "show/missing"); !errors.As(err, &rci) {
		t.Fatalf("want a 404 RCIError, got %v", err)
	}
	if _, err := c.Post(ctx, map[string]any{"ip": map[string]any{"fail": true}}); !errors.As(err, &rci) {
		t.Fatalf("want a nested status error, got %v", err)
	}
}

func TestConfigState(t *testing.T) {
	f := routertest.New(t)
	c := client(t, f, f.Password, "")
	ctx := context.Background()
	st, err := c.ConfigState(ctx)
	if err != nil || st.Unsaved == nil || *st.Unsaved {
		t.Fatalf("fresh router should be saved: %+v, %v", st, err)
	}
	if _, err := c.Post(ctx, map[string]any{"ip": map[string]any{"name-server": "192.0.2.53"}}); err != nil {
		t.Fatal(err)
	}
	st, err = c.ConfigState(ctx)
	if err != nil || st.Unsaved == nil || !*st.Unsaved {
		t.Fatalf("after a change it should be unsaved: %+v, %v", st, err)
	}
}

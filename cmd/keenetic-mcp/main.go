// Command keenetic-mcp is an MCP server for a Keenetic router.
//
//	keenetic-mcp setup     store the router address, login and password
//	keenetic-mcp serve     run the MCP server on stdio (the default)
//	keenetic-mcp forget    remove a profile and its stored password
//	keenetic-mcp version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/baranovskis/keenetic-mcp/internal/audit"
	"github.com/baranovskis/keenetic-mcp/internal/backup"
	"github.com/baranovskis/keenetic-mcp/internal/config"
	"github.com/baranovskis/keenetic-mcp/internal/mcp"
	"github.com/baranovskis/keenetic-mcp/internal/prompt"
	"github.com/baranovskis/keenetic-mcp/internal/router"
	"github.com/baranovskis/keenetic-mcp/internal/secret"
	"github.com/baranovskis/keenetic-mcp/internal/tools"
)

// version is set at build time with -ldflags "-X main.version=v1.2.3".
var version = ""

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && (!strings.HasPrefix(args[0], "-") || args[0] == "-h" || args[0] == "--help") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve(args)
	case "setup":
		err = setup(args)
	case "forget":
		err = forget(args)
	case "backup":
		err = backupNow(args)
	case "version":
		fmt.Println(versionString())
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "keenetic-mcp:", err)
		}
		os.Exit(1)
	}
}

const usage = `keenetic-mcp: an MCP server for a Keenetic router

  keenetic-mcp setup  [--profile NAME] [--host ADDR] [--login NAME] [--password-stdin]
  keenetic-mcp serve  [--profile NAME] [--read-only] [--max-bytes N]
  keenetic-mcp backup [--profile NAME]
  keenetic-mcp forget [--profile NAME]
  keenetic-mcp version

serve is the default. The password is kept in the system credential store;
KEENETIC_PASSWORD overrides it, KEENETIC_HOST and KEENETIC_LOGIN override the
profile, KEENETIC_PROFILE names it.
`

func versionString() string {
	v := version
	if v == "" {
		if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
			v = info.Main.Version
		} else {
			v = "devel"
		}
	}
	return v
}

func defaultProfile() string {
	if p := os.Getenv("KEENETIC_PROFILE"); p != "" {
		return p
	}
	return config.DefaultProfile
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	profile := fs.String("profile", defaultProfile(), "router profile to use")
	readOnly := fs.Bool("read-only", false, "offer no tool that can change the router")
	maxBytes := fs.Int("max-bytes", 60000, "longest reply, in bytes, before it is cut")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err := config.CheckName(*profile); err != nil {
		return err
	}
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	backups, err := backupStore(dir)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "keenetic-mcp: ", log.LstdFlags)
	deps := tools.Deps{
		Client:   lazyClient(*profile),
		Profile:  *profile,
		ReadOnly: *readOnly,
		MaxBytes: *maxBytes,
		Audit:    &audit.Log{Path: filepath.Join(dir, "audit.log")},
		Backups:  backups,
	}
	server := &mcp.Server{
		Name:         "keenetic-mcp",
		Version:      versionString(),
		Instructions: tools.Instructions(*readOnly),
		Tools:        tools.All(deps),
		CallTimeout:  2 * time.Minute,
		Log:          logger,
	}
	mode := "read-write"
	if *readOnly {
		mode = "read-only"
	}
	logger.Printf("serving profile %q, %s", *profile, mode)
	// The client ends the server by closing stdin.
	return server.Serve(context.Background(), os.Stdin, os.Stdout)
}

// lazyClient logs in on the first tool call rather than at start-up, so a
// missing setup or an unreachable router becomes a message the model can
// relay instead of a server that fails to start. Failures are not kept: the
// next call tries again, after the user has had a chance to fix things.
//
// A client is kept until the profiles file changes. Setup stores the new
// password before it rewrites that file, so the next call after setup logs
// in with what setup saved, without restarting the server. Short of that the
// same client stays, and with it the wait it keeps after a refused login.
func lazyClient(profile string) func(context.Context) (*router.Client, error) {
	var mu sync.Mutex
	var client *router.Client
	var stamp time.Time
	return func(context.Context) (*router.Client, error) {
		mu.Lock()
		defer mu.Unlock()
		now := config.Stamp()
		if client != nil && now.Equal(stamp) {
			return client, nil
		}
		c, err := newClient(profile)
		if err != nil {
			return nil, err
		}
		client, stamp = c, now
		return client, nil
	}
}

const runSetup = "Ask the user to run `keenetic-mcp setup` in a terminal; the password is typed there, never in this chat."

func newClient(profile string) (*router.Client, error) {
	p, err := config.Load(profile)
	if err != nil && !errors.Is(err, config.ErrNoProfile) {
		return nil, err
	}
	cfg := router.Config{Host: p.Host, Login: p.Login, Scheme: p.Auth}
	if h := os.Getenv("KEENETIC_HOST"); h != "" {
		if h != p.Host {
			cfg.Scheme = "" // the pin belongs to the router seen at setup
		}
		cfg.Host = h
	}
	if l := os.Getenv("KEENETIC_LOGIN"); l != "" {
		cfg.Login = l
	}
	if cfg.Host == "" || cfg.Login == "" {
		return nil, fmt.Errorf("no router is set up for profile %q. %s", profile, runSetup)
	}
	cfg.Password = os.Getenv("KEENETIC_PASSWORD")
	if cfg.Password == "" {
		store, err := secret.System()
		if err != nil {
			return nil, fmt.Errorf("%w. Set KEENETIC_PASSWORD in the MCP client's configuration instead", err)
		}
		account := config.Account(profile, config.Profile{Host: cfg.Host, Login: cfg.Login})
		cfg.Password, err = store.Get(account)
		if errors.Is(err, secret.ErrNotFound) {
			return nil, fmt.Errorf("no password is stored for %s@%s. %s", cfg.Login, cfg.Host, runSetup)
		}
		if err != nil {
			// A locked keyring or a refused read: say so, rather than send
			// the user to a setup that would not help.
			return nil, fmt.Errorf("%w. Unlock %s and try again, or set KEENETIC_PASSWORD in the MCP client's configuration", err, store.Name())
		}
	}
	return router.New(cfg)
}

func setup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	profile := fs.String("profile", defaultProfile(), "name for this router")
	host := fs.String("host", "", "router address, such as 192.168.1.1 or https://192.168.1.1")
	login := fs.String("login", "", "router account")
	fromStdin := fs.Bool("password-stdin", false, "read the password from standard input instead of a prompt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if err := config.CheckName(*profile); err != nil {
		return err
	}
	store, err := secret.System()
	if err != nil {
		return fmt.Errorf("%v. Without one, set KEENETIC_HOST, KEENETIC_LOGIN and KEENETIC_PASSWORD "+
			"in the MCP client's configuration instead of running setup", err)
	}
	old, err := config.Load(*profile)
	if err != nil && !errors.Is(err, config.ErrNoProfile) {
		return err
	}

	in := prompt.New()
	if *host == "" {
		def := old.Host
		if def == "" {
			def = "192.168.1.1"
		}
		if *host, err = in.Line("Router address", def); err != nil {
			return err
		}
	}
	base, err := router.ParseHost(*host)
	if err != nil {
		return err
	}
	*host = router.Address(base)
	if *login == "" {
		def := old.Login
		if def == "" {
			def = "admin"
		}
		if *login, err = in.Line("Login", def); err != nil {
			return err
		}
	}
	if err := config.CheckLogin(*login); err != nil {
		return err
	}
	var password string
	if *fromStdin {
		password, err = in.Piped()
	} else {
		password, err = in.Hidden(fmt.Sprintf("Password for %s@%s", *login, *host))
	}
	if err != nil {
		return err
	}
	if password == "" {
		return errors.New("no password given")
	}

	// Setting up the same router again keeps the scheme it was pinned to, so
	// a downgrade staged while the password is being changed is refused too.
	// `forget` drops the pin, for a firmware that really went back to ndw2.
	pin := ""
	if old.Host == *host {
		pin = old.Auth
	}
	client, err := router.New(router.Config{Host: *host, Login: *login, Password: password, Scheme: pin})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	fmt.Fprintf(os.Stderr, "Logging in to %s...\n", *host)
	if err := client.Login(ctx); err != nil {
		return err
	}
	model, firmware, err := client.Version(ctx)
	if err != nil {
		return err
	}
	scheme := client.Scheme()
	fmt.Fprintf(os.Stderr, "Logged in with %s: %s, KeeneticOS %s.\n", scheme, model, firmware)

	p := config.Profile{Host: *host, Login: *login, Auth: scheme}
	account := config.Account(*profile, p)
	if err := store.Set(account, password); err != nil {
		return err
	}
	back, err := store.Get(account)
	if err == nil && back != password {
		err = errors.New("it returned something else")
	}
	if err != nil {
		return unstore(store, account, fmt.Errorf("%s did not give the password back as stored (%w); nothing was saved", store.Name(), err))
	}
	if err := config.Save(*profile, p); err != nil {
		return unstore(store, account, err)
	}
	if old.Host != "" {
		if prev := config.Account(*profile, old); prev != account {
			if err := store.Delete(prev); err != nil {
				// The new profile works; the old entry is only clutter.
				fmt.Fprintf(os.Stderr, "Note: the old password for %s is still in %s (%v); remove it there if you like.\n",
					prev, store.Name(), err)
			}
		}
	}
	fmt.Fprintf(os.Stderr, "Saved profile %q; the password is in %s.\n", *profile, store.Name())
	if scheme == router.SchemeNDW2 && base.Scheme == "http" {
		fmt.Fprintln(os.Stderr, "Note: this firmware only offers the older ndw2 login, whose exchange can be "+
			"cracked offline if captured. Keep using it only on a network you trust.")
	}

	exe, err := os.Executable()
	if err != nil {
		exe = "keenetic-mcp"
	}
	extra := ""
	if *profile != config.DefaultProfile {
		extra = " --profile " + *profile
	}
	fmt.Fprintf(os.Stderr, "\nTo use it in Claude Code:\n\n  claude mcp add --scope user keenetic -- %q serve%s\n\n"+
		"Add --read-only after serve for a server that cannot change anything.\n", exe, extra)
	return nil
}

// unstore takes back a password this setup stored, so a failed setup leaves
// nothing behind. If even that fails, the user is told where the entry is.
func unstore(store secret.Store, account string, cause error) error {
	if err := store.Delete(account); err != nil {
		return fmt.Errorf("%w. Removing the password from %s failed too (%w): delete the entry %q there by hand",
			cause, store.Name(), err, account)
	}
	return cause
}

// backupStore keeps backups beside config.json, under an absolute path so a
// relative KEENETIC_CONFIG_DIR does not depend on where the server started.
func backupStore(dir string) (backup.Store, error) {
	abs, err := filepath.Abs(filepath.Join(dir, "backups"))
	return backup.Store{Dir: abs}, err
}

// backupNow copies the router's saved configuration to a file, for the user
// to run without an assistant. The path goes to stdout, for scripts.
func backupNow(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	profile := fs.String("profile", defaultProfile(), "router profile to back up")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	dir, err := config.Dir()
	if err != nil {
		return err
	}
	store, err := backupStore(dir)
	if err != nil {
		return err
	}
	client, err := newClient(*profile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	text, err := client.Text(ctx, router.StartupConfig)
	if err != nil {
		return err
	}
	path, err := store.Save(*profile, []byte(text), time.Now())
	if err != nil {
		return err
	}
	fmt.Println(path)
	fmt.Fprintln(os.Stderr, "Backed up the router's saved configuration. The file holds the router's secrets "+
		"unmasked: keep it like a password file. Restore it in the router's web interface.")
	return nil
}

func forget(args []string) error {
	fs := flag.NewFlagSet("forget", flag.ContinueOnError)
	profile := fs.String("profile", defaultProfile(), "profile to remove")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p, err := config.Load(*profile)
	if errors.Is(err, config.ErrNoProfile) {
		return fmt.Errorf("there is no profile %q", *profile)
	}
	if err != nil {
		return err
	}
	store, err := secret.System()
	if err == nil {
		if err := store.Delete(config.Account(*profile, p)); err != nil {
			return err
		}
	}
	if err := config.Remove(*profile); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Removed profile %q and its stored password.\n", *profile)
	return nil
}

// Package config keeps the router profiles: an address and a login each.
// Passwords are never written here; they live in the OS credential store.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Profile is one router.
type Profile struct {
	Host  string `json:"host"`
	Login string `json:"login"`
	// Auth pins the login scheme seen at setup, so a later downgrade to the
	// weaker one is refused rather than silently accepted.
	Auth string `json:"auth,omitempty"`
}

type file struct {
	Profiles map[string]Profile `json:"profiles"`
}

// DefaultProfile is used when none is named.
const DefaultProfile = "default"

// ErrNoProfile means setup has not been run for the profile.
var ErrNoProfile = errors.New("this router has not been set up")

var (
	profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	loginName   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// CheckName validates a profile name.
func CheckName(name string) error {
	if !profileName.MatchString(name) {
		return fmt.Errorf("profile names are 1 to 32 lowercase letters, digits, '-' or '_', not %q", name)
	}
	return nil
}

// CheckLogin validates a router login.
func CheckLogin(login string) error {
	if !loginName.MatchString(login) {
		return fmt.Errorf("logins are 1 to 64 letters, digits, '.', '-' or '_', not %q", login)
	}
	return nil
}

// Account names the profile's entry in the credential store. The address is
// part of it, so pointing a profile at another router needs setup again.
func Account(name string, p Profile) string { return name + "/" + p.Login + "@" + p.Host }

// Dir is where the profiles and the audit log live. KEENETIC_CONFIG_DIR
// overrides it.
func Dir() (string, error) {
	if d := os.Getenv("KEENETIC_CONFIG_DIR"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "keenetic-mcp"), nil
}

func path() (string, error) {
	dir, err := Dir()
	return filepath.Join(dir, "config.json"), err
}

func read() (file, error) {
	f := file{Profiles: map[string]Profile{}}
	p, err := path()
	if err != nil {
		return f, err
	}
	data, err := os.ReadFile(p) // #nosec G304 -- p is this program's own config file, under Dir()
	if errors.Is(err, fs.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if err := json.Unmarshal(data, &f); err != nil {
		// Refused rather than overwritten: a broken file may still hold
		// profiles worth recovering by hand.
		return f, fmt.Errorf("%s is not valid JSON (%w); fix or delete it", p, err)
	}
	if f.Profiles == nil {
		f.Profiles = map[string]Profile{}
	}
	return f, nil
}

// Stamp changes whenever the profiles file is written, as setup and forget
// do, so a running server can tell that the login it holds may be stale.
// It is the zero time when there is no file.
func Stamp() time.Time {
	p, err := path()
	if err != nil {
		return time.Time{}
	}
	info, err := os.Stat(p)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// Load returns a profile, or ErrNoProfile.
func Load(name string) (Profile, error) {
	if err := CheckName(name); err != nil {
		return Profile{}, err
	}
	f, err := read()
	if err != nil {
		return Profile{}, err
	}
	p, ok := f.Profiles[name]
	if !ok {
		return Profile{}, ErrNoProfile
	}
	return p, nil
}

// Save adds or replaces a profile.
func Save(name string, p Profile) error {
	if err := CheckName(name); err != nil {
		return err
	}
	f, err := read()
	if err != nil {
		return err
	}
	f.Profiles[name] = p
	return write(f)
}

// Remove deletes a profile; a missing one is not an error.
func Remove(name string) error {
	f, err := read()
	if err != nil {
		return err
	}
	delete(f.Profiles, name)
	return write(f)
}

// write replaces the file in one step, so a crash leaves the old or the new
// file and never half of one.
func write(f file) error {
	p, err := path()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), "config-*.json")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(data, '\n'))
	err = errors.Join(err, tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), p)
	}
	if err != nil {
		// Leave no half-written file behind.
		return errors.Join(err, os.Remove(tmp.Name()))
	}
	return nil
}

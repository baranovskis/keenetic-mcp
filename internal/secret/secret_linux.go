//go:build linux

package secret

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// secretService talks to the Secret Service through libsecret's secret-tool,
// which takes the password on stdin: never on the command line, where other
// processes could read it.
type secretService struct{ tool string }

// The packaged location first, so a secret-tool planted earlier on PATH is
// not the one handed the password; PATH only for systems that put it elsewhere.
const packagedTool = "/usr/bin/secret-tool"

func system() (Store, error) {
	tool, err := exec.LookPath(packagedTool)
	if err != nil {
		tool, err = exec.LookPath("secret-tool")
	}
	if err != nil {
		return nil, fmt.Errorf("%w: secret-tool was not found; install libsecret-tools and run a "+
			"Secret Service such as GNOME Keyring or KWallet", ErrUnavailable)
	}
	return secretService{tool: tool}, nil
}

func (secretService) Name() string { return "the Secret Service keyring" }

func (s secretService) attributes(account string) []string {
	return []string{"service", Service, "account", account}
}

func (s secretService) Set(account, secret string) error {
	if err := check(account, secret, true); err != nil {
		return err
	}
	args := append([]string{"store", "--label", Service + " " + account}, s.attributes(account)...)
	cmd := exec.Command(s.tool, args...)
	cmd.Stdin = strings.NewReader(secret)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("the keyring refused to store the password: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (s secretService) Get(account string) (string, error) {
	if err := check(account, "", false); err != nil {
		return "", err
	}
	// secret-tool exits 1 both when nothing matches and when it fails; only a
	// failure writes to stderr. With stdout a pipe it adds no newline, so the
	// output is the password exactly as stored.
	out, err := exec.Command(s.tool, append([]string{"lookup"}, s.attributes(account)...)...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if msg := bytes.TrimSpace(exit.Stderr); len(msg) > 0 {
			return "", fmt.Errorf("could not read from the keyring: %s", msg)
		}
		if exit.ExitCode() == 1 {
			return "", ErrNotFound
		}
	}
	if err != nil {
		return "", fmt.Errorf("could not read from the keyring: %w", err)
	}
	if len(out) == 0 {
		return "", ErrNotFound
	}
	return string(out), nil
}

func (s secretService) Delete(account string) error {
	if err := check(account, "", false); err != nil {
		return err
	}
	if out, err := exec.Command(s.tool, append([]string{"clear"}, s.attributes(account)...)...).CombinedOutput(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 && len(out) == 0 {
			return nil
		}
		return fmt.Errorf("could not delete from the keyring: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

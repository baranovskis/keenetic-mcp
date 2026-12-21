//go:build darwin

package secret

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// An absolute path, so a `security` earlier on PATH is never run.
const securityTool = "/usr/bin/security"

// The password is stored hex-encoded behind this prefix. It reaches
// `security` through its interactive mode on stdin, never on the command
// line where other processes could read it, and that mode splits its input
// on spaces and quotes; hex has neither.
const hexPrefix = "keenetic-mcp-hex:"

type keychain struct{}

func system() (Store, error) {
	if _, err := exec.LookPath(securityTool); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return keychain{}, nil
}

func (keychain) Name() string { return "the macOS Keychain" }

func (keychain) Set(account, secret string) error {
	if err := check(account, secret, true); err != nil {
		return err
	}
	cmd := exec.Command(securityTool, "-i")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s%s\n",
		Service, account, hexPrefix, hex.EncodeToString([]byte(secret))))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("the Keychain refused to store the password: %v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (keychain) Get(account string) (string, error) {
	if err := check(account, "", false); err != nil {
		return "", err
	}
	out, err := exec.Command(securityTool, "find-generic-password", "-s", Service, "-a", account, "-w").Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 44 {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("could not read from the Keychain: %w", err)
	}
	value := strings.TrimSuffix(string(out), "\n")
	if !strings.HasPrefix(value, hexPrefix) {
		return "", errors.New("the Keychain entry was not written by keenetic-mcp; run setup again")
	}
	secret, err := hex.DecodeString(strings.TrimPrefix(value, hexPrefix))
	if err != nil {
		return "", errors.New("the Keychain entry is damaged; run setup again")
	}
	return string(secret), nil
}

func (keychain) Delete(account string) error {
	if err := check(account, "", false); err != nil {
		return err
	}
	err := exec.Command(securityTool, "delete-generic-password", "-s", Service, "-a", account).Run()
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && exit.ExitCode() == 44) {
		return fmt.Errorf("could not delete from the Keychain: %w", err)
	}
	return nil
}

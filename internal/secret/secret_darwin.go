//go:build darwin

package secret

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// An absolute path, so a `security` earlier on PATH is never run.
const securityTool = "/usr/bin/security"

// The password is stored hex-encoded behind this prefix. It reaches
// `security` through its interactive mode on stdin, never on the command
// line where other processes could read it, and that mode splits its input
// on spaces and quotes; hex has neither.
const hexPrefix = "keenetic-mcp-hex:"

// toolTimeout bounds each run of `security`. One waiting on a Keychain
// dialog nobody answers would otherwise hold the server for good; two
// minutes leaves time to answer it.
const toolTimeout = 2 * time.Minute

// errNoEntry is the exit status `security` gives for a missing item.
const errNoEntry = 44

type keychain struct{}

func system() (Store, error) {
	if _, err := exec.LookPath(securityTool); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return keychain{}, nil
}

func (keychain) Name() string { return "the macOS Keychain" }

// security runs the tool with fixed arguments: the account has passed check,
// and nothing goes through a shell.
func security(ctx context.Context, args ...string) *exec.Cmd {
	return exec.CommandContext(ctx, securityTool, args...) // #nosec G204 -- a fixed absolute path; arguments are argv, not a shell line
}

func notFound(err error) bool {
	exit, ok := errors.AsType[*exec.ExitError](err)
	return ok && exit.ExitCode() == errNoEntry
}

func (keychain) Set(account, secret string) error {
	if err := check(account, secret, true); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := security(ctx, "-i")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %s -a %s -w %s%s\n",
		Service, account, hexPrefix, hex.EncodeToString([]byte(secret))))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("the Keychain refused to store the password: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (keychain) Get(account string) (string, error) {
	if err := check(account, "", false); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	out, err := security(ctx, "find-generic-password", "-s", Service, "-a", account, "-w").Output()
	if notFound(err) {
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
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	if err := security(ctx, "delete-generic-password", "-s", Service, "-a", account).Run(); err != nil && !notFound(err) {
		return fmt.Errorf("could not delete from the Keychain: %w", err)
	}
	return nil
}

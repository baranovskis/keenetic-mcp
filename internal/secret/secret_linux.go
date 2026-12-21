//go:build linux

package secret

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// secretService talks to the Secret Service through libsecret's secret-tool,
// which takes the password on stdin: never on the command line, where other
// processes could read it.
type secretService struct{ tool string }

// The packaged location first, so a secret-tool planted earlier on PATH is
// not the one handed the password; PATH only for systems that put it elsewhere.
const packagedTool = "/usr/bin/secret-tool"

// toolTimeout bounds each run of secret-tool. One waiting on an unlock
// dialog nobody answers would otherwise hold the server for good; two
// minutes leaves time to answer it.
const toolTimeout = 2 * time.Minute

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

// run starts secret-tool with one subcommand and the entry's attributes.
// The tool is the one system found, the account has passed check, and
// nothing goes through a shell.
func (s secretService) run(ctx context.Context, subcommand string, extra ...string) *exec.Cmd {
	args := append([]string{subcommand}, extra...)
	return exec.CommandContext(ctx, s.tool, args...) // #nosec G204 -- the secret-tool system found; arguments are argv, not a shell line
}

func attributes(account string) []string {
	return []string{"service", Service, "account", account}
}

func (s secretService) Set(account, secret string) error {
	if err := check(account, secret, true); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := s.run(ctx, "store", append([]string{"--label", Service + " " + account}, attributes(account)...)...)
	cmd.Stdin = strings.NewReader(secret)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("the keyring refused to store the password: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

func (s secretService) Get(account string) (string, error) {
	if err := check(account, "", false); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	// secret-tool exits 1 both when nothing matches and when it fails; only a
	// failure writes to stderr. With stdout a pipe it adds no newline, so the
	// output is the password exactly as stored.
	out, err := s.run(ctx, "lookup", attributes(account)...).Output()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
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
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	if out, err := s.run(ctx, "clear", attributes(account)...).CombinedOutput(); err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 1 && len(out) == 0 {
			return nil
		}
		return fmt.Errorf("could not delete from the keyring: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

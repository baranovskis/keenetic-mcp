// Package secret keeps the router password in the operating system's
// credential store: Credential Manager on Windows, the login Keychain on
// macOS, the Secret Service (GNOME Keyring, KWallet) on Linux.
//
// There is deliberately no fallback to a file. A file the program can
// decrypt by itself is a file any program running as the same user can
// decrypt too; the OS stores at least tie the secret to the user's login.
// Without one, set KEENETIC_PASSWORD in the MCP client's configuration.
package secret

import (
	"errors"
	"fmt"
	"regexp"
)

// Service names every entry this program creates.
const Service = "keenetic-mcp"

// ErrNotFound means there is no entry for the account.
var ErrNotFound = errors.New("no password is stored for this router")

// ErrUnavailable means this system has no credential store this program can use.
var ErrUnavailable = errors.New("no system credential store is available")

// Store is one operating system's credential store.
type Store interface {
	// Name says where secrets go, for messages.
	Name() string
	Set(account, secret string) error
	Get(account string) (string, error)
	// Delete removes the entry; a missing entry is not an error.
	Delete(account string) error
}

// Accounts look like "default/admin@192.168.1.1". Restricted so no store
// interprets one as anything but a name.
var accountName = regexp.MustCompile(`^[A-Za-z0-9._@:/\[\]-]{1,200}$`)

// maxSecret matches Windows' limit on a credential blob, the smallest of the three.
const maxSecret = 2560

func check(account, secret string, needSecret bool) error {
	if !accountName.MatchString(account) {
		return fmt.Errorf("invalid account name %q", account)
	}
	if needSecret && (secret == "" || len(secret) > maxSecret) {
		return fmt.Errorf("the password must be between 1 and %d bytes", maxSecret)
	}
	return nil
}

// System returns the store for this operating system.
func System() (Store, error) { return system() }

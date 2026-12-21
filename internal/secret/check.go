//go:build windows || darwin || linux

package secret

import (
	"fmt"
	"regexp"
)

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

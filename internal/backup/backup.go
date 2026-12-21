// Package backup keeps copies of the router's saved configuration on this
// computer.
//
// A backup holds the router's secrets unmasked, Wi-Fi keys and password
// hashes included, as the file the router's web interface downloads does:
// masked, it could not be restored. So the tools return where a backup is,
// never what is in it, and the files are readable by this user alone.
package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/baranovskis/keenetic-mcp/internal/router"
)

// Store writes backups under Dir, one folder per profile.
type Store struct {
	Dir string
}

// Take downloads the router's saved configuration and keeps it. A file
// without the router's checksum line is not trusted to be the whole
// configuration, and a backup that may not restore is no backup.
func (s Store) Take(ctx context.Context, c *router.Client, profile string) (string, error) {
	text, err := c.Text(ctx, router.StartupConfig)
	if err != nil {
		return "", err
	}
	if router.SavedChecksum(text) == "" {
		return "", errors.New("the saved configuration came back without the router's checksum line, so it may not be complete")
	}
	return s.Save(profile, []byte(text), time.Now())
}

// Save writes text to a new file named for the time, and returns its path.
// An existing backup is never overwritten: a second one within the same
// second gets a numbered name.
func (s Store) Save(profile string, text []byte, now time.Time) (string, error) {
	if s.Dir == "" || !filepath.IsAbs(s.Dir) {
		// A relative folder would land wherever the server was started.
		return "", fmt.Errorf("the backup folder %q is not an absolute path", s.Dir)
	}
	if profile == "" || profile == "." || profile == ".." || filepath.Base(profile) != profile {
		return "", fmt.Errorf("the profile name %q cannot be a folder name", profile)
	}
	if len(text) == 0 {
		return "", errors.New("the router returned an empty configuration, so there is nothing to back up")
	}
	folder := filepath.Join(s.Dir, profile)
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", err
	}
	stamp := now.UTC().Format("20060102T150405Z")
	for n := 1; n <= 100; n++ {
		name := stamp + "-startup-config.txt"
		if n > 1 {
			name = fmt.Sprintf("%s-%d-startup-config.txt", stamp, n)
		}
		path := filepath.Join(folder, name)
		// O_EXCL: a file, or a link someone planted, already at this name is
		// left alone rather than written through.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a name made here, under this program's own folder
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(text)
		if err = errors.Join(err, f.Close()); err != nil {
			// A partial backup would look like a good one later.
			return "", errors.Join(err, os.Remove(path))
		}
		return path, nil
	}
	return "", fmt.Errorf("too many backups named %s already", stamp)
}

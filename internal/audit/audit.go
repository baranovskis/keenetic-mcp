// Package audit records every write this server attempts, one JSON line per
// event, so the user can see afterwards what was changed on their router and
// why. Commands are redacted before they are recorded.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is one event.
type Entry struct {
	Time     string          `json:"time"`
	Profile  string          `json:"profile"`
	Tool     string          `json:"tool"`
	Reason   string          `json:"reason,omitempty"`
	Commands json.RawMessage `json:"commands,omitempty"`
	// Outcome is one of: attempt, applied, unchanged, sent (nothing to tell
	// by, or no state read back), refused, failed, saved, not-saved, for
	// enable_fail_safe on (with nothing to save) or not-on, and for
	// confirm_changes confirmed or not-confirmed.
	Outcome string `json:"outcome"`
	Error   string `json:"error,omitempty"`
	Before  string `json:"checksum_before,omitempty"`
	After   string `json:"checksum_after,omitempty"`
	// Backup is where the saved configuration was copied before a save.
	Backup string `json:"backup,omitempty"`
}

// Log appends entries to a file.
type Log struct {
	Path string
	mu   sync.Mutex
}

// Append writes one entry. Writes are refused when the attempt cannot be
// recorded, so nothing reaches the router without a trace.
func (l *Log) Append(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Time == "" {
		e.Time = time.Now().UTC().Format(time.RFC3339)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(l.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("cannot write the audit log %s: %w", l.Path, err)
	}
	_, err = f.Write(append(line, '\n'))
	// A failed close can lose the line just written, so it fails the append too.
	return errors.Join(err, f.Close())
}

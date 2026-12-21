package router

import (
	"context"
	"encoding/json"
	"regexp"
)

// ConfigState says whether the running configuration has been saved.
type ConfigState struct {
	LastChangedAt   string `json:"last_changed_at,omitempty"`
	LastChangedBy   string `json:"last_changed_by,omitempty"`
	LastChangedVia  string `json:"last_changed_via,omitempty"`
	RunningChecksum string `json:"running_checksum,omitempty"`
	SavedChecksum   string `json:"saved_checksum,omitempty"`
	// Nil when either checksum could not be read: never a guess.
	Unsaved *bool `json:"unsaved_changes"`
}

// The router stamps the saved configuration with its checksum in a comment.
var savedChecksum = regexp.MustCompile(`(?im)^!\s*\$+\s*Md5 checksum:\s*([0-9a-f]{32})`)

// RunningChecksum moves whenever the running configuration changes.
func (c *Client) RunningChecksum(ctx context.Context) (string, error) {
	last, err := c.lastChange(ctx)
	return last["checksum"], err
}

func (c *Client) lastChange(ctx context.Context) (map[string]string, error) {
	raw, err := c.Get(ctx, "show/last-change")
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, k := range []string{"date", "user", "agent", "checksum"} {
		if s, ok := v[k].(string); ok {
			out[k] = s
		}
	}
	return out, nil
}

// ConfigState compares the running checksum with the one in the saved file.
//
// show/last-change also carries a fail-safe "unsaved" flag that reads like
// the answer and is not: it follows the fail-safe rollback timer. On
// KeeneticOS 5.1.1 it stayed false while the saved file still held the old
// configuration, so the checksums are the only signal trusted here.
func (c *Client) ConfigState(ctx context.Context) (ConfigState, error) {
	last, err := c.lastChange(ctx)
	if err != nil {
		return ConfigState{}, err
	}
	st := ConfigState{
		LastChangedAt: last["date"], LastChangedBy: last["user"], LastChangedVia: last["agent"],
		RunningChecksum: last["checksum"],
	}
	if text, err := c.Text(ctx, StartupConfig); err == nil {
		if m := savedChecksum.FindStringSubmatch(text); m != nil {
			st.SavedChecksum = m[1]
		}
	}
	if st.RunningChecksum != "" && st.SavedChecksum != "" {
		unsaved := st.RunningChecksum != st.SavedChecksum
		st.Unsaved = &unsaved
	}
	return st, nil
}

// Version reads the model and firmware, for setup to show.
func (c *Client) Version(ctx context.Context) (model, firmware string, err error) {
	raw, err := c.Get(ctx, "show/version")
	if err != nil {
		return "", "", err
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", "", err
	}
	model, _ = v["model"].(string)
	firmware, _ = v["title"].(string)
	return model, firmware, nil
}

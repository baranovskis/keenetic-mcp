package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"

	"github.com/baranovskis/keenetic-mcp/internal/textdiff"
)

// ConfigState says whether the running configuration has been saved.
type ConfigState struct {
	LastChangedAt   string `json:"last_changed_at,omitempty"`
	LastChangedBy   string `json:"last_changed_by,omitempty"`
	LastChangedVia  string `json:"last_changed_via,omitempty"`
	RunningChecksum string `json:"running_checksum,omitempty"`
	SavedChecksum   string `json:"saved_checksum,omitempty"`
	// True when the checksums differ or the two configurations' text does;
	// nil when that cannot be told: never a guess.
	Unsaved *bool `json:"unsaved_changes"`
	// Why Unsaved is what it is, when the checksums alone would mislead.
	Note string `json:"note,omitempty"`
	// Nil when the firmware reports no fail-safe state.
	FailSafe *FailSafe `json:"fail_safe,omitempty"`
}

// FailSafe is the router's fail-safe watchdog, as show/last-change reports it.
// It is off by default. Once on, it watches saves, not changes: each save
// waits for a confirmation (CommitCommand), and when the timer runs out
// without one the router reboots into the configuration saved before. So a
// change that cuts every management session off is undone once it is saved,
// because nobody can reach the router to confirm it. Seen on KeeneticOS
// 5.1.10, and the same in its web interface, which saves every change.
type FailSafe struct {
	// On means the router names an action for the timer, "reboot" once the
	// mode is on. An empty action means the mode is off.
	On     bool   `json:"on"`
	Action string `json:"action,omitempty"`
	// TimerRunning is the router's "unsaved" flag: a save is waiting for
	// confirmation, and SecondsLeft runs down to the reboot. It says nothing
	// about the running configuration; ConfigState does. A second save while
	// the timer runs does not restart it.
	TimerRunning bool `json:"timer_running"`
	SecondsLeft  int  `json:"seconds_left,omitempty"`
	// Passed on as the router reports them; their meaning is not documented.
	Rollback bool `json:"rollback,omitempty"`
	Blocked  bool `json:"blocked,omitempty"`
}

// The fail-safe timer's limits, as the CLI documents them, and the length the
// web interface always sets.
const (
	FailSafeMinSeconds     = 60
	FailSafeMaxSeconds     = 86400
	FailSafeDefaultSeconds = 180
)

// FailSafeCommand turns fail-safe mode on with a reboot timer. The firmware
// documents only the CLI form, so it goes through parse, written here from a
// checked number: no caller's text reaches the router's command parser.
func FailSafeCommand(seconds int) (map[string]any, error) {
	if seconds < FailSafeMinSeconds || seconds > FailSafeMaxSeconds {
		return nil, fmt.Errorf("the fail-safe timer must be between %d and %d seconds", FailSafeMinSeconds, FailSafeMaxSeconds)
	}
	return map[string]any{"parse": fmt.Sprintf("system configuration fail-safe timer reboot %d", seconds)}, nil
}

// CommitCommand confirms the save fail-safe is waiting on, so the router keeps
// it and stops the timer. It is the request the web interface sends for its
// confirm button (system configuration fail-safe commit).
func CommitCommand() map[string]any {
	return map[string]any{"system": map[string]any{"configuration": map[string]any{
		"fail-safe": map[string]any{"commit": map[string]any{}},
	}}}
}

// SaveCommand writes the running configuration to the saved one. With
// fail-safe on, the save then waits for CommitCommand.
func SaveCommand() map[string]any {
	return map[string]any{"system": map[string]any{"configuration": map[string]any{"save": map[string]any{}}}}
}

// LastChange is show/last-change: who changed the configuration last, its
// running checksum, and the fail-safe watchdog.
type LastChange struct {
	Date, User, Agent, Checksum string
	// Nil when the firmware reports no fail-safe state.
	FailSafe *FailSafe
}

// The router stamps the saved configuration with its checksum in a comment.
var savedChecksum = regexp.MustCompile(`(?im)^!\s*\$+\s*Md5 checksum:\s*([0-9a-f]{32})`)

// SavedChecksum is the checksum the router stamps on the saved configuration,
// or "" when the text has none.
func SavedChecksum(text string) string {
	if m := savedChecksum.FindStringSubmatch(text); len(m) == 2 {
		return m[1]
	}
	return ""
}

// RunningChecksum is the checksum show/last-change reports. On some firmware
// it moves with every change; on KeeneticOS 5.1.10 it moves only on a save.
// So a checksum that did not move proves nothing: compare the text.
func (c *Client) RunningChecksum(ctx context.Context) (string, error) {
	last, err := c.LastChange(ctx)
	return last.Checksum, err
}

// LastChange reads show/last-change. A field of another type than expected
// reads as empty, never as a guess.
func (c *Client) LastChange(ctx context.Context) (LastChange, error) {
	raw, err := c.Get(ctx, "show/last-change")
	if err != nil {
		return LastChange{}, err
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return LastChange{}, err
	}
	last := LastChange{Date: text(v["date"]), User: text(v["user"]), Agent: text(v["agent"]), Checksum: text(v["checksum"])}
	if fs, ok := v["fail-safe"].(map[string]any); ok {
		action := text(fs["action"])
		last.FailSafe = &FailSafe{
			On: action != "", Action: action,
			TimerRunning: fs["unsaved"] == true, SecondsLeft: seconds(fs["time-left"]),
			Rollback: fs["rollback"] == true, Blocked: fs["blocked"] == true,
		}
	}
	return last, nil
}

// seconds reads a count the router may send as a number or as digits.
func seconds(v any) int {
	switch t := v.(type) {
	case float64:
		if t >= 0 && t <= FailSafeMaxSeconds {
			return int(t)
		}
	case string:
		if n, err := strconv.Atoi(t); err == nil && n >= 0 && n <= FailSafeMaxSeconds {
			return n
		}
	}
	return 0
}

// ConfigState compares the running checksum with the one in the saved file.
//
// show/last-change also carries a fail-safe "unsaved" flag that reads like
// the answer and is not: it says a save waits for fail-safe confirmation. On
// KeeneticOS 5.1.1 it stayed false while the saved file still held the old
// configuration, so it is not used here.
func (c *Client) ConfigState(ctx context.Context) (ConfigState, error) {
	last, err := c.LastChange(ctx)
	if err != nil {
		return ConfigState{}, err
	}
	st := ConfigState{
		LastChangedAt: last.Date, LastChangedBy: last.User, LastChangedVia: last.Agent,
		RunningChecksum: last.Checksum, FailSafe: last.FailSafe,
	}
	saved, savedErr := c.Text(ctx, StartupConfig)
	if savedErr == nil {
		st.SavedChecksum = SavedChecksum(saved)
	}
	if st.RunningChecksum != "" && st.SavedChecksum != "" && st.RunningChecksum != st.SavedChecksum {
		st.Unsaved = new(true)
		return st, nil
	}
	// Equal checksums are not enough. The checksum show/last-change reports
	// may move only on a save, and the router changes its own running
	// configuration, registering a device that joins the network for one.
	// So the text decides, compared as config_diff compares it.
	running, runningErr := c.Text(ctx, RunningConfig)
	if err := errors.Join(savedErr, runningErr); err != nil {
		// Unknown is an answer here, not a failure: say why, and guess nothing.
		st.Note = "The configurations could not be compared, so whether anything is unsaved is unknown: " + err.Error()
		return st, nil //nolint:nilerr // unknown is the answer: Unsaved stays nil, and Note says why
	}
	differs := !slices.Equal(textdiff.Lines(saved), textdiff.Lines(running))
	st.Unsaved = &differs
	switch {
	case differs && (st.RunningChecksum == "" || st.SavedChecksum == ""):
		st.Note = "A checksum could not be read, but the running configuration's text differs from the " +
			"saved one. config_diff shows how."
	case differs:
		st.Note = "The checksums agree, but the running configuration's text differs from the saved one. The " +
			"router may move its checksum only on a save, and it also changes the configuration itself, by " +
			"registering a device for example. config_diff shows how."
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
	return text(v["model"]), text(v["title"]), nil
}

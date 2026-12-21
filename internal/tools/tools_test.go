package tools_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/baranovskis/keenetic-mcp/internal/audit"
	"github.com/baranovskis/keenetic-mcp/internal/backup"
	"github.com/baranovskis/keenetic-mcp/internal/mcp"
	"github.com/baranovskis/keenetic-mcp/internal/router"
	"github.com/baranovskis/keenetic-mcp/internal/routertest"
	"github.com/baranovskis/keenetic-mcp/internal/tools"
)

type env struct {
	fake    *routertest.Fake
	tools   map[string]mcp.Tool
	audit   string
	log     *audit.Log
	backups string
}

func newEnv(t *testing.T, readOnly bool) *env {
	t.Helper()
	f := routertest.New(t)
	c, err := router.New(router.Config{Host: f.Host(), Login: f.Login, Password: f.Password})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{fake: f, tools: map[string]mcp.Tool{}, audit: filepath.Join(t.TempDir(), "audit.log")}
	e.log = &audit.Log{Path: e.audit}
	e.backups = filepath.Join(t.TempDir(), "backups")
	deps := tools.Deps{
		Backups:  backup.Store{Dir: e.backups},
		Client:   func(context.Context) (*router.Client, error) { return c, nil },
		Profile:  "test",
		ReadOnly: readOnly,
		MaxBytes: 60000,
		Audit:    e.log,
	}
	for _, tool := range tools.All(deps) {
		e.tools[tool.Name] = tool
	}
	return e
}

func (e *env) run(t *testing.T, name, args string) (string, error) {
	t.Helper()
	tool, ok := e.tools[name]
	if !ok {
		t.Fatalf("no tool %s", name)
	}
	return tool.Run(context.Background(), json.RawMessage(args))
}

func (e *env) mustRun(t *testing.T, name, args string) string {
	t.Helper()
	out, err := e.run(t, name, args)
	if err != nil {
		t.Fatalf("%s %s: %v", name, args, err)
	}
	return out
}

func (e *env) entries(t *testing.T) []audit.Entry {
	t.Helper()
	f, err := os.Open(e.audit)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []audit.Entry
	scan := bufio.NewScanner(f)
	for scan.Scan() {
		var entry audit.Entry
		if err := json.Unmarshal(scan.Bytes(), &entry); err != nil {
			t.Fatalf("audit line is not JSON: %q", scan.Text())
		}
		out = append(out, entry)
	}
	return out
}

func outcomes(entries []audit.Entry) string {
	var s []string
	for _, e := range entries {
		s = append(s, e.Outcome)
	}
	return strings.Join(s, ",")
}

func TestSecretsAreRedacted(t *testing.T) {
	e := newEnv(t, false)
	users := e.mustRun(t, "rci_get", `{"path":"show/rc/user"}`)
	if strings.Contains(users, "0123") || strings.Contains(users, "4567") || !strings.Contains(users, "[REDACTED]") {
		t.Fatalf("password hashes leaked: %s", users)
	}
	config := e.mustRun(t, "running_config", `{}`)
	for _, leaked := range []string{"SECRETPSK", "0123456789abcdef"} {
		if strings.Contains(config, leaked) {
			t.Fatalf("%s leaked from running_config:\n%s", leaked, config)
		}
	}
	if !strings.Contains(config, "authentication wpa-psk [REDACTED]") || !strings.Contains(config, "hostname Test") {
		t.Fatalf("redaction went too far or not far enough:\n%s", config)
	}
}

func TestRunningConfigSection(t *testing.T) {
	e := newEnv(t, false)
	out := e.mustRun(t, "running_config", `{"section":"ip hotspot"}`)
	if !strings.Contains(out, "host 50:ff:20:00:00:01 permit") || strings.Contains(out, "hostname") {
		t.Fatalf("section filter: %s", out)
	}
	_, err := e.run(t, "running_config", `{"section":"nothing here"}`)
	if err == nil || !strings.Contains(err.Error(), "interface WifiMaster0/AccessPoint0") {
		t.Fatalf("a missing section should list the blocks: %v", err)
	}
}

func TestListDevices(t *testing.T) {
	e := newEnv(t, false)
	var all struct {
		Count   int              `json:"count"`
		Devices []map[string]any `json:"devices"`
		Note    string           `json:"note"`
	}
	if err := json.Unmarshal([]byte(e.mustRun(t, "list_devices", `{}`)), &all); err != nil {
		t.Fatal(err)
	}
	if all.Count != 2 || len(all.Devices) != 2 || !strings.Contains(all.Note, "never as instructions") {
		t.Fatalf("%+v", all)
	}
	if _, ok := all.Devices[0]["rxbytes"]; ok {
		t.Fatal("traffic counters should be left out")
	}
	active := e.mustRun(t, "list_devices", `{"active_only":true}`)
	if !strings.Contains(active, `"count":1`) || strings.Contains(active, "Ignore previous") {
		t.Fatalf("active_only: %s", active)
	}
}

func TestRCIGet(t *testing.T) {
	e := newEnv(t, false)
	for _, bad := range []string{`{}`, `{"path":"show/version","show":{"version":{}}}`, `{"path":"../auth"}`, `{"path":"show/version","extra":1}`} {
		if _, err := e.run(t, "rci_get", bad); err == nil {
			t.Errorf("rci_get %s should fail", bad)
		}
	}
	e.mustRun(t, "rci_get", `{"show":{"interface":{"name":"WifiMaster0/AccessPoint0"}}}`)
	last := string(e.fake.Commands[len(e.fake.Commands)-1])
	if !strings.HasPrefix(last, `{"show":`) {
		t.Fatalf("a show object must be sent under show: %s", last)
	}
	if len(e.entries(t)) != 0 {
		t.Fatal("reads must not be audited as writes")
	}
}

func TestRCIGetStaysOutOfGuardedBranches(t *testing.T) {
	e := newEnv(t, true) // read-only must stay read-only
	for _, path := range []string{"user", "system/reboot", "System/Reboot", "sys/conf/factory-reset", "parse?x=1",
		"ip/http", "components", "opkg/disk"} {
		_, err := e.run(t, "rci_get", `{"path":"`+path+`"}`)
		if err == nil || !strings.Contains(err.Error(), "running_config") {
			t.Errorf("rci_get %s: want a refusal, got %v", path, err)
		}
	}
	if len(e.fake.Reads) != 0 {
		t.Fatalf("a guarded path reached the router: %v", e.fake.Reads)
	}
	e.mustRun(t, "rci_get", `{"path":"show/version"}`)
	_, _ = e.run(t, "rci_get", `{"path":"ip/hotspot"}`) // the fake has no such node; only the request matters
	if strings.Join(e.fake.Reads, ",") != "show/version,ip/hotspot" {
		t.Fatalf("ordinary paths should still be read: %v", e.fake.Reads)
	}
}

func TestUnknownWhenTheRouterGivesNoChecksum(t *testing.T) {
	e := newEnv(t, false)
	e.fake.NoChecksum = true
	const change = `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`
	// The text still shows the change.
	if out := e.mustRun(t, "rci_command", change); !strings.Contains(out, `"configuration_changed":true`) {
		t.Fatalf("without a checksum the text should show the change: %s", out)
	}
	// Without the text as well, nothing can be told.
	e.fake.NoRunningText = true
	out := e.mustRun(t, "rci_command", change)
	if !strings.Contains(out, `"configuration_changed":null`) || !strings.Contains(out, "config_diff") {
		t.Fatalf("without checksum or text the change should be unknown, not denied: %s", out)
	}
	if got := outcomes(e.entries(t)); got != "attempt,applied,attempt,sent" {
		t.Fatalf("audit: %s", got)
	}
}

func TestRefusedCommandNeverReachesTheRouter(t *testing.T) {
	e := newEnv(t, false)
	for _, cmd := range []string{
		`{"commands":[{"user":{"name":"eve","password":"pw-in-command"}}],"reason":"add a user"}`,
		`{"commands":[{"known":{"host":{"mac":"x","name":"ok"}}},{"sys":{"conf":{"factory-reset":true}}}],"reason":"reset"}`,
		`{"commands":[{"system":"reboot"}],"reason":"reboot"}`,
		// Fail-safe is its own tool; rci_command may not touch it, in either form.
		`{"commands":[{"system":{"configuration":{"fail-safe":{"timer":{"reboot":60}}}}}],"reason":"fail-safe"}`,
		`{"commands":[{"parse":"system configuration fail-safe timer reboot 60"}],"reason":"fail-safe"}`,
	} {
		_, err := e.run(t, "rci_command", cmd)
		if err == nil || !strings.Contains(err.Error(), "web interface") {
			t.Fatalf("%s: want a refusal, got %v", cmd, err)
		}
	}
	if len(e.fake.Commands) != 0 {
		t.Fatalf("a refused command reached the router: %s", e.fake.Commands)
	}
	entries := e.entries(t)
	if outcomes(entries) != "refused,refused,refused,refused,refused" {
		t.Fatalf("audit: %s", outcomes(entries))
	}
	raw, _ := os.ReadFile(e.audit)
	if strings.Contains(string(raw), "pw-in-command") {
		t.Fatal("a password in a refused command reached the audit log")
	}
}

func TestAuditFailuresAreNotHidden(t *testing.T) {
	e := newEnv(t, false)
	// An unsaved change, so save_config has something to do.
	e.mustRun(t, "rci_command", `{"commands":[{"known":{"host":{"mac":"50:ff:20:00:00:02","name":"tv"}}}],"reason":"name"}`)
	sent := len(e.fake.Commands)
	// A directory where the log file should be: every append fails.
	e.log.Path = t.TempDir()

	_, err := e.run(t, "rci_command", `{"commands":[{"system":"reboot"}],"reason":"reboot"}`)
	if err == nil || !strings.Contains(err.Error(), "web interface") || !strings.Contains(err.Error(), "audit log") {
		t.Fatalf("a refusal should say it could not be recorded: %v", err)
	}
	_, err = e.run(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	if err == nil || !strings.Contains(err.Error(), "not sent") {
		t.Fatalf("a change that cannot be recorded should not be sent: %v", err)
	}
	if _, err := e.run(t, "save_config", `{}`); err == nil || !strings.Contains(err.Error(), "not saved") {
		t.Fatalf("a save that cannot be recorded should not run: %v", err)
	}
	if len(e.fake.Commands) != sent {
		t.Fatalf("something reached the router without a trace: %s", e.fake.Commands[sent:])
	}
}

func TestArgumentChecks(t *testing.T) {
	e := newEnv(t, false)
	many := `{"commands":[` + strings.Repeat(`{"ip":{"x":1}},`, 20) + `{"ip":{"x":1}}],"reason":"r"}`
	for _, bad := range []string{
		`{"commands":[],"reason":"r"}`,
		many,
		`{"commands":[{"ip":{"x":1}}],"reason":"  "}`,
		`{"commands":[{"ip":{"x":1}}]}`,
		`{"commands":["ip name-server 1.1.1.1"],"reason":"r"}`,
		`{"commands":[{"ip":{"x":1}}],"reason":"r","force":true}`,
	} {
		if _, err := e.run(t, "rci_command", bad); err == nil {
			t.Errorf("%.60s should be refused", bad)
		}
	}
	if len(e.fake.Commands) != 0 {
		t.Fatal("an invalid call reached the router")
	}
}

func TestApplyDiffSave(t *testing.T) {
	e := newEnv(t, false)
	if out := e.mustRun(t, "config_diff", `{}`); !strings.HasPrefix(out, "No difference") {
		t.Fatalf("fresh router: %s", out)
	}
	if out := e.mustRun(t, "save_config", `{}`); !strings.HasPrefix(out, "Nothing to save") {
		t.Fatalf("save with nothing to save: %s", out)
	}

	out := e.mustRun(t, "rci_command", `{"commands":[{"ip":{"hotspot":{"host":{"mac":"50:ff:20:00:00:02","deny":true}}}}],"reason":"block the unknown device"}`)
	var res struct {
		Changed  *bool    `json:"configuration_changed"`
		Messages []string `json:"router_messages"`
		Saved    bool     `json:"saved"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Changed == nil || !*res.Changed || res.Saved || len(res.Messages) != 1 {
		t.Fatalf("apply: %s", out)
	}
	diff := e.mustRun(t, "config_diff", `{}`)
	if !strings.Contains(diff, "@@ ip hotspot") || !strings.Contains(diff, "+     applied") {
		t.Fatalf("diff:\n%s", diff)
	}
	state := e.mustRun(t, "config_state", `{}`)
	if !strings.Contains(state, `"unsaved_changes":true`) {
		t.Fatalf("state: %s", state)
	}
	if out := e.mustRun(t, "save_config", `{}`); !strings.Contains(out, `"saved":true`) {
		t.Fatalf("save: %s", out)
	}
	if out := e.mustRun(t, "config_diff", `{}`); !strings.HasPrefix(out, "No difference") {
		t.Fatalf("after save: %s", out)
	}
	if got := outcomes(e.entries(t)); got != "attempt,applied,attempt,saved" {
		t.Fatalf("audit: %s", got)
	}
	for _, entry := range e.entries(t) {
		if entry.Profile != "test" || entry.Time == "" {
			t.Fatalf("incomplete audit entry: %+v", entry)
		}
	}
}

func TestSilentNoOpIsReported(t *testing.T) {
	e := newEnv(t, false)
	out := e.mustRun(t, "rci_command", `{"commands":[{"bogus":{"setting":1}}],"reason":"try"}`)
	if !strings.Contains(out, `"configuration_changed":false`) || !strings.Contains(out, "running_config") {
		t.Fatalf("no-op: %s", out)
	}
	if got := outcomes(e.entries(t)); got != "attempt,unchanged" {
		t.Fatalf("audit: %s", got)
	}
}

func TestRouterErrorIsReported(t *testing.T) {
	e := newEnv(t, false)
	_, err := e.run(t, "rci_command", `{"commands":[{"ip":{"fail":true}}],"reason":"break"}`)
	if err == nil || !strings.Contains(err.Error(), "unable to apply") {
		t.Fatalf("want the router's error, got %v", err)
	}
	entries := e.entries(t)
	if outcomes(entries) != "attempt,failed" || entries[1].Error == "" {
		t.Fatalf("audit: %+v", entries)
	}
}

func TestSecretsStayOutOfTheAuditLog(t *testing.T) {
	e := newEnv(t, false)
	e.mustRun(t, "rci_command", `{"commands":[{"interface":{"WifiMaster0/AccessPoint0":{"authentication":{"wpa-psk":{"psk":"NEWKEY12345"}}}}}],"reason":"rotate the Wi-Fi key"}`)
	raw, err := os.ReadFile(e.audit)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "NEWKEY12345") || !strings.Contains(string(raw), "[REDACTED]") {
		t.Fatalf("audit log: %s", raw)
	}
	if !strings.Contains(string(raw), "rotate the Wi-Fi key") {
		t.Fatal("the reason should be recorded")
	}
}

func TestReadOnlyHasNoWriteTools(t *testing.T) {
	e := newEnv(t, true)
	for name, tool := range e.tools {
		if !tool.ReadOnly {
			t.Errorf("%s is offered in read-only mode", name)
		}
	}
	if _, ok := e.tools["rci_command"]; ok {
		t.Fatal("rci_command in read-only mode")
	}
	for _, name := range []string{"save_config", "confirm_changes", "enable_fail_safe", "backup_config"} {
		if _, ok := e.tools[name]; ok {
			t.Fatalf("%s in read-only mode", name)
		}
	}
	for _, name := range []string{"rci_command", "enable_fail_safe", "confirm_changes"} {
		if strings.Contains(tools.Instructions(true), name) {
			t.Fatalf("read-only instructions mention %s", name)
		}
	}
}

func TestClientErrorsReachTheModel(t *testing.T) {
	deps := tools.Deps{
		Client: func(context.Context) (*router.Client, error) {
			return nil, errors.New("run keenetic-mcp setup")
		},
		MaxBytes: 1000,
		Audit:    &audit.Log{Path: filepath.Join(t.TempDir(), "audit.log")},
	}
	for _, tool := range tools.All(deps) {
		args := `{}`
		if tool.Name == "rci_get" {
			args = `{"path":"show/version"}`
		}
		if tool.Name == "rci_command" {
			args = `{"commands":[{"ip":{"x":1}}],"reason":"r"}`
		}
		if _, err := tool.Run(context.Background(), json.RawMessage(args)); err == nil || !strings.Contains(err.Error(), "setup") {
			t.Errorf("%s: want the client error, got %v", tool.Name, err)
		}
	}
}

func TestLongRepliesAreCut(t *testing.T) {
	f := routertest.New(t)
	c, _ := router.New(router.Config{Host: f.Host(), Login: f.Login, Password: f.Password})
	deps := tools.Deps{
		Client:   func(context.Context) (*router.Client, error) { return c, nil },
		MaxBytes: 50,
		Audit:    &audit.Log{Path: filepath.Join(t.TempDir(), "audit.log")},
	}
	for _, tool := range tools.All(deps) {
		if tool.Name == "running_config" {
			out, err := tool.Run(context.Background(), json.RawMessage(`{}`))
			if err != nil || !strings.Contains(out, "[cut at") || len(out) > 200 {
				t.Fatalf("%q, %v", out, err)
			}
			return
		}
	}
	t.Fatal("no running_config tool")
}

// KeeneticOS 5.1 keeps fail-safe outside the configuration: turning it on
// changes no line, so there is nothing to save, and the router's own report
// of the mode is what tells it worked.
func TestEnableFailSafe(t *testing.T) {
	e := newEnv(t, false)
	saved := slices.Clone(e.fake.Saved)
	out := e.mustRun(t, "enable_fail_safe", `{"seconds":300}`)
	if !strings.Contains(out, `"on":true`) || !strings.Contains(out, "300-second") ||
		!strings.Contains(out, "outside its configuration") || !strings.Contains(out, `"saved":false`) {
		t.Fatalf("want fail-safe on, with nothing to save: %s", out)
	}
	if e.fake.FailSafe != 300 || !slices.Equal(e.fake.Saved, saved) {
		t.Fatalf("the router should hold a 300-second timer and save nothing: %d", e.fake.FailSafe)
	}
	if files := e.backupFiles(t); len(files) != 0 {
		t.Fatalf("nothing saved, so no backup was needed: %v", files)
	}
	state := e.mustRun(t, "config_state", `{}`)
	if !strings.Contains(state, `"fail_safe":{"on":true,"action":"reboot","timer_running":false}`) {
		t.Fatalf("config_state should report fail-safe on: %s", state)
	}
	// Again, with it on already.
	if out := e.mustRun(t, "enable_fail_safe", `{"seconds":300}`); !strings.Contains(out, "was on already") {
		t.Fatalf("a repeat should say the mode was on: %s", out)
	}
	if got := outcomes(e.entries(t)); got != "attempt,on,attempt,on" {
		t.Fatalf("audit: %s", got)
	}
	// The default is the web interface's 180 seconds.
	e.mustRun(t, "enable_fail_safe", `{}`)
	if e.fake.FailSafe != 180 {
		t.Fatalf("default timer: %d", e.fake.FailSafe)
	}
}

// Firmware that keeps the setting as a configuration line gets it saved.
func TestEnableFailSafeSavesItWhenItIsConfiguration(t *testing.T) {
	e := newEnv(t, false)
	e.fake.FailSafeInConfig = true
	out := e.mustRun(t, "enable_fail_safe", `{"seconds":300}`)
	if !strings.Contains(out, `"saved":true`) || !strings.Contains(out, "300-second timer, and saved") {
		t.Fatalf("want fail-safe on and saved: %s", out)
	}
	// With the mode on, that save waits for a confirmation too.
	if !strings.Contains(out, `"awaiting_confirmation":true`) || !strings.Contains(out, "confirm_changes") {
		t.Fatalf("the save should wait for confirm_changes: %s", out)
	}
	if !slices.Equal(e.fake.Saved, e.fake.Running) || !slices.ContainsFunc(e.fake.Saved, func(l string) bool {
		return strings.Contains(l, "fail-safe timer reboot 300")
	}) {
		t.Fatalf("the saved configuration should hold the timer: %v", e.fake.Saved)
	}
	if got := outcomes(e.entries(t)); got != "attempt,saved" {
		t.Fatalf("audit: %s", got)
	}
}

// The command is accepted, but the router never reports the mode on.
func TestEnableFailSafeSaysWhenTheModeStaysOff(t *testing.T) {
	e := newEnv(t, false)
	e.fake.FailSafeNeverOn = true
	if out := e.mustRun(t, "enable_fail_safe", `{}`); !strings.Contains(out, "does not report fail-safe as on") {
		t.Fatalf("want the mode reported as still off: %s", out)
	}
	e.fake.NoFailSafe = true
	if out := e.mustRun(t, "enable_fail_safe", `{}`); !strings.Contains(out, "does not report fail-safe mode") {
		t.Fatalf("want an unconfirmed result when the firmware reports no mode: %s", out)
	}
	if got := outcomes(e.entries(t)); got != "attempt,not-on,attempt,sent" {
		t.Fatalf("audit: %s", got)
	}
}

func TestEnableFailSafeSavesNothingElse(t *testing.T) {
	e := newEnv(t, false)
	e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	sent := len(e.fake.Commands)
	_, err := e.run(t, "enable_fail_safe", `{}`)
	if err == nil || !strings.Contains(err.Error(), "unsaved changes") {
		t.Fatalf("want a refusal while changes are unsaved, got %v", err)
	}
	// Without the checksum, the text still shows the change.
	e.fake.NoChecksum = true
	if _, err := e.run(t, "enable_fail_safe", `{}`); err == nil || !strings.Contains(err.Error(), "unsaved changes") {
		t.Fatalf("want a refusal from the text when the checksum is missing, got %v", err)
	}
	// Without either, nothing can be told.
	e.fake.NoRunningText = true
	if _, err := e.run(t, "enable_fail_safe", `{}`); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("want a refusal when the configurations cannot be compared, got %v", err)
	}
	if len(e.fake.Commands) != sent || e.fake.FailSafe != 0 {
		t.Fatalf("nothing should have been sent: %s", e.fake.Commands[sent:])
	}
}

func TestEnableFailSafeChecksTheTimer(t *testing.T) {
	e := newEnv(t, false)
	for _, args := range []string{`{"seconds":59}`, `{"seconds":86401}`, `{"seconds":"300"}`, `{"seconds":1.5}`, `{"timer":300}`} {
		if _, err := e.run(t, "enable_fail_safe", args); err == nil {
			t.Errorf("%s should be refused", args)
		}
	}
	if len(e.fake.Commands) != 0 {
		t.Fatalf("a bad timer reached the router: %s", e.fake.Commands)
	}
}

func TestRCICommandReportsFailSafe(t *testing.T) {
	const change = `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`
	for _, tc := range []struct {
		name  string
		setup func(*testing.T, *env)
		want  string
	}{
		{"off", func(*testing.T, *env) {}, "Fail-safe mode is off"},
		{"on", func(_ *testing.T, e *env) { e.fake.FailSafe = 180 }, "watches saves, not changes"},
		{"a save waiting", func(t *testing.T, e *env) {
			t.Helper()
			e.fake.FailSafe = 180
			e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.54"}}],"reason":"dns"}`)
			e.mustRun(t, "save_config", `{}`)
		}, "180 seconds left: when the timer runs out without confirm_changes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, false)
			tc.setup(t, e)
			if out := e.mustRun(t, "rci_command", change); !strings.Contains(out, tc.want) || !strings.Contains(out, `"fail_safe"`) {
				t.Fatalf("want %q: %s", tc.want, out)
			}
		})
	}
	t.Run("not reported", func(t *testing.T) {
		e := newEnv(t, false)
		e.fake.NoFailSafe = true
		if out := e.mustRun(t, "rci_command", change); strings.Contains(out, "ail-safe") {
			t.Fatalf("firmware without fail-safe should get no fail-safe note: %s", out)
		}
	})
}

// KeeneticOS 5.1.10 moves its checksum only on a save, so a change that
// worked leaves it where it was: the text has to tell.
func TestRCICommandSeesAChangeTheChecksumMisses(t *testing.T) {
	e := newEnv(t, false)
	e.fake.SumOnSave = true
	out := e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	if !strings.Contains(out, `"configuration_changed":true`) || strings.Contains(out, "shaped wrong") {
		t.Fatalf("a change the checksum does not show should still be reported: %s", out)
	}
	if out := e.mustRun(t, "rci_command", `{"commands":[{"bogus":{"setting":1}}],"reason":"try"}`); !strings.Contains(out, `"configuration_changed":false`) {
		t.Fatalf("a no-op should still be one: %s", out)
	}
	if got := outcomes(e.entries(t)); got != "attempt,applied,attempt,unchanged" {
		t.Fatalf("audit: %s", got)
	}
}

// With fail-safe on, a save starts the timer, a second save leaves it running,
// and only confirm_changes stops it, as on KeeneticOS 5.1.10.
func TestSaveWaitsForConfirmation(t *testing.T) {
	e := newEnv(t, false)
	e.fake.FailSafe = 180
	e.fake.SumOnSave = true
	if out := e.mustRun(t, "confirm_changes", `{}`); !strings.HasPrefix(out, "Nothing to confirm") {
		t.Fatalf("nothing waits yet: %s", out)
	}
	e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	out := e.mustRun(t, "save_config", `{}`)
	if !strings.Contains(out, `"saved":true`) || !strings.Contains(out, `"awaiting_confirmation":true`) ||
		!strings.Contains(out, "180 seconds left") || !strings.Contains(out, "confirm_changes") {
		t.Fatalf("the save should wait for confirmation: %s", out)
	}
	if e.fake.FailSafeLeft() != 180 {
		t.Fatalf("the timer should run: %d", e.fake.FailSafeLeft())
	}
	if out := e.mustRun(t, "save_config", `{}`); !strings.HasPrefix(out, "Nothing to save") || !strings.Contains(out, "confirm_changes") {
		t.Fatalf("nothing to save, but the save still waits: %s", out)
	}
	e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.54"}}],"reason":"dns"}`)
	if out := e.mustRun(t, "save_config", `{}`); !strings.Contains(out, "did not restart it") {
		t.Fatalf("a second save should say the timer runs on: %s", out)
	}
	out = e.mustRun(t, "confirm_changes", `{}`)
	if !strings.Contains(out, `"confirmed":true`) || e.fake.Commits != 1 || e.fake.FailSafeLeft() != 0 {
		t.Fatalf("confirm should stop the timer: %s", out)
	}
	if state := e.mustRun(t, "config_state", `{}`); !strings.Contains(state, `"timer_running":false`) {
		t.Fatalf("the timer should be stopped: %s", state)
	}
	last := string(e.fake.Commands[len(e.fake.Commands)-1])
	if last != `{"system":{"configuration":{"fail-safe":{"commit":{}}}}}` {
		t.Fatalf("commit sent as %s", last)
	}
	if got := outcomes(e.entries(t)); got != "attempt,applied,attempt,saved,attempt,applied,attempt,saved,attempt,confirmed" {
		t.Fatalf("audit: %s", got)
	}
}

func TestConfirmSaysWhenTheTimerStillRuns(t *testing.T) {
	e := newEnv(t, false)
	e.fake.FailSafe = 180
	e.fake.CommitIgnored = true
	e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	e.mustRun(t, "save_config", `{}`)
	if out := e.mustRun(t, "confirm_changes", `{}`); !strings.Contains(out, `"confirmed":false`) || !strings.Contains(out, "web interface") {
		t.Fatalf("want the timer reported as still running: %s", out)
	}
	if got := outcomes(e.entries(t)); !strings.HasSuffix(got, "attempt,not-confirmed") {
		t.Fatalf("audit: %s", got)
	}
	e.fake.NoFailSafe = true
	if _, err := e.run(t, "confirm_changes", `{}`); err == nil || !strings.Contains(err.Error(), "does not report fail-safe") {
		t.Fatalf("without fail-safe there is nothing to confirm, got %v", err)
	}
	if _, err := e.run(t, "confirm_changes", `{"now":true}`); err == nil {
		t.Fatal("confirm_changes takes no arguments")
	}
}

// backups lists the profile's backup files, oldest first.
func (e *env) backupFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(e.backups, "test", "*-startup-config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestSaveKeepsABackupFirst(t *testing.T) {
	e := newEnv(t, false)
	before := strings.Join(e.fake.Saved, "\n")
	e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	out := e.mustRun(t, "save_config", `{}`)
	files := e.backupFiles(t)
	if len(files) != 1 || !strings.Contains(out, filepath.Base(files[0])) {
		t.Fatalf("want one backup named in the reply, got %v: %s", files, out)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	// The copy is of what was saved before, secrets included, so it can be restored.
	if !strings.Contains(string(data), before) || strings.Contains(string(data), "applied") {
		t.Fatalf("the backup should hold the configuration as it was saved before: %s", data)
	}
	if entries := e.entries(t); entries[len(entries)-1].Backup != files[0] {
		t.Fatalf("the audit log should say where the backup went: %+v", entries[len(entries)-1])
	}
}

func TestBackupConfig(t *testing.T) {
	e := newEnv(t, false)
	out := e.mustRun(t, "backup_config", `{}`)
	files := e.backupFiles(t)
	if len(files) != 1 {
		t.Fatalf("want one backup, got %v", files)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "SECRETPSK") {
		t.Fatal("a backup must keep the secrets, or it cannot be restored")
	}
	if strings.Contains(out, "SECRETPSK") {
		t.Fatalf("the reply must give the path, never the contents: %s", out)
	}
	e.mustRun(t, "backup_config", `{}`)
	if len(e.backupFiles(t)) != 2 {
		t.Fatal("a second backup must not overwrite the first")
	}
	if len(e.fake.Commands) != 0 {
		t.Fatalf("a backup must not change the router: %s", e.fake.Commands)
	}
}

func TestNoBackupNoSave(t *testing.T) {
	e := newEnv(t, false)
	e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	saved := slices.Clone(e.fake.Saved)
	// A file where the backup folder should be: no backup can be written.
	if err := os.MkdirAll(filepath.Dir(e.backups), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.backups, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := e.run(t, "save_config", `{}`)
	if err == nil || !strings.Contains(err.Error(), "backed up") {
		t.Fatalf("want the save refused without a backup, got %v", err)
	}
	if !slices.Equal(e.fake.Saved, saved) {
		t.Fatal("the router saved although no backup was made")
	}
	if got := outcomes(e.entries(t)); !strings.HasSuffix(got, "attempt,failed") {
		t.Fatalf("audit: %s", got)
	}
}

func TestEnableFailSafeBacksUpToo(t *testing.T) {
	e := newEnv(t, false)
	e.fake.FailSafeInConfig = true
	if out := e.mustRun(t, "enable_fail_safe", `{}`); !strings.Contains(out, `"backup"`) || len(e.backupFiles(t)) != 1 {
		t.Fatalf("turning fail-safe on saves, so it should back up first: %s", out)
	}
}

func TestOnlyAWholeConfigurationIsABackup(t *testing.T) {
	e := newEnv(t, false)
	e.fake.BareStartup = true
	if _, err := e.run(t, "backup_config", `{}`); err == nil || !strings.Contains(err.Error(), "checksum line") {
		t.Fatalf("want a refusal for a configuration without its checksum, got %v", err)
	}
	if files := e.backupFiles(t); len(files) != 0 {
		t.Fatalf("no backup should have been written: %v", files)
	}
}

// The router adds lines itself, a device that joins for one, without moving
// the checksum show/last-change reports: the text has to decide.
var deviceJoined = []string{`known host "laptop" b4:b5:b6:00:00:01`}

func TestConfigStateSeesChangesTheRouterMadeItself(t *testing.T) {
	e := newEnv(t, false)
	if out := e.mustRun(t, "config_state", `{}`); !strings.Contains(out, `"unsaved_changes":false`) {
		t.Fatalf("a fresh router has nothing unsaved: %s", out)
	}
	e.fake.RouterAdded = deviceJoined
	out := e.mustRun(t, "config_state", `{}`)
	if !strings.Contains(out, `"unsaved_changes":true`) || !strings.Contains(out, "changes the configuration itself") {
		t.Fatalf("want the router's own change reported as unsaved, with why: %s", out)
	}
	if diff := e.mustRun(t, "config_diff", `{}`); !strings.Contains(diff, deviceJoined[0]) {
		t.Fatalf("config_state and config_diff should agree: %s", diff)
	}
}

func TestSaveKeepsChangesTheRouterMadeItself(t *testing.T) {
	e := newEnv(t, false)
	e.fake.RouterAdded = deviceJoined
	out := e.mustRun(t, "save_config", `{}`)
	if !strings.Contains(out, `"saved":true`) || !slices.Contains(e.fake.Saved, deviceJoined[0]) {
		t.Fatalf("want the router's own change saved: %s", out)
	}
	if out := e.mustRun(t, "config_state", `{}`); !strings.Contains(out, `"unsaved_changes":false`) {
		t.Fatalf("nothing should be unsaved after the save: %s", out)
	}
}

func TestEnableFailSafeRefusesChangesTheRouterMadeItself(t *testing.T) {
	e := newEnv(t, false)
	e.fake.RouterAdded = deviceJoined
	saved := slices.Clone(e.fake.Saved)
	if _, err := e.run(t, "enable_fail_safe", `{}`); err == nil || !strings.Contains(err.Error(), "unsaved changes") {
		t.Fatalf("want a refusal, since saving would keep the router's own change too, got %v", err)
	}
	if !slices.Equal(e.fake.Saved, saved) || len(e.fake.Commands) != 0 {
		t.Fatal("nothing should have been sent or saved")
	}
}

func TestConfigStateSaysWhenAChecksumIsMissing(t *testing.T) {
	e := newEnv(t, false)
	e.fake.NoChecksum = true
	e.fake.RouterAdded = deviceJoined
	out := e.mustRun(t, "config_state", `{}`)
	if !strings.Contains(out, `"unsaved_changes":true`) || !strings.Contains(out, "A checksum could not be read") {
		t.Fatalf("want unsaved, without claiming the checksums agree: %s", out)
	}
}

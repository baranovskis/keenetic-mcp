package tools_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/baranovskis/keenetic-mcp/internal/audit"
	"github.com/baranovskis/keenetic-mcp/internal/mcp"
	"github.com/baranovskis/keenetic-mcp/internal/router"
	"github.com/baranovskis/keenetic-mcp/internal/routertest"
	"github.com/baranovskis/keenetic-mcp/internal/tools"
)

type env struct {
	fake  *routertest.Fake
	tools map[string]mcp.Tool
	audit string
}

func newEnv(t *testing.T, readOnly bool) *env {
	t.Helper()
	f := routertest.New(t)
	c, err := router.New(router.Config{Host: f.Host(), Login: f.Login, Password: f.Password})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{fake: f, tools: map[string]mcp.Tool{}, audit: filepath.Join(t.TempDir(), "audit.log")}
	deps := tools.Deps{
		Client:   func(context.Context) (*router.Client, error) { return c, nil },
		Profile:  "test",
		ReadOnly: readOnly,
		MaxBytes: 60000,
		Audit:    &audit.Log{Path: e.audit},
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
	out := e.mustRun(t, "rci_command", `{"commands":[{"ip":{"name-server":"192.0.2.53"}}],"reason":"dns"}`)
	if !strings.Contains(out, `"configuration_changed":null`) || !strings.Contains(out, "config_diff") {
		t.Fatalf("without checksums the change should be unknown, not denied: %s", out)
	}
	if got := outcomes(e.entries(t)); got != "attempt,sent" {
		t.Fatalf("audit: %s", got)
	}
}

func TestRefusedCommandNeverReachesTheRouter(t *testing.T) {
	e := newEnv(t, false)
	for _, cmd := range []string{
		`{"commands":[{"user":{"name":"eve","password":"pw-in-command"}}],"reason":"add a user"}`,
		`{"commands":[{"known":{"host":{"mac":"x","name":"ok"}}},{"sys":{"conf":{"factory-reset":true}}}],"reason":"reset"}`,
		`{"commands":[{"system":"reboot"}],"reason":"reboot"}`,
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
	if outcomes(entries) != "refused,refused,refused" {
		t.Fatalf("audit: %s", outcomes(entries))
	}
	raw, _ := os.ReadFile(e.audit)
	if strings.Contains(string(raw), "pw-in-command") {
		t.Fatal("a password in a refused command reached the audit log")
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
	if _, ok := e.tools["save_config"]; ok {
		t.Fatal("save_config in read-only mode")
	}
	if strings.Contains(tools.Instructions(true), "rci_command") {
		t.Fatal("read-only instructions mention a write tool")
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

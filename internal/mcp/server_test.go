package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type reply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

func testServer() *Server {
	return &Server{
		Name: "test", Version: "1", Instructions: "be careful",
		Tools: []Tool{
			{
				Name: "echo", Title: "Echo", ReadOnly: true, Idempotent: true,
				InputSchema: map[string]any{"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}},
				Run: func(_ context.Context, args json.RawMessage) (string, error) {
					var in struct {
						Text string `json:"text"`
					}
					if err := DecodeArgs(args, &in); err != nil {
						return "", err
					}
					return in.Text, nil
				},
			},
			{Name: "fail", Destructive: true, Run: func(context.Context, json.RawMessage) (string, error) {
				return "", errors.New("it broke")
			}},
			{Name: "panic", Run: func(context.Context, json.RawMessage) (string, error) { panic("boom") }},
		},
	}
}

// exchange sends each line and returns the replies, one per line written.
func exchange(t *testing.T, s *Server, lines ...string) []reply {
	t.Helper()
	var out bytes.Buffer
	if err := s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	var replies []reply
	for _, line := range strings.Split(strings.TrimRight(out.String(), "\n"), "\n") {
		if line == "" {
			continue
		}
		var r reply
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("reply is not one JSON object per line: %q: %v", line, err)
		}
		if r.JSONRPC != "2.0" {
			t.Fatalf("reply without jsonrpc 2.0: %q", line)
		}
		replies = append(replies, r)
	}
	return replies
}

func one(t *testing.T, lines ...string) reply {
	t.Helper()
	r := exchange(t, testServer(), lines...)
	if len(r) != 1 {
		t.Fatalf("want one reply, got %d: %+v", len(r), r)
	}
	return r[0]
}

func TestInitialize(t *testing.T) {
	for asked, want := range map[string]string{"2025-06-18": "2025-06-18", "2024-11-05": "2024-11-05", "1999-01-01": protocolVersions[0], "": protocolVersions[0]} {
		r := one(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"`+asked+`","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
		var res struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    struct {
				Tools map[string]any `json:"tools"`
			} `json:"capabilities"`
			ServerInfo   map[string]string `json:"serverInfo"`
			Instructions string            `json:"instructions"`
		}
		if err := json.Unmarshal(r.Result, &res); err != nil || r.Error != nil {
			t.Fatalf("%s: %v %+v", asked, err, r.Error)
		}
		if res.ProtocolVersion != want || res.Capabilities.Tools == nil || res.ServerInfo["name"] != "test" || res.Instructions != "be careful" {
			t.Fatalf("%s: %+v", asked, res)
		}
	}
}

func TestToolsList(t *testing.T) {
	r := one(t, `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`)
	var res struct {
		Tools []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
			Annotations map[string]any `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(r.Result, &res); err != nil || len(res.Tools) != 3 {
		t.Fatalf("%v %s", err, r.Result)
	}
	echo, fail := res.Tools[0], res.Tools[1]
	if echo.Annotations["readOnlyHint"] != true || echo.Annotations["destructiveHint"] != false || echo.Annotations["openWorldHint"] != false {
		t.Fatalf("echo annotations: %+v", echo.Annotations)
	}
	if fail.Annotations["destructiveHint"] != true || fail.Annotations["readOnlyHint"] != false {
		t.Fatalf("fail annotations: %+v", fail.Annotations)
	}
	if fail.InputSchema["type"] != "object" || fail.InputSchema["additionalProperties"] != false {
		t.Fatalf("a tool without a schema should get a closed empty object: %+v", fail.InputSchema)
	}
	if string(r.ID) != `"a"` {
		t.Fatalf("string ids must come back as sent: %s", r.ID)
	}
}

func TestErrors(t *testing.T) {
	cases := map[string]int{
		`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`:                      codeMethodNotFound,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}`: codeInvalidParams,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`:              codeInvalidParams,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"x"}`:             codeInvalidParams,
		`{not json`: codeParse,
		`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`:                  codeInvalidRequest,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`:                    codeInvalidRequest,
		`{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}`:              codeInvalidRequest,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":"x"}`: codeInvalidParams,
	}
	for line, code := range cases {
		r := one(t, line)
		if r.Error == nil || r.Error.Code != code {
			t.Errorf("%s: want error %d, got %+v", line, code, r.Error)
		}
	}
}

func TestNotificationsAndResponsesGetNoReply(t *testing.T) {
	r := exchange(t, testServer(),
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`,
		`{"jsonrpc":"2.0","id":5,"result":{}}`,
		``,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
	)
	if len(r) != 1 || string(r[0].ID) != "6" || string(r[0].Result) != "{}" {
		t.Fatalf("want only the ping answered: %+v", r)
	}
}

type callResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

func call(t *testing.T, line string) callResult {
	t.Helper()
	r := one(t, line)
	if r.Error != nil {
		t.Fatalf("%s: protocol error %+v", line, r.Error)
	}
	var res callResult
	if err := json.Unmarshal(r.Result, &res); err != nil || len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("%s: %v %s", line, err, r.Result)
	}
	return res
}

func TestToolCalls(t *testing.T) {
	if res := call(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hi\nthere"}}}`); res.IsError || res.Content[0].Text != "hi\nthere" {
		t.Fatalf("echo: %+v", res)
	}
	if res := call(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`); res.IsError || res.Content[0].Text != "" {
		t.Fatalf("missing arguments should mean none: %+v", res)
	}
	if res := call(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"txt":"typo"}}}`); !res.IsError || !strings.Contains(res.Content[0].Text, "txt") {
		t.Fatalf("an unknown argument should be refused by name: %+v", res)
	}
	if res := call(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fail"}}`); !res.IsError || res.Content[0].Text != "it broke" {
		t.Fatalf("fail: %+v", res)
	}
	if res := call(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"panic"}}`); !res.IsError || !strings.Contains(res.Content[0].Text, "boom") {
		t.Fatalf("a panic should become a tool error: %+v", res)
	}
}

func TestOversizeMessage(t *testing.T) {
	huge := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", MaxMessage) + `"}}`
	r := exchange(t, testServer(), huge, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if len(r) != 2 || r[0].Error == nil || r[0].Error.Code != codeParse || string(r[1].ID) != "2" || r[1].Error != nil {
		t.Fatalf("want the big message refused and the next one answered: %+v", r)
	}
}

func TestLastLineWithoutNewline(t *testing.T) {
	var out bytes.Buffer
	if err := testServer().Serve(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"id":1`) {
		t.Fatalf("the last request was dropped: %q", out.String())
	}
}

func TestDecodeArgs(t *testing.T) {
	var v struct {
		N json.Number `json:"n"`
	}
	if err := DecodeArgs(json.RawMessage(`{"n":12345678901234567890}`), &v); err != nil || v.N.String() != "12345678901234567890" {
		t.Fatalf("numbers should keep their digits: %v %v", v.N, err)
	}
	if err := DecodeArgs(json.RawMessage(`{"n":1} {"n":2}`), &v); err == nil {
		t.Fatal("trailing data should be refused")
	}
	if err := DecodeArgs(json.RawMessage(`null`), &v); err != nil {
		t.Fatalf("null should mean no arguments: %v", err)
	}
}

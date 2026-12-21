// Package mcp is a small Model Context Protocol server: JSON-RPC 2.0 over
// stdio, offering tools and nothing else.
//
// It is written here rather than imported. The official Go SDK also links
// OAuth, JWT, a third-party JSON encoder with hand-written assembly and a
// URI-template parser, none of which a local stdio tool server uses, and a
// router admin tool should carry as little code from as few authors as it
// can. The surface needed is four methods: initialize, ping, tools/list and
// tools/call.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"slices"
	"time"
)

// MaxMessage bounds one incoming message, so a misbehaving client cannot
// make the server buffer without limit.
const MaxMessage = 4 << 20

// Protocol versions spoken, newest first. Only the tool parts of the
// protocol are used, and those are the same across all of them.
var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// Tool is one tool. Run returns text for the model, or an error, which the
// model also sees: errors are written to tell it what to do next.
type Tool struct {
	Name        string
	Title       string
	Description string
	InputSchema map[string]any
	ReadOnly    bool
	Destructive bool
	Idempotent  bool
	Run         func(ctx context.Context, args json.RawMessage) (string, error)
}

// Server serves tools over a pair of streams.
type Server struct {
	Name         string
	Version      string
	Instructions string
	Tools        []Tool
	CallTimeout  time.Duration
	// Log receives one line per tool call: the name, the outcome and the
	// time taken. Never the arguments, which can hold a new Wi-Fi key.
	Log *log.Logger
}

const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var (
	errTooLong = errors.New("message too large")
	nullID     = json.RawMessage("null")
)

// Serve answers requests until in reaches end of file. Requests are handled
// one at a time, in order.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	tools := make(map[string]*Tool, len(s.Tools))
	for i := range s.Tools {
		tools[s.Tools[i].Name] = &s.Tools[i]
	}
	reader := bufio.NewReaderSize(in, 64<<10)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)

	for {
		line, err := readLine(reader)
		if errors.Is(err, errTooLong) {
			if err := enc.Encode(failure(nullID, codeParse, "message too large")); err != nil {
				return err
			}
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if msg := bytes.TrimSpace(line); len(msg) > 0 {
			if resp := s.handle(ctx, tools, msg); resp != nil {
				// Encode writes one line: JSON strings escape newlines.
				if err := enc.Encode(resp); err != nil {
					return err
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(line)+len(chunk) > MaxMessage {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return nil, err
			}
			return nil, errTooLong
		}
		line = append(line, chunk...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

func failure(id json.RawMessage, code int, message string) *response {
	return &response{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: message}}
}

func (s *Server) handle(ctx context.Context, tools map[string]*Tool, raw []byte) *response {
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  *string         `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return failure(nullID, codeInvalidRequest, "expected one JSON-RPC object; batches are not supported")
		}
		return failure(nullID, codeParse, "parse error")
	}
	if msg.Method == nil {
		return nil // a response: this server sends no requests, so there is nothing to match
	}
	if len(msg.ID) == 0 {
		return nil // a notification; none of them changes anything here
	}
	if !validID(msg.ID) {
		return failure(nullID, codeInvalidRequest, "the id must be a string or a number")
	}
	if msg.JSONRPC != "2.0" {
		return failure(msg.ID, codeInvalidRequest, `jsonrpc must be "2.0"`)
	}
	result, rerr := s.dispatch(ctx, tools, *msg.Method, msg.Params)
	if rerr != nil {
		return &response{JSONRPC: "2.0", ID: msg.ID, Error: rerr}
	}
	return &response{JSONRPC: "2.0", ID: msg.ID, Result: result}
}

func validID(id json.RawMessage) bool {
	switch c := id[0]; {
	case c == '"':
		return true
	case c == '-' || (c >= '0' && c <= '9'):
		return true
	}
	return false
}

func (s *Server) dispatch(ctx context.Context, tools map[string]*Tool, method string, params json.RawMessage) (any, *rpcError) {
	switch method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if len(params) > 0 {
			if err := json.Unmarshal(params, &p); err != nil {
				return nil, &rpcError{codeInvalidParams, "invalid initialize parameters"}
			}
		}
		version := protocolVersions[0]
		if slices.Contains(protocolVersions, p.ProtocolVersion) {
			version = p.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": s.Name, "version": s.Version},
			"instructions":    s.Instructions,
		}, nil
	case "ping":
		return struct{}{}, nil
	case "tools/list":
		return map[string]any{"tools": s.describe()}, nil
	case "tools/call":
		return s.call(ctx, tools, params)
	}
	return nil, &rpcError{codeMethodNotFound, "method not found: " + method}
}

func (s *Server) describe() []map[string]any {
	out := make([]map[string]any, 0, len(s.Tools))
	for _, t := range s.Tools {
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}
		}
		out = append(out, map[string]any{
			"name":        t.Name,
			"title":       t.Title,
			"description": t.Description,
			"inputSchema": schema,
			"annotations": map[string]any{
				"title":           t.Title,
				"readOnlyHint":    t.ReadOnly,
				"destructiveHint": t.Destructive,
				"idempotentHint":  t.Idempotent,
				"openWorldHint":   false,
			},
		})
	}
	return out
}

func (s *Server) call(ctx context.Context, tools map[string]*Tool, params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return nil, &rpcError{codeInvalidParams, "tools/call needs a tool name"}
	}
	tool, ok := tools[p.Name]
	if !ok {
		return nil, &rpcError{codeInvalidParams, "unknown tool: " + p.Name}
	}
	if s.CallTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.CallTimeout)
		defer cancel()
	}
	start := time.Now()
	text, err := run(ctx, tool, p.Arguments)
	if s.Log != nil {
		outcome := "ok"
		if err != nil {
			outcome = "error"
		}
		s.Log.Printf("%s: %s in %s", tool.Name, outcome, time.Since(start).Round(time.Millisecond))
	}
	if err != nil {
		text = err.Error()
	}
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": err != nil,
	}, nil
}

func run(ctx context.Context, t *Tool, args json.RawMessage) (text string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error in %s: %v", t.Name, r)
		}
	}()
	return t.Run(ctx, args)
}

// DecodeArgs reads tool arguments strictly: an unknown or misspelt argument
// is refused rather than silently dropped.
func DecodeArgs(raw json.RawMessage, v any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, nullID) {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %v", err)
	}
	if dec.More() {
		return errors.New("invalid arguments: more than one JSON value")
	}
	return nil
}

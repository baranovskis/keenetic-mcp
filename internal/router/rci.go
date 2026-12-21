package router

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// RCIError is a refusal from the router: an HTTP error, or an error status
// inside a 200 response, which is where the router usually puts them.
type RCIError struct {
	Path    string
	Code    string
	Ident   string
	Message string
}

func (e *RCIError) Error() string {
	msg := fmt.Sprintf("the router rejected %s: %s", e.Path, e.Message)
	if e.Code != "" {
		msg += fmt.Sprintf(" (code %s, %s)", e.Code, e.Ident)
	}
	return msg
}

// Status is one entry of a `status` block in an RCI response.
type Status struct {
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Ident   string `json:"ident,omitempty"`
	Message string `json:"message,omitempty"`
}

var rciPath = regexp.MustCompile(`^[A-Za-z0-9_-]+(/[A-Za-z0-9_.-]+)*/?(\?[A-Za-z0-9_.=&-]*)?$`)

// CleanPath checks a path under /rci/. Segments are plain names, so nothing
// can climb out of /rci/ to /auth or anywhere else on the router.
func CleanPath(path string) (string, error) {
	p := strings.TrimLeft(strings.TrimSpace(path), "/")
	if p == "" {
		return "", fmt.Errorf("the path is empty; give one such as show/version")
	}
	if !rciPath.MatchString(p) {
		return "", fmt.Errorf("the path %q may only hold letters, digits, '-', '_', '.' and '/', "+
			"plus an optional ?key=value query", path)
	}
	for _, seg := range strings.Split(strings.SplitN(p, "?", 2)[0], "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("the path %q may not contain . or .. segments", path)
		}
	}
	return p, nil
}

// Get reads a path under /rci/: "show/..." for state, anything else for the
// running configuration.
func (c *Client) Get(ctx context.Context, path string) (json.RawMessage, error) {
	clean, err := CleanPath(path)
	if err != nil {
		return nil, err
	}
	res, err := c.do(ctx, http.MethodGet, "/rci/"+clean, nil)
	if err != nil {
		return nil, err
	}
	return parseRCI(res, clean)
}

// Post sends a command object, or an array of them, to /rci/.
func (c *Client) Post(ctx context.Context, command any) (json.RawMessage, error) {
	body, err := json.Marshal(command)
	if err != nil {
		return nil, err
	}
	res, err := c.do(ctx, http.MethodPost, "/rci/", body)
	if err != nil {
		return nil, err
	}
	return parseRCI(res, "the command")
}

// Configuration files served as CLI text.
const (
	StartupConfig = "/ci/startup-config.txt"
	RunningConfig = "/ci/running-config.txt"
)

// Text reads the saved or the running configuration as CLI text.
func (c *Client) Text(ctx context.Context, file string) (string, error) {
	if file != StartupConfig && file != RunningConfig {
		return "", fmt.Errorf("unknown configuration file %q", file)
	}
	res, err := c.do(ctx, http.MethodGet, file, nil)
	if err != nil {
		return "", err
	}
	if res.status != http.StatusOK {
		return "", &RCIError{Path: file, Message: fmt.Sprintf("HTTP %d", res.status)}
	}
	return string(res.body), nil
}

func parseRCI(res *response, path string) (json.RawMessage, error) {
	if res.status == http.StatusNotFound {
		return nil, &RCIError{Path: path, Message: "this path does not exist on this firmware"}
	}
	if res.status != http.StatusOK {
		return nil, &RCIError{Path: path, Message: fmt.Sprintf("HTTP %d: %s", res.status, snippet(res.body))}
	}
	body := bytes.TrimSpace(res.body)
	if !json.Valid(body) {
		// A few endpoints, such as show/netfilter, answer in plain text.
		text, _ := json.Marshal(string(res.body))
		return text, nil
	}
	for _, s := range Statuses(body) {
		if s.Status == "error" {
			return nil, &RCIError{Path: path, Code: s.Code, Ident: s.Ident, Message: s.Message}
		}
	}
	return body, nil
}

// Statuses collects every `status` block in a response, however deep. The
// router answers HTTP 200 and puts failures there, sometimes several levels
// down; a successful write uses the same shape with status "message".
func Statuses(raw json.RawMessage) []Status {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	var found []Status
	var walk func(any)
	walk = func(node any) {
		switch t := node.(type) {
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			if block, ok := t["status"].([]any); ok {
				for _, entry := range block {
					if m, ok := entry.(map[string]any); ok {
						if status, ok := m["status"].(string); ok {
							found = append(found, Status{
								Status: status, Code: fmt.Sprint(orEmpty(m["code"])),
								Ident: fmt.Sprint(orEmpty(m["ident"])), Message: fmt.Sprint(orEmpty(m["message"])),
							})
						}
					}
				}
			}
			for key, child := range t {
				if key != "status" {
					walk(child)
				}
			}
		}
	}
	walk(v)
	return found
}

func orEmpty(v any) any {
	if v == nil {
		return ""
	}
	return v
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

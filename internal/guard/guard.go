// Package guard decides which configuration commands this server sends.
//
// It is a second line of defence, not the first: every write is a tool call
// the MCP client should ask the user to approve. What it adds is a floor no
// conversation can talk its way below. Whatever the model is told, by the
// user or by text it read on the router, it cannot change who may log in,
// open the router to the internet, install code on it, or wipe it.
package guard

import (
	"fmt"
	"strings"
)

// Rule is a configuration branch no tool may write.
type Rule struct {
	Path []string
	Why  string
}

// Rules is the floor. RCI mirrors the CLI, so these are CLI paths.
var Rules = []Rule{
	{[]string{"user"}, "accounts, passwords and their rights"},
	{[]string{"system", "configuration"}, "factory reset and restoring configurations (saving is the save_config tool)"},
	{[]string{"system", "reboot"}, "rebooting, which also throws away unsaved changes"},
	{[]string{"system", "firmware"}, "firmware updates"},
	{[]string{"components"}, "installing and removing firmware components"},
	{[]string{"opkg"}, "Entware packages, which run arbitrary code on the router"},
	{[]string{"ip", "http"}, "who can reach the web interface, and on which port"},
	{[]string{"ip", "ssh"}, "SSH access to the router"},
	{[]string{"ip", "telnet"}, "Telnet access to the router"},
	{[]string{"service", "ssh"}, "SSH access to the router"},
	{[]string{"service", "telnet"}, "Telnet access to the router"},
	{[]string{"service", "http"}, "the web interface itself"},
	{[]string{"ndns"}, "KeenDNS, which can publish the router on the internet"},
	{[]string{"cloud"}, "cloud control, remote management of the router"},
	{[]string{"parse"}, "raw CLI text, which would get round every rule here"},
}

// RefusedError names the rule a command broke.
type RefusedError struct {
	Path string
	Rule Rule
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("refused: this server never changes %s (%s; the command reached %q). "+
		"Ask the user to make this change in the router's web interface.",
		strings.Join(e.Rule.Path, " "), e.Rule.Why, e.Path)
}

// Check walks every command and refuses the batch if any part of one
// reaches a guarded branch.
//
// The CLI accepts abbreviations, "sys conf" for "system configuration", and
// RCI may too, so a key that is a prefix of a guarded word counts as that
// word. Keys are compared without case, "no" is looked through, since
// {"no": {"user": ...}} reads as "no user ...", and a string value is read as
// further words of the command.
func Check(commands []any) error {
	for _, c := range commands {
		if err := walk(c, nil); err != nil {
			return err
		}
	}
	return nil
}

func walk(node any, path []string) error {
	switch t := node.(type) {
	case map[string]any:
		for k, child := range t {
			key := strings.ToLower(strings.TrimSpace(k))
			if key == "" {
				return fmt.Errorf("refused: a command has an empty key")
			}
			if key == "no" {
				if err := walk(child, path); err != nil {
					return err
				}
				continue
			}
			next := append(path[:len(path):len(path)], key)
			if err := denied(next); err != nil {
				return err
			}
			if err := walk(child, next); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range t {
			if err := walk(child, path); err != nil {
				return err
			}
		}
	case string:
		words := strings.Fields(strings.ToLower(t))
		for i := range words {
			if err := denied(append(path[:len(path):len(path)], words[:i+1]...)); err != nil {
				return err
			}
		}
	}
	return nil
}

func denied(path []string) error {
	for _, rule := range Rules {
		// "parse" is refused at any depth; the rest are anchored at the root.
		if len(rule.Path) == 1 && rule.Path[0] == "parse" {
			if abbreviates(path[len(path)-1], "parse") {
				return &RefusedError{Path: strings.Join(path, "/"), Rule: rule}
			}
			continue
		}
		if len(path) < len(rule.Path) {
			continue
		}
		match := true
		for i, word := range rule.Path {
			if !abbreviates(path[i], word) {
				match = false
				break
			}
		}
		if match {
			return &RefusedError{Path: strings.Join(path, "/"), Rule: rule}
		}
	}
	return nil
}

// abbreviates reports whether key is word or a prefix of it.
func abbreviates(key, word string) bool { return key != "" && strings.HasPrefix(word, key) }

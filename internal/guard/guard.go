// Package guard decides which configuration commands this server sends.
//
// It is a second line of defence, not the first: every write is a tool call
// the MCP client should ask the user to approve. What it adds is a floor no
// conversation can talk its way below. Whatever the model is told, by the
// user or by text it read on the router, it cannot change who may log in,
// open the router to the internet, install code on it, or wipe it.
package guard

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// Rule is a configuration branch no tool may write.
type Rule struct {
	Path []string
	Why  string
}

// Rules is the floor. RCI mirrors the CLI, so these are CLI paths.
var Rules = []Rule{
	{[]string{"user"}, "accounts, passwords and their rights"},
	{[]string{"system", "configuration"}, "factory reset and restoring configurations (saving is the save_config tool, fail-safe the enable_fail_safe tool)"},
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
// RCI may too, so a word that is a prefix of a guarded word counts as that
// word. Words are compared without case, and "no" is looked through, since
// {"no": {"user": ...}} reads as "no user ...".
//
// The rules must hold however the router reads a command, so nothing here
// relies on it splitting words only where a JSON object nests:
//   - A key is split on spaces and slashes, so {"system reboot": true} and
//     {"system/reboot": true} count as the two words they may be read as.
//   - A key holding an invisible character is refused outright. Keys are
//     command words, which never need one, and "user\x00" could be read as
//     "user" by code that stops at the NUL or drops it.
//   - A string value is read as further words of the command, twice: with
//     invisible characters dropped and with them taken as word breaks.
//     Values such as device names may hold them legitimately, an emoji
//     joiner say, so they are allowed, but cannot hide a word.
func Check(commands []any) error {
	for _, c := range commands {
		if err := walk(c, nil); err != nil {
			return err
		}
	}
	return nil
}

// CheckPath refuses a request path, such as "system/reboot", that reaches a
// guarded branch.
func CheckPath(path string) error {
	p, _, _ := strings.Cut(path, "?")
	if strings.IndexFunc(p, invisible) >= 0 {
		return fmt.Errorf("refused: the path %q contains an invisible character", p)
	}
	_, err := extend(nil, words(strings.ToLower(p), false))
	return err
}

func walk(node any, path []string) error {
	switch t := node.(type) {
	case map[string]any:
		for k, child := range t {
			if strings.IndexFunc(k, invisible) >= 0 {
				return fmt.Errorf("refused: the command key %q contains an invisible character", k)
			}
			split := words(strings.ToLower(k), false)
			if len(split) == 0 {
				return errors.New("refused: a command has an empty key")
			}
			next, err := extend(path, split)
			if err != nil {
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
		lower := strings.ToLower(t)
		dropped := strings.Map(func(r rune) rune {
			if invisible(r) {
				return -1
			}
			return r
		}, lower)
		for _, reading := range [][]string{words(dropped, false), words(lower, true)} {
			if _, err := extend(path, reading); err != nil {
				return err
			}
		}
	}
	return nil
}

// extend adds words to path one at a time, checking the path after each.
func extend(path, add []string) ([]string, error) {
	next := slices.Clip(path)
	for _, w := range add {
		if w == "no" {
			continue
		}
		next = append(next, w)
		if err := denied(next); err != nil {
			return nil, err
		}
	}
	return next, nil
}

// words splits on spaces and slashes, and on invisible characters too when
// breakOnInvisible is set.
func words(s string, breakOnInvisible bool) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == '/' || unicode.IsSpace(r) || (breakOnInvisible && invisible(r))
	})
}

// invisible is a character that shows nothing: control and format
// characters such as NUL or a zero-width space, and unassigned or private ones.
func invisible(r rune) bool { return !unicode.IsGraphic(r) && !unicode.IsSpace(r) }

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

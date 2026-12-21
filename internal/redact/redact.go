// Package redact removes secrets from everything the router returns before
// any of it reaches the model: passwords and their hashes, Wi-Fi keys,
// WireGuard and IPsec keys, SNMP communities, WPS PINs.
//
// It errs towards hiding too much. A masked description costs a little
// context; a leaked Wi-Fi key ends up in a chat transcript.
package redact

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Mask replaces every secret.
const Mask = "[REDACTED]"

var exactKeys = map[string]bool{
	"key": true, "hash": true, "md5": true, "nt": true, "sha1": true, "sha256": true, "sha512": true,
	"pin": true, "psk": true, "secret": true, "token": true, "cookie": true,
}

var keyParts = []string{
	"password", "passwd", "passphrase", "psk", "secret", "private-key", "private_key", "privatekey",
	"preshared", "pre-shared", "token", "community", "hash", "-key", "_key", "cookie", "credential",
}

// Sensitive reports whether a JSON key, or a word in a CLI line, introduces
// a secret. Public keys are the one kind of key that is not one.
func Sensitive(word string) bool {
	w := strings.ToLower(strings.Trim(word, `"'`))
	if strings.Contains(w, "public") {
		return false
	}
	if exactKeys[w] {
		return true
	}
	for _, part := range keyParts {
		if strings.Contains(w, part) {
			return true
		}
	}
	return false
}

// Value redacts a decoded JSON value in place and returns it. A sensitive
// key loses its whole value, however nested; every string is also checked as
// a CLI line, because some endpoints return configuration as lines of text.
func Value(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if Sensitive(k) {
				if !trivial(child) {
					t[k] = Mask
				}
				continue
			}
			t[k] = Value(child)
		}
		return t
	case []any:
		for i := range t {
			t[i] = Value(t[i])
		}
		return t
	case string:
		return Text(t)
	}
	return v
}

// trivial values say nothing secret: a flag that a key is set, or nothing.
func trivial(v any) bool {
	switch v.(type) {
	case nil, bool:
		return true
	}
	return false
}

// JSON redacts a raw JSON document.
func JSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return Marshal(Value(v))
}

// Marshal encodes compactly, without escaping <, > and & into \u003c and
// friends, which only cost the reader.
func Marshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Text redacts configuration text line by line.
func Text(s string) string {
	if !strings.ContainsAny(s, " \t") {
		return s
	}
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = Line(line)
	}
	return strings.Join(lines, "\n")
}

// Line masks everything after the first word that introduces a secret, so
// "    password md5 0123..." becomes "    password [REDACTED]" and
// "    authentication wpa-psk ns3 ..." becomes "    authentication wpa-psk [REDACTED]".
func Line(line string) string {
	body := strings.TrimRight(line, "\r")
	cr := line[len(body):]
	trimmed := strings.TrimLeft(body, " \t")
	indent := body[:len(body)-len(trimmed)]
	words := strings.Fields(trimmed)
	for i, w := range words[:max(len(words)-1, 0)] {
		if Sensitive(w) {
			return indent + strings.Join(words[:i+1], " ") + " " + Mask + cr
		}
	}
	return line
}

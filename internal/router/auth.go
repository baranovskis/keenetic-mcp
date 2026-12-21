package router

import (
	"context"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- ndw2, the router's older login, is defined with MD5; see ndw2Key
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

var (
	ndw4Offer    = regexp.MustCompile(`(?i)x-ndw4-interactive\b([^,]*)`)
	ndw4Path     = regexp.MustCompile(`endpoint="([^"]*)"`)
	safeEndpoint = regexp.MustCompile(`^/[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*$`)
)

// ndw4Endpoint reports whether the router offers ndw4 and where to run it.
// The endpoint comes off the wire and is appended to the router address, so
// anything but a plain path on the same host falls back to /auth.
func ndw4Endpoint(wwwAuthenticate string) (string, bool) {
	offer := ndw4Offer.FindStringSubmatch(wwwAuthenticate)
	if offer == nil {
		return "", false
	}
	if m := ndw4Path.FindStringSubmatch(offer[1]); len(m) == 2 && safeEndpoint.MatchString(m[1]) {
		return m[1], true
	}
	return "/auth", true
}

// ndw2Key is the older LAN handshake: MD5 over login, realm and password,
// then SHA-256 over the challenge followed by that digest, both in lowercase
// hex. The weakness is the router's, not ours: MD5 here makes a captured
// exchange crackable offline, which is why plain HTTP is kept to the LAN.
func ndw2Key(login, realm, password, challenge string) string {
	inner := md5.Sum([]byte(login + ":" + realm + ":" + password)) // #nosec G401 -- the router defines ndw2 with MD5; ndw4 is used whenever offered
	outer := sha256.Sum256([]byte(challenge + hex.EncodeToString(inner[:])))
	return hex.EncodeToString(outer[:])
}

func (c *Client) loginNDW2(ctx context.Context, header http.Header) error {
	realm, challenge := header.Get("X-Ndm-Realm"), header.Get("X-Ndm-Challenge")
	if realm == "" || challenge == "" {
		// Over KeenDNS the headers are missing; hashing empty strings would
		// only produce an opaque refusal.
		return fmt.Errorf("the router at %s sent no login challenge; remote access over KeenDNS "+
			"uses another login this server does not support", c.Address())
	}
	body, err := json.Marshal(map[string]string{
		"login":    c.login,
		"password": ndw2Key(c.login, realm, c.password, challenge),
	})
	if err != nil {
		return err
	}
	res, err := c.send(ctx, http.MethodPost, "/auth", body)
	if err != nil {
		return err
	}
	if res.status != http.StatusOK {
		return &AuthError{msg: fmt.Sprintf("the router refused the login for %q (ndw2, HTTP %d). "+
			"Do not retry: ask the user to run `keenetic-mcp setup` to check the password",
			c.login, res.status)}
	}
	return nil
}

// ndw4Keys are the three SCRAM keys, derived with Argon2id in place of PBKDF2.
type ndw4Keys struct{ client, stored, server []byte }

func newSHA3() hash.Hash { return sha3.New512() }

func mac(key []byte, message string) []byte {
	h := hmac.New(newSHA3, key)
	h.Write([]byte(message))
	return h.Sum(nil)
}

func deriveNDW4(password string, salt []byte, passes, memoryKiB uint32) ndw4Keys {
	secret := []byte(password)
	salted := argon2.IDKey(secret, salt, passes, memoryKiB, 1, 64)
	defer clear(salted)
	defer clear(secret)
	client := mac(salted, "NDW4 Interactive Client Key")
	stored := sha3.Sum512(client)
	return ndw4Keys{client: client, stored: stored[:], server: mac(salted, "NDW4 Interactive Server Key")}
}

func (k ndw4Keys) wipe() {
	clear(k.client)
	clear(k.stored)
	clear(k.server)
}

// proof is the client key masked with a signature over message: it shows the
// router this side knows the password without sending anything it could reuse.
func (k ndw4Keys) proof(message string) string {
	mask := mac(k.stored, message)
	out := make([]byte, len(k.client))
	for i := range out {
		out[i] = k.client[i] ^ mask[i]
	}
	return base64.StdEncoding.EncodeToString(out)
}

func (c *Client) refusedNDW4(why string) error {
	return &AuthError{msg: fmt.Sprintf("the router refused the login for %q (ndw4: %s). "+
		"Do not retry: ask the user to run `keenetic-mcp setup` to check the password", c.login, why)}
}

// loginNDW4 runs SCRAM over SHA3-512 with Argon2id. The password never leaves
// this machine, and the router has to prove it knows the password too, so an
// impostor on the network learns nothing it can replay. The exchange is
// documented in Eralde/rci-tools, docs/AUTH.md.
func (c *Client) loginNDW4(ctx context.Context, endpoint string) error {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return err
	}
	clientNonce := base64.StdEncoding.EncodeToString(nonceBytes)

	challenge, err := c.ndw4Phase(ctx, endpoint, map[string]string{"login": c.login, "nonce": clientNonce})
	if err != nil {
		return err
	}
	salt64, nonce := text(challenge["salt"]), text(challenge["nonce"])
	// Kept exactly as received: the router signs these strings, not numbers.
	iterText, iterOK := rawText(challenge["iter"])
	memText, memOK := rawText(challenge["memcost"])
	salt, saltErr := base64.StdEncoding.DecodeString(salt64)
	passes, passErr := strconv.Atoi(iterText)
	memory, memErr := strconv.Atoi(memText)
	if !iterOK || !memOK || saltErr != nil || passErr != nil || memErr != nil ||
		len(salt) != 16 || !strings.HasPrefix(nonce, clientNonce) || len(nonce) == len(clientNonce) ||
		passes < 1 || passes > 64 || memory < 8 || memory > 262144 {
		return c.refusedNDW4("the challenge did not have the expected shape")
	}

	authMessage := fmt.Sprintf("login1=%s,nonce1=%s;iter2=%s,memcost2=%s,nonce2=%s,salt2=%s;login3=%s,nonce3=%s",
		c.login, clientNonce, iterText, memText, nonce, salt64, c.login, nonce)
	keys := deriveNDW4(c.password, salt, uint32(passes), uint32(memory))
	defer keys.wipe()

	answer, err := c.ndw4Phase(ctx, endpoint, map[string]string{
		"login": c.login, "nonce": nonce, "proof": keys.proof(authMessage),
	})
	if err != nil {
		return err
	}
	signature64 := text(answer["signature"])
	signature, err := base64.StdEncoding.DecodeString(signature64)
	if err != nil || !hmac.Equal(signature, mac(keys.server, authMessage)) {
		// A router that knows this password would have signed with it. Stop
		// here rather than confirm anything to whoever answered.
		return c.refusedNDW4("the router did not prove it knows this password, so the password is probably wrong")
	}

	body, err := json.Marshal(map[string]string{
		"login": c.login, "nonce": nonce,
		"signature-proof": keys.proof(authMessage + ";signature4=" + signature64),
	})
	if err != nil {
		return err
	}
	done, err := c.send(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return err
	}
	if done.status != http.StatusOK {
		return c.refusedNDW4(fmt.Sprintf("HTTP %d on the last step", done.status))
	}
	return nil
}

// ndw4Phase posts one step. The router answers the first two steps with a
// non-200 status, which is expected; the reply is in a base64 JSON header.
func (c *Client) ndw4Phase(ctx context.Context, endpoint string, fields map[string]string) (map[string]any, error) {
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	res, err := c.send(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return nil, err
	}
	data := res.header.Get("X-Ndm-Data")
	if data == "" {
		return nil, c.refusedNDW4(fmt.Sprintf("no reply data (HTTP %d)", res.status))
	}
	raw, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(data)
	}
	var reply map[string]any
	if err == nil {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		err = dec.Decode(&reply)
	}
	if err != nil || reply == nil {
		return nil, c.refusedNDW4(fmt.Sprintf("an unreadable reply (HTTP %d)", res.status))
	}
	for _, key := range []string{"error", "e"} {
		if v, ok := reply[key]; ok && v != nil && v != "" && v != false {
			return nil, c.refusedNDW4(fmt.Sprint(v))
		}
	}
	return reply, nil
}

// text is v when it is a string. Anything else becomes "", which the checks
// after it refuse.
func text(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func rawText(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case json.Number:
		return t.String(), true
	}
	return "", false
}

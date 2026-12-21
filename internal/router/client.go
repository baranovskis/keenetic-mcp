// Package router talks to a Keenetic router over its local RCI API.
package router

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Login schemes. ndw4 arrived in KeeneticOS 5.2; ndw2 is what older firmware
// speaks and what some 5.2 builds no longer accept.
const (
	SchemeNDW2 = "ndw2"
	SchemeNDW4 = "ndw4"
)

const (
	defaultTimeout = 20 * time.Second
	maxBody        = 16 << 20
	// After a refused login, wait this long before trying again: repeated
	// failures trip the router's brute-force guard, which then stops
	// answering this computer at all for a while.
	authCooldown = time.Minute
)

// Config describes one router and the account used on it.
type Config struct {
	Host     string
	Login    string
	Password string
	// Scheme pins the login scheme seen at setup. With SchemeNDW4 pinned, a
	// router that suddenly offers only ndw2 is refused: that is what someone
	// downgrading the exchange to capture a crackable hash would look like.
	// Empty accepts what the router offers, preferring ndw4.
	Scheme  string
	Timeout time.Duration
}

// Client is safe for concurrent use. Requests are serialised: the router is
// fast, and one login in flight at a time keeps clear of its brute-force guard.
type Client struct {
	base     *url.URL
	http     *http.Client
	login    string
	password string
	pinned   string

	mu       sync.Mutex
	used     string
	failedAt time.Time
}

// AuthError means the router refused the stored login, or a retry is held back.
type AuthError struct{ msg string }

func (e *AuthError) Error() string { return e.msg }

// TransportError means the router could not be reached.
type TransportError struct {
	Host string
	Err  error
}

func (e *TransportError) Error() string {
	return fmt.Sprintf("could not reach the router at %s: %v", e.Host, e.Err)
}

func (e *TransportError) Unwrap() error { return e.Err }

// New checks the configuration. It does not contact the router.
func New(cfg Config) (*Client, error) {
	base, err := ParseHost(cfg.Host)
	if err != nil {
		return nil, err
	}
	if cfg.Login == "" || cfg.Password == "" {
		return nil, errors.New("a login and a password are both needed")
	}
	switch cfg.Scheme {
	case "", SchemeNDW2, SchemeNDW4:
	default:
		return nil, fmt.Errorf("unknown login scheme %q", cfg.Scheme)
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = defaultTimeout
	}
	httpClient, err := newHTTPClient(base, timeout)
	if err != nil {
		return nil, err
	}
	return &Client{
		base:     base,
		http:     httpClient,
		login:    cfg.Login,
		password: cfg.Password,
		pinned:   cfg.Scheme,
	}, nil
}

// Scheme is the login scheme last used successfully, empty before any login.
func (c *Client) Scheme() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.used
}

// Address is the router address as stored, for messages.
func (c *Client) Address() string { return Address(c.base) }

// Login makes sure a session exists, logging in if needed.
func (c *Client) Login(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.authenticate(ctx)
}

type response struct {
	status int
	header http.Header
	body   []byte
}

func (c *Client) send(ctx context.Context, method, path string, body []byte) (*response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		if public, ok := errors.AsType[*PublicAddressError](err); ok {
			return nil, public
		}
		return nil, &TransportError{Host: c.Address(), Err: unwrapURLError(err)}
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
	if err != nil {
		return nil, &TransportError{Host: c.Address(), Err: err}
	}
	if len(data) > maxBody {
		return nil, fmt.Errorf("the router sent more than %d MB for %s %s", maxBody>>20, method, path)
	}
	return &response{status: res.StatusCode, header: res.Header, body: data}, nil
}

// do sends a request and logs in again when the session has lapsed. The
// session is a 300-second sliding window, so an idle gap between two
// questions routinely ends it.
func (c *Client) do(ctx context.Context, method, path string, body []byte) (*response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	res, err := c.send(ctx, method, path, body)
	if err != nil || res.status != http.StatusUnauthorized {
		return res, err
	}
	if err := c.authenticate(ctx); err != nil {
		return nil, err
	}
	res, err = c.send(ctx, method, path, body)
	if err == nil && res.status == http.StatusUnauthorized {
		return nil, &AuthError{msg: fmt.Sprintf("the router logged %q in and then refused %s %s; "+
			"the account may lack the rights for it", c.login, method, path)}
	}
	return res, err
}

func (c *Client) authenticate(ctx context.Context) error {
	if !c.failedAt.IsZero() {
		if wait := authCooldown - time.Since(c.failedAt); wait > 0 {
			return &AuthError{msg: fmt.Sprintf("the router refused the login %s ago; holding off for "+
				"another %s so it does not block this computer. Do not retry: ask the user to check "+
				"the password with `keenetic-mcp setup`",
				time.Since(c.failedAt).Round(time.Second), wait.Round(time.Second))}
		}
	}

	probe, err := c.send(ctx, http.MethodGet, "/auth", nil)
	if err != nil {
		return err
	}
	if probe.status == http.StatusOK {
		return nil
	}
	if probe.status != http.StatusUnauthorized {
		return fmt.Errorf("the router answered HTTP %d to a login probe; is %s a Keenetic router?",
			probe.status, c.Address())
	}

	offers := strings.Join(probe.header.Values("WWW-Authenticate"), ", ")
	endpoint, hasNDW4 := ndw4Endpoint(offers)

	var scheme string
	switch {
	case hasNDW4:
		scheme, err = SchemeNDW4, c.loginNDW4(ctx, endpoint)
	case c.pinned == SchemeNDW4:
		// Not a login failure, so no cooldown: nothing was sent.
		return &AuthError{msg: fmt.Sprintf("the router at %s no longer offers the ndw4 login it "+
			"offered at setup, only the weaker ndw2. That is what a downgrade attack looks like, so "+
			"the password was not sent. If the firmware really changed, the user can run "+
			"`keenetic-mcp forget` and then `keenetic-mcp setup` to accept ndw2",
			c.Address())}
	default:
		scheme, err = SchemeNDW2, c.loginNDW2(ctx, probe.header)
	}
	if err != nil {
		if _, ok := errors.AsType[*AuthError](err); ok {
			c.failedAt = time.Now()
		}
		return err
	}
	c.used, c.failedAt = scheme, time.Time{}
	return nil
}

func unwrapURLError(err error) error {
	if u, ok := errors.AsType[*url.Error](err); ok {
		return u.Err
	}
	return err
}

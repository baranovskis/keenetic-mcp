package router

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ParseHost turns a router address as a person types it into the base URL of
// the router: "192.168.1.1", "my.keenetic.net:8080" or "https://router.lan".
// Plain HTTP is the default, because that is what Keenetic serves on the LAN.
func ParseHost(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("the router address is empty")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("the router address %q is not valid: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("the router address %q must use http or https", raw)
	}
	if u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("give only the router address, such as 192.168.1.1, not %q", raw)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("the port in %q is not valid", raw)
		}
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

// Address is the inverse of ParseHost: the form to store and show.
func Address(u *url.URL) string {
	if u.Scheme == "http" {
		return u.Host
	}
	return u.Scheme + "://" + u.Host
}

// PublicAddressError is returned when plain HTTP would leave the local network.
type PublicAddressError struct{ Host string }

func (e *PublicAddressError) Error() string {
	return fmt.Sprintf("refusing to log in to %s over plain HTTP: it is not a local network address. "+
		"The login exchange can be cracked offline if it is captured, so it is only sent over HTTP "+
		"to private, link-local or loopback addresses. Use an https:// address for anything else.", e.Host)
}

// lanAddress reports whether ip is on a local network: RFC 1918 and unique
// local IPv6, link-local, or loopback.
func lanAddress(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLoopback()
}

func newHTTPClient(base *url.URL, timeout time.Duration) (*http.Client, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		// Never through a proxy from the environment: HTTP_PROXY would hand the
		// login exchange and the session cookie to whoever runs that proxy.
		Proxy:                 nil,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
	}
	if base.Scheme == "http" {
		// Checked at connect time, on the address actually dialled, so a name
		// that later resolves somewhere else (DNS rebinding) is caught too.
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.ParseUint(portText, 10, 16)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var lastErr error = &PublicAddressError{Host: host}
			for _, ip := range ips {
				if !lanAddress(ip) {
					continue
				}
				conn, err := dialer.DialContext(ctx, network, netip.AddrPortFrom(ip.Unmap(), uint16(port)).String())
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		}
	}

	// The router picks a random cookie name per session; a jar handles that.
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   timeout,
		// A redirect would send the next request, cookie included, wherever
		// the response pointed. The router has no reason to redirect the API.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

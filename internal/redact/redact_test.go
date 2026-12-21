package redact

import (
	"strings"
	"testing"
)

func TestJSON(t *testing.T) {
	in := `{
		"password": "hunter2",
		"psk": "wifi-key",
		"private-key": "PRIVATE",
		"public-key": "PUBLIC",
		"enabled": true,
		"hash": null,
		"password-set": true,
		"name": "laptop",
		"ssid": "Home <5G>",
		"nested": {"wpa-psk": {"key": "deep"}, "list": [{"secret": 42}]},
		"md5": "0123456789abcdef",
		"line": "    password md5 0123456789abcdef"
	}`
	out, err := JSON([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, leaked := range []string{"hunter2", "wifi-key", "PRIVATE", "deep", "42", "0123456789abcdef"} {
		if strings.Contains(s, leaked) {
			t.Errorf("%q leaked: %s", leaked, s)
		}
	}
	for _, kept := range []string{`"public-key":"PUBLIC"`, `"enabled":true`, `"hash":null`, `"password-set":true`,
		`"name":"laptop"`, `"ssid":"Home <5G>"`, `"line":"    password [REDACTED]"`} {
		if !strings.Contains(s, kept) {
			t.Errorf("want %s in %s", kept, s)
		}
	}
}

func TestLine(t *testing.T) {
	cases := map[string]string{
		"    password md5 0123456789abcdef":        "    password [REDACTED]",
		"    authentication wpa-psk ns3 SECRETPSK": "    authentication wpa-psk [REDACTED]",
		"    wireguard private-key abc=":           "    wireguard private-key [REDACTED]",
		"snmp community public":                    "snmp community [REDACTED]",
		"    ipsec preshared-key s3cret extra":     "    ipsec preshared-key [REDACTED]",
		"    wireguard peer public-key xyz=":       "    wireguard peer public-key xyz=",
		"interface Bridge0":                        "interface Bridge0",
		"    host 50:ff:20:00:00:01 permit":        "    host 50:ff:20:00:00:01 permit",
		"    password":                             "    password",
		"    description my password is letmein\r": "    description my password [REDACTED]\r",
		"": "",
	}
	for in, want := range cases {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestText(t *testing.T) {
	in := "system\n    hostname Test\n!\nuser admin\n    password md5 abc\n"
	want := "system\n    hostname Test\n!\nuser admin\n    password [REDACTED]\n"
	if got := Text(in); got != want {
		t.Fatalf("got %q", got)
	}
}

package guard

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func parse(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("bad test JSON %s: %v", s, err)
	}
	return v
}

func TestRefused(t *testing.T) {
	for _, c := range []string{
		`{"user":{"name":"eve","password":"x"}}`,
		`{"USER":{"name":"eve"}}`,
		`{"us":{"name":"eve"}}`,
		`{"no":{"user":"admin"}}`,
		`{"no":{"no":{"user":"admin"}}}`,
		`{"system":{"configuration":{"factory-reset":true}}}`,
		`{"sys":{"conf":{"factory-reset":true}}}`,
		`{"s":{"c":{}}}`,
		`{"system":"reboot"}`,
		`{"system":"r"}`,
		`{"system":{"reboot":true}}`,
		`{"system":{"firmware":{"update":true}}}`,
		`{"components":{"install":"opkg"}}`,
		`{"opkg":{"disk":"USB0"}}`,
		`{"ip":{"http":{"port":8080}}}`,
		`{"ip":"http port 8080"}`,
		`{"ip":{"ssh":{"enable":true}}}`,
		`{"ip":{"telnet":{"port":23}}}`,
		`{"service":{"ssh":true}}`,
		`{"service":"telnet"}`,
		`{"service":{"http":true}}`,
		`{"ndns":{"name":"myrouter"}}`,
		`{"cloud":{"control":true}}`,
		`{"parse":"user admin password x"}`,
		`{"ip":{"hotspot":{"parse":"x"}}}`,
		`{"interface":[{"parse":"x"}]}`,
		`{"":{"user":"x"}}`,
		`{"  ":{"ip":{}}}`,
		`{"/":{"ip":{}}}`,
		// Words joined in one key, as the router may read them.
		`{"system reboot":true}`,
		`{"system/reboot":true}`,
		`{"ip http":{"port":8080}}`,
		`{"ip":{"http ssl":{}}}`,
		`{"no user":"admin"}`,
		// Invisible characters in keys are refused outright.
		`{"user\u0000":{"name":"eve"}}`,
		`{"us\u200ber":{"name":"eve"}}`,
		`{"ip":{"hotspot\u200b":{}}}`,
		// In values they may neither hide a word nor glue two together.
		`{"system":"re\u200bboot"}`,
		`{"system":"reboot\u0000now"}`,
		`{"system":"\u2060reboot"}`,
		`{"ip":"ht\u00adtp"}`,
	} {
		err := Check([]any{parse(t, c)})
		if err == nil {
			t.Errorf("%s should be refused", c)
			continue
		}
		var refused *RefusedError
		if !errors.As(err, &refused) && !strings.HasPrefix(err.Error(), "refused: ") {
			t.Errorf("%s: unexpected error %T: %v", c, err, err)
		}
	}
}

func TestRefusedAnywhereInTheBatch(t *testing.T) {
	ok := parse(t, `{"known":{"host":{"mac":"50:ff:20:00:00:01","name":"laptop"}}}`)
	bad := parse(t, `{"user":{"name":"eve"}}`)
	if err := Check([]any{ok, ok, bad}); err == nil {
		t.Fatal("a refused command late in a batch should refuse the batch")
	}
}

func TestAllowed(t *testing.T) {
	for _, c := range []string{
		`{"ip":{"hotspot":{"host":{"mac":"50:ff:20:00:00:01","permit":true}}}}`,
		`{"ip":{"hotspot":{"host":{"mac":"50:ff:20:00:00:01","deny":true}}}}`,
		`{"ip":{"hotspot":{"host":{"mac":"50:ff:20:00:00:01","policy":"Policy0"}}}}`,
		`{"known":{"host":{"mac":"50:ff:20:00:00:01","name":"Living room TV"}}}`,
		`{"interface":{"Bridge0":{"up":true}}}`,
		`{"interface":{"Bridge0":{"up":{"no":true}}}}`,
		`{"interface":{"WifiMaster0/AccessPoint0":{"authentication":{"wpa-psk":{"psk":"new key"}}}}}`,
		`{"ip":{"name-server":"192.0.2.53"}}`,
		`{"ip":{"policy":{"Policy0":{"description":"kids"}}}}`,
		`{"interface":{"Bridge0":{"description":"user devices"}}}`,
		`{"system":{"hostname":"Home"}}`,
		`{"show":{"version":{}}}`,
		`{"interface":{"GigabitEthernet0/Vlan2":{"up":true}}}`,
		`{"known":{"host":{"mac":"50:ff:20:00:00:03","name":"👨‍👩‍👧 iPad"}}}`,
	} {
		if err := Check([]any{parse(t, c)}); err != nil {
			t.Errorf("%s should be allowed: %v", c, err)
		}
	}
}

func TestCheckPath(t *testing.T) {
	for _, bad := range []string{"user", "system/reboot", "SYSTEM/Reboot", "sys/conf/factory-reset", "ip/http",
		"parse?cmd=x", "components", "opkg/disk", "service/ssh", "no/user"} {
		if err := CheckPath(bad); err == nil {
			t.Errorf("CheckPath(%q) should refuse", bad)
		}
	}
	for _, ok := range []string{"show/version", "ip/policy", "interface/Bridge0", "system", "ip/hotspot", "known/host"} {
		if err := CheckPath(ok); err != nil {
			t.Errorf("CheckPath(%q): %v", ok, err)
		}
	}
}

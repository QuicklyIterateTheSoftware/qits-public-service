package claims

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseReadsTheHandedOverTable(t *testing.T) {
	tab, err := Parse(`{"version":12,"claims":[{"principal":"application:qits-onboarding-service","application":"qits-onboarding-service","environment":"dev","deployedVersion":"2026.1210.101500","prefix":"/onboarding/api/redeem"}],"refused":[{"principal":"application:x","reason":"overlap"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !tab.Granted("application:qits-onboarding-service", "/onboarding/api/redeem") || tab.Granted("application:x", "/onboarding/api/redeem") {
		t.Fatalf("%+v", tab)
	}
	if empty, err := Parse(`{"version":0,"claims":[]}`); err != nil || len(empty.Claims) != 0 {
		t.Fatalf("an empty table: %v %v", empty, err)
	}
}

// A missing or broken table refuses the start: no guess is served.
func TestParseRefusesWhatIsNoTable(t *testing.T) {
	for name, raw := range map[string]string{
		"missing":        "",
		"not JSON":       "{",
		"no claims list": `{"version":1}`,
		"project":        `{"version":1,"claims":[{"principal":"project:p1","prefix":"/a"}]}`,
		"bad prefix":     `{"version":1,"claims":[{"principal":"application:a","prefix":"/A/"}]}`,
		"overlap":        `{"version":1,"claims":[{"principal":"application:a","prefix":"/a"},{"principal":"application:b","prefix":"/a/b"}]}`,
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "%!") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse(`{"version":1,"claims":[{"principal":"application:a","prefix":"/a"},{"principal":"application:a","prefix":"/a/b"}]}`); err != nil {
		t.Errorf("one principal may hold nested prefixes: %v", err)
	}
}

// Eighth review, finding 1: the cookie names a table may declare are
// bounded per application, over all its prefixes, and in all.
func TestParseBoundsTheDeclaredCookies(t *testing.T) {
	table := func(claims ...string) string {
		return `{"version":1,"claims":[` + strings.Join(claims, ",") + `]}`
	}
	claim := func(app, prefix string, cookies ...string) string {
		q := make([]string, len(cookies))
		for i, c := range cookies {
			q[i] = `"` + c + `"`
		}
		return `{"principal":"application:` + app + `","prefix":"` + prefix + `","cookies":[` + strings.Join(q, ",") + `]}`
	}
	if _, err := Parse(table(claim("a", "/a", "S_1-x", strings.Repeat("n", 32), "qits-sessions", "my-qits-device"))); err != nil {
		t.Errorf("names inside the grammar: %v", err)
	}
	tab, err := Parse(table(claim("a", "/a", "sid", "state"), claim("a", "/a2", "x", "y")))
	if err != nil {
		t.Fatal(err)
	}
	if got := tab.Cookies("/a"); len(got) != 2 || got[1] != "state" || tab.Cookies("/b") != nil {
		t.Errorf("Cookies: %q", got)
	}
	var full []string
	for i := range MaxCookies / MaxCookiesPerApplication {
		app := string(rune('a' + i))
		full = append(full, claim(app, "/"+app, "c1", "c2", "c3", "c4"))
	}
	full = append(full, claim("z", "/z", "c1", "c2", "c3")) // 7*4+3 = 31
	if _, err := Parse(table(full...)); err != nil {
		t.Errorf("a table of %d cookies: %v", MaxCookies, err)
	}
	for name, raw := range map[string]string{
		"five on one prefix":       table(claim("a", "/a", "a", "b", "c", "d", "e")),
		"five over two prefixes":   table(claim("a", "/a", "a", "b", "c"), claim("a", "/b", "a", "b")),
		"one past the table limit": table(append(full, claim("y", "/y", "c1"))...),
		"a name twice":             table(claim("a", "/a", "sid", "sid")),
		"a __Host- name":           table(claim("a", "/a", "__Host-x")),
		"a __Secure- name":         table(claim("a", "/a", "__Secure-x")),
		"an empty name":            table(claim("a", "/a", "")),
		"a name with a space":      table(claim("a", "/a", "a b")),
		"a name with =":            table(claim("a", "/a", "a=b")),
		"a name of 33 bytes":       table(claim("a", "/a", strings.Repeat("n", 33))),
		"a name with .":            table(claim("a", "/a", "a.b")),
		"a name with !":            table(claim("a", "/a", "a!")),
		"a name with ~":            table(claim("a", "/a", "a~")),
		"a name starting with -":   table(claim("a", "/a", "-a")),
		"qits-session":             table(claim("a", "/a", "qits-session")),
		"QITS_SESSION":             table(claim("a", "/a", "QITS_SESSION")),
		"Qits_Device":              table(claim("a", "/a", "Qits_Device")),
		"qits-sid":                 table(claim("a", "/a", "qits-sid")),
		"QITS_SID":                 table(claim("a", "/a", "QITS_SID")),
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Ninth review, finding 1: prefixes that carry platform meaning are
// reserved whatever the table says.
func TestParseRefusesReservedPrefixes(t *testing.T) {
	for _, p := range []string{"/q", "/q/x", "/auth", "/auth/callback", "/idp", "/idp/x", "/authorize", "/token", "/oauth", "/oauth2/callback", "/oidc"} {
		if _, err := Parse(`{"version":1,"claims":[{"principal":"application:a","prefix":"` + p + `"}]}`); err == nil {
			t.Errorf("%s: accepted", p)
		}
	}
	for _, p := range []string{"/authors", "/tokens", "/a/auth", "/idps"} {
		if _, err := Parse(`{"version":1,"claims":[{"principal":"application:a","prefix":"` + p + `"}]}`); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// The exact body the deployer writes (qits-deployments-service, branch
// ticket/qits-3523-public-claims, 66702952).
func TestParseTheDeployersTable(t *testing.T) {
	tab, err := Parse(`{"version":12,"claims":[{"principal":"application:qits-onboarding-service","application":"qits-onboarding-service","environment":"dev","deployedVersion":"2026.1210.101500","prefix":"/onboarding/api/ping"},{"principal":"application:qits-onboarding-service","application":"qits-onboarding-service","environment":"dev","deployedVersion":"2026.1210.101500","prefix":"/onboarding/api/redeem","cookies":["state","sid"]}],"refused":[]}`)
	if err != nil {
		t.Fatal(err)
	}
	want := &Table{Version: 12, Refused: []Refused{}, Claims: []Claim{
		{Principal: "application:qits-onboarding-service", Application: "qits-onboarding-service", Environment: "dev",
			DeployedVersion: "2026.1210.101500", Prefix: "/onboarding/api/ping"},
		{Principal: "application:qits-onboarding-service", Application: "qits-onboarding-service", Environment: "dev",
			DeployedVersion: "2026.1210.101500", Prefix: "/onboarding/api/redeem", Cookies: []string{"state", "sid"}},
	}}
	if !reflect.DeepEqual(tab, want) {
		t.Errorf("parsed %+v, want %+v", tab, want)
	}
	if c := tab.Cookies("/onboarding/api/redeem"); !reflect.DeepEqual(c, []string{"state", "sid"}) {
		t.Errorf("cookies of /onboarding/api/redeem: %v", c)
	}
	if c := tab.Cookies("/onboarding/api/ping"); len(c) != 0 {
		t.Errorf("cookies of /onboarding/api/ping: %v", c)
	}
	if !tab.Granted("application:qits-onboarding-service", "/onboarding/api/ping") {
		t.Error("/onboarding/api/ping is not granted")
	}
}

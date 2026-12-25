package claims

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-public-service/internal/routing"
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
		"__Host-qits-device":       table(claim("a", "/a", "__Host-qits-device")),
		"__HOST_QITS_DEVICE":       table(claim("a", "/a", "__HOST_QITS_DEVICE")),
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

// A platform login cookie's name, in any case and with _ for -, is never
// a claim's; __Host-qits-device fails the name grammar already, and is
// also on the list, compared the same way.
func TestPlatformCookiesAreNeverClaimed(t *testing.T) {
	for _, n := range []string{"qits-session", "QITS_SESSION", "qits_device", "Qits-Sid", "__Host-qits-device", "__host_QITS_device"} {
		if !isPlatformCookie(n) {
			t.Errorf("%s is not taken for a platform cookie", n)
		}
	}
	for _, n := range []string{"state", "qits-sessions", "host-qits-device"} {
		if isPlatformCookie(n) {
			t.Errorf("%s is taken for a platform cookie", n)
		}
	}
}

// The table in the deployer's exact bytes (PublicClaimTableDto through
// Jackson, deployer 2026.1209.145045 and ticket/qits-3523-stored-rows):
// fields in record order, "cookies" after "prefix" and left out when
// empty, a null environment, refused rows with application, environment
// and reason, and the cookie limits reached exactly (4 for one application,
// 31 in all).
func TestParseTheDeployersExactBytes(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"version":1765291234567,"claims":[`)
	b.WriteString(`{"principal":"application:qits-onboarding-service","application":"qits-onboarding-service","environment":"dev","deployedVersion":"2026.1210.101500","prefix":"/onboarding/api/ping"},`)
	b.WriteString(`{"principal":"application:qits-onboarding-service","application":"qits-onboarding-service","environment":"dev","deployedVersion":"2026.1210.101500","prefix":"/onboarding/api/redeem","cookies":["state","sid","Csrf_Token","x"]},`)
	// 27 more names over 9 applications of 3: 31 in all.
	for i := range 9 {
		fmt.Fprintf(&b, `{"principal":"application:app-%d","application":"app-%d","environment":null,"deployedVersion":null,"prefix":"/app-%d","cookies":["a","b","c"]},`, i, i, i)
	}
	trimmed := strings.TrimSuffix(b.String(), ",")
	trimmed += `],"refused":[{"principal":"application:greedy","application":"greedy","environment":"dev","deployedVersion":"1","reason":"public cookies over the limit: application:greedy would declare 5 cookie names, at most 4 per application"}]}`
	tab, err := Parse(trimmed)
	if err != nil {
		t.Fatal(err)
	}
	if len(tab.Claims) != 11 || len(tab.Refused) != 1 || tab.Version != 1765291234567 {
		t.Fatalf("parsed %d claims, %d refused, version %d", len(tab.Claims), len(tab.Refused), tab.Version)
	}
	if c := tab.Cookies("/onboarding/api/redeem"); !reflect.DeepEqual(c, []string{"state", "sid", "Csrf_Token", "x"}) {
		t.Errorf("cookies of /onboarding/api/redeem: %v", c)
	}
	// One name more, for the application or in all, is what the deployer
	// refuses; qits-public refuses it too.
	if _, err := Parse(strings.Replace(trimmed, `"x"]`, `"x","y"]`, 1)); err == nil {
		t.Error("5 names for one application accepted")
	}
	if _, err := Parse(strings.Replace(trimmed, `["a","b","c"]`, `["a","b","c","d"]`, 1)); err == nil {
		t.Error("32 names in all accepted")
	}
}

// The deployer's public.yml reader reserves exactly these prefixes
// (PublicDeclarationParser.RESERVED); qits-public reserves the same.
func TestTheDeployersReservedPrefixesAreOurs(t *testing.T) {
	deployer := []string{"/", "/q", "/.well-known", "/auth", "/idp", "/authorize", "/token", "/oauth", "/oauth2", "/oidc"}
	ours := append([]string{"/"}, routing.ReservedPrefixes()...)
	if !reflect.DeepEqual(ours, deployer) {
		t.Errorf("reserved here %v, by the deployer %v", ours, deployer)
	}
}

// qits-5197: each claim says open or key (absent: open); the longest claimed
// prefix decides, and a path no claim covers is none.
func TestAccessIsTheLongestClaimsAndNoneWhereNoClaimCovers(t *testing.T) {
	tab, err := Parse(`{"version":1,"issuers":["application:issuer"],"claims":[
		{"principal":"application:a","prefix":"/a"},
		{"principal":"application:a","prefix":"/a/b","access":"key"},
		{"principal":"application:a","prefix":"/a/b/c","access":"open"},
		{"principal":"application:k","prefix":"/k","access":"key"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		"/a": AccessOpen, "/a/": AccessOpen, "/a/x": AccessOpen, "/ab": AccessNone,
		"/a/b": AccessKey, "/a/b/x": AccessKey, "/a/b/c/d": AccessOpen,
		"/k": AccessKey, "/k/z": AccessKey, "/": AccessNone, "/z": AccessNone,
	} {
		if got := tab.Access(p); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	if !tab.IsIssuer("application:issuer") || tab.IsIssuer("application:a") || tab.IsIssuer("") {
		t.Fatal("issuers")
	}
	var none *Table
	if none.Access("/a") != AccessNone || none.IsIssuer("application:issuer") {
		t.Fatal("a nil table")
	}
	plain, _ := Parse(`{"version":1,"claims":[{"principal":"application:a","prefix":"/a"}]}`)
	if plain.IsIssuer("application:a") || len(plain.Issuers) != 0 {
		t.Fatal("a table without issuers names one")
	}
}

func TestParseRefusesAnUnknownAccessOrABadIssuer(t *testing.T) {
	for name, raw := range map[string]string{
		"access":       `{"version":1,"claims":[{"principal":"application:a","prefix":"/a","access":"closed"}]}`,
		"access case":  `{"version":1,"claims":[{"principal":"application:a","prefix":"/a","access":"Key"}]}`,
		"issuer kind":  `{"version":1,"issuers":["project:p"],"claims":[]}`,
		"issuer empty": `{"version":1,"issuers":[""],"claims":[]}`,
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

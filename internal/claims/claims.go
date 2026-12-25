// Package claims holds the public claim table: which principal may claim
// which prefix. qits-deployments builds it from the services'
// .config/qits/public.yml (contract C2) and hands it to qits-public at deploy
// time in QITS_PUBLIC_CLAIM_TABLE, as it hands over the certificate. qits-public
// fetches nothing: a new table comes with a new task (qits-3523).
package claims

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"qits.wohlben.eu/qits-public-service/internal/routing"
)

// Claim is one granted prefix. Only Principal and Prefix decide anything here.
type Claim struct {
	Principal       string `json:"principal"`
	Application     string `json:"application,omitempty"`
	Environment     string `json:"environment,omitempty"`
	DeployedVersion string `json:"deployedVersion,omitempty"`
	Prefix          string `json:"prefix"`
	// Cookies are the cookie names the service may set under this prefix
	// (public.yml `cookies:`); qits-public drops every other name.
	Cookies []string `json:"cookies,omitempty"`
	// Access is who may ask under this prefix (qits-5197): AccessOpen
	// (absent) anyone, AccessKey only a request with a valid download key.
	Access string `json:"access,omitempty"`
}

// The access of a path (Table.Access). A path no claim covers is
// AccessNone, which answers like AccessKey: only a key learns that nothing
// is there.
const (
	AccessOpen = "open"
	AccessKey  = "key"
	AccessNone = "none"
)

// The cookie budget. A browser keeps about 180 cookies per registrable
// domain (Chrome) and evicts the oldest past that, the platform's login
// cookies included. A claim cookie is host-only with Path=<prefix>, so each
// declared (prefix, name) pair is at most one cookie in the jar, whatever
// the service sends. With qits-public's own __Host-qpb the public host holds
// at most MaxCookies+1 = 32 cookies, at most MaxCookiesPerApplication of
// them for one application across all its prefixes. That leaves 148 of 180
// to the platform's other hosts.
const (
	MaxCookiesPerApplication = 4
	MaxCookies               = 31
)

// Refused is a declaration the table builder refused.
type Refused struct {
	Principal       string `json:"principal"`
	DeployedVersion string `json:"deployedVersion,omitempty"`
	Reason          string `json:"reason"`
}

// Table is the claim table.
type Table struct {
	Version int64     `json:"version"`
	Claims  []Claim   `json:"claims"`
	Refused []Refused `json:"refused,omitempty"`
	// Issuers are the principals that may send issuer keys and ended key
	// ids over their sessions (qits-5197); absent: none.
	Issuers []string `json:"issuers,omitempty"`
}

var (
	principalGrammar = regexp.MustCompile(`^application:[a-z0-9][a-z0-9-]*$`)
	prefixGrammar    = regexp.MustCompile(`^(/[a-z0-9][a-z0-9._-]*)+$`)
	// cookieGrammar is the names the client libraries forward
	// ([A-Za-z0-9_-]), starting with a letter or digit (so no __Host- or
	// __Secure- name), at most 32 bytes.
	cookieGrammar = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)
	// platformCookies are the platform's login cookies, which the client
	// libraries drop in every case and with _ for -: never a claim's.
	// qits-sid is the prepared new name of qits-session, __Host-qits-device
	// the idp's device cookie (qits-device is retired but may still be in
	// browsers). cookieGrammar alone refuses __Host-qits-device; it is
	// listed so the two lists stay the deployer's.
	platformCookies = []string{"qits-session", "qits-device", "qits-sid", "__Host-qits-device"}
)

// normalCookie is name as the client libraries compare cookie names:
// lower case, with - for _.
func normalCookie(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

// isPlatformCookie tells whether name is a platform login cookie's, in
// any case and with _ for -.
func isPlatformCookie(name string) bool {
	return slices.ContainsFunc(platformCookies, func(p string) bool { return normalCookie(p) == normalCookie(name) })
}

// Parse reads the table the deployer handed over. An empty or broken table
// is an error: the service refuses to start rather than serve a guess. A
// table with no claims is valid.
func Parse(raw string) (*Table, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("claims: QITS_PUBLIC_CLAIM_TABLE is empty; the deployer hands it over")
	}
	var t Table
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("claims: the claim table is not JSON: %w", err)
	}
	if t.Claims == nil {
		return nil, errors.New(`claims: the claim table has no "claims" list`)
	}
	for _, p := range t.Issuers {
		if !principalGrammar.MatchString(p) {
			return nil, fmt.Errorf("claims: issuer %q is no application principal", p)
		}
	}
	held := map[string]string{}
	perApplication := map[string]int{}
	total := 0
	for _, c := range t.Claims {
		if !principalGrammar.MatchString(c.Principal) {
			return nil, fmt.Errorf("claims: %q is no application principal", c.Principal)
		}
		if !prefixGrammar.MatchString(c.Prefix) {
			return nil, fmt.Errorf("claims: %q is no prefix", c.Prefix)
		}
		if routing.IsReserved(c.Prefix) {
			return nil, fmt.Errorf("claims: %s of %s is reserved (/, %s and anything under them)", c.Prefix, c.Principal, strings.Join(routing.ReservedPrefixes(), ", "))
		}
		for p, owner := range held {
			if owner != c.Principal && (p == c.Prefix || strings.HasPrefix(p, c.Prefix+"/") || strings.HasPrefix(c.Prefix, p+"/")) {
				return nil, fmt.Errorf("claims: %s of %s overlaps %s of %s", c.Prefix, c.Principal, p, owner)
			}
		}
		switch c.Access {
		case "", AccessOpen, AccessKey:
		default:
			return nil, fmt.Errorf("claims: access %q of %s is neither open nor key", c.Access, c.Prefix)
		}
		held[c.Prefix] = c.Principal
		seen := map[string]bool{}
		for _, n := range c.Cookies {
			if !cookieGrammar.MatchString(n) {
				return nil, fmt.Errorf("claims: %q of %s is no cookie name (A-Z a-z 0-9 _ -, at most 32 bytes, starting with a letter or digit)", n, c.Prefix)
			}
			if isPlatformCookie(n) {
				return nil, fmt.Errorf("claims: %q of %s is a platform login cookie's name", n, c.Prefix)
			}
			if seen[n] {
				return nil, fmt.Errorf("claims: cookie %q comes twice on %s", n, c.Prefix)
			}
			seen[n] = true
		}
		perApplication[c.Principal] += len(c.Cookies)
		total += len(c.Cookies)
		if perApplication[c.Principal] > MaxCookiesPerApplication {
			return nil, fmt.Errorf("claims: %s declares more than %d cookies over its prefixes", c.Principal, MaxCookiesPerApplication)
		}
	}
	if total > MaxCookies {
		return nil, fmt.Errorf("claims: the table declares %d cookies, at most %d", total, MaxCookies)
	}
	return &t, nil
}

// Holder is the principal granted exactly prefix, or "".
func (t *Table) Holder(prefix string) string {
	if t == nil {
		return ""
	}
	for _, c := range t.Claims {
		if c.Prefix == prefix {
			return c.Principal
		}
	}
	return ""
}

// Cookies are the cookie names declared for exactly prefix.
func (t *Table) Cookies(prefix string) []string {
	if t == nil {
		return nil
	}
	for _, c := range t.Claims {
		if c.Prefix == prefix {
			return c.Cookies
		}
	}
	return nil
}

// Declares tells whether the table gives principal any prefix: only such an
// application may hold a session.
func (t *Table) Declares(principal string) bool {
	if t == nil || principal == "" {
		return false
	}
	for _, c := range t.Claims {
		if c.Principal == principal {
			return true
		}
	}
	return false
}

// Granted tells whether the table gives prefix to principal.
func (t *Table) Granted(principal, prefix string) bool {
	return t.Holder(prefix) == principal && principal != ""
}

// Access is the access of path: that of the longest claimed prefix covering
// it, whether or not a session holds it (AccessOpen or AccessKey), or
// AccessNone when no claim covers it. Of two claims of one prefix, key wins.
func (t *Table) Access(path string) string {
	if t == nil {
		return AccessNone
	}
	best, access := -1, AccessNone
	for _, c := range t.Claims {
		if !routing.Covers(c.Prefix, path) || len(c.Prefix) < best {
			continue
		}
		a := AccessOpen
		if c.Access == AccessKey {
			a = AccessKey
		}
		if len(c.Prefix) > best || a == AccessKey {
			best, access = len(c.Prefix), a
		}
	}
	return access
}

// IsIssuer tells whether the table marks principal as an issuer.
func (t *Table) IsIssuer(principal string) bool {
	return t != nil && principal != "" && slices.Contains(t.Issuers, principal)
}

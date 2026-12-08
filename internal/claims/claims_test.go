package claims

import (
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

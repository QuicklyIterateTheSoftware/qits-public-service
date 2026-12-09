package register

import (
	"fmt"
	"testing"
)

// Keys that rotate do not reset what rare and the per-application state
// remember: a full table keeps entries with information.
func TestRotatingKeysDoNotResetTheLimits(t *testing.T) {
	s := &Server{}
	if !s.rare("a") {
		t.Fatal("the first line was held back")
	}
	for i := range 5000 {
		s.rare(fmt.Sprintf("k%d", i))
	}
	if s.rare("a") {
		t.Fatal("other keys filled the table and a line of the same key passed again within 10 s")
	}
	for s.admitRegistration("application:a") {
	}
	for i := range 5000 {
		s.admitRegistration(fmt.Sprintf("application:p%d", i))
	}
	if s.admitRegistration("application:a") {
		t.Fatal("other applications filled the table and an application past its registration rate was admitted again")
	}
}

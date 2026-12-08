package story_test

import (
	"sync"
	"testing"

	"qits.wohlben.eu/qits-public-service/internal/testclient"
)

// Two tasks of one application claim the same prefix again and again: the
// hand-over check reads the other session's names while that session's own
// claim writes them. Under -race this must stay quiet.
func TestRepeatedClaimsOfTwoTasksDoNotRace(t *testing.T) {
	e := start(t, options{})
	a := e.dialAs(t, "qits-githost-goservice", "a")
	b := e.dialAs(t, "qits-githost-goservice", "b")
	var wg sync.WaitGroup
	for _, c := range []*testclient.Client{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if m, err := c.Claim("/githost/public"); err != nil || m.Op != "claimed" {
					t.Errorf("claim: %+v, %v", m, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

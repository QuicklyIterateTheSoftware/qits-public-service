// Package contracts_test holds this service's contracts to the platform's
// contract tooling (qits-integrations-golib contracts). qits-public makes no
// call of its own (qits-3523): no idp token, no claim table read, no
// certificate or anchors fetch, no telemetry export. So it has no consumer
// pacts, and the call guard proves that no outbound call is left. It has no
// API of its own either, so no OpenAPI document and no golden masters.
package contracts_test

import (
	"testing"

	"qits.wohlben.eu/qits-integrations-golib/contracts"
)

// TestEveryCallHasAPact fails when the code makes any call: with no pacts,
// every call site is one too many.
func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{})
}

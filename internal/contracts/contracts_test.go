// Package contracts_test holds this service's contracts to the platform's
// contract tooling (qits-integrations-golib contracts): the OpenAPI document,
// this service's own consumer pacts and the call guard. This service
// declares; the library does the work.
package contracts_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/pact-foundation/pact-go/v2/consumer"
	"github.com/pact-foundation/pact-go/v2/matchers"

	idpgoldenmasters "qits.wohlben.eu/qits-idp-golden-masters"
	"qits.wohlben.eu/qits-integrations-golib/auth"
	"qits.wohlben.eu/qits-integrations-golib/contracts"
	"qits.wohlben.eu/qits-integrations-golib/health"
	"qits.wohlben.eu/qits-public-service/internal/claims"
	"qits.wohlben.eu/qits-public-service/internal/server"
)

// TestOpenAPI keeps docs/openapi.yml in step with the plain listener's routes.
func TestOpenAPI(t *testing.T) {
	contracts.CheckOpenAPI(t, contracts.OpenAPIOptions{Register: func(m contracts.Mux) {
		server.RegisterPlain(m, &health.Registry{})
	}})
}

// ownPacts are this service's calls to other services.
func ownPacts(t *testing.T) []contracts.ConsumerPact {
	return []contracts.ConsumerPact{
		contracts.IdpPact(t, idpgoldenmasters.FS, contracts.IdpCalls{Discover: auth.PactDiscover, JWKS: auth.PactJWKS, Mint: auth.PactMint}),
		deploymentsPact(),
	}
}

// deploymentsPact is the claim table read (contract C2 of qits-3262). It is
// written by hand: qits-deployments records no golden master of
// getPublicClaims yet. When it does, build the row from its golden masters.
// The provider adds the qits:system bearer when it verifies.
func deploymentsPact() contracts.ConsumerPact {
	return contracts.ConsumerPact{
		Consumer: "qits-public-service",
		Provider: "qits-deployments-service",
		Rows: []contracts.Row{{
			Trigger:     contracts.OnSchedule("public claim table poll"),
			State:       "a public claim table with one claim",
			OperationID: "getPublicClaims",
			Client:      "internal/claims.Client.Fetch",
			Exchange: func(i *consumer.V4UnconfiguredInteraction) *consumer.V4InteractionWithResponse {
				return i.WithRequest(http.MethodGet, "/deployments/api/public-claims", func(b *consumer.V4RequestBuilder) {
					b.Header("Accept", matchers.S("application/json"))
				}).WillRespondWith(http.StatusOK, func(b *consumer.V4ResponseBuilder) {
					b.Header("ETag", matchers.Term(`"12"`, `^(W/)?"?[0-9]+"?$`))
					b.JSONBody(map[string]any{
						"version": matchers.Integer(12),
						"claims": matchers.EachLike(map[string]any{
							"principal": matchers.Term("application:qits-onboarding-service", `^application:[a-z0-9][a-z0-9-]*$`),
							"prefix":    matchers.Term("/onboarding/api/redeem", `^(/[a-z0-9][a-z0-9._-]*)+$`),
						}, 1),
					})
				})
			},
			Call: func(ctx context.Context, baseURL string) error {
				c := &claims.Client{URL: baseURL + "/deployments/api/public-claims", HTTP: http.DefaultClient}
				t, etag, err := c.Fetch(ctx, "")
				if err != nil {
					return err
				}
				if etag == "" || t.Holder("/onboarding/api/redeem") != "application:qits-onboarding-service" {
					return errors.New("the table did not read as expected")
				}
				return nil
			},
		}},
	}
}

func TestOwnPacts(t *testing.T) {
	for _, p := range ownPacts(t) {
		p.Run(t)
	}
}

// TestEveryCallHasAPact fails when the code makes a call no pact covers.
func TestEveryCallHasAPact(t *testing.T) {
	contracts.Guard(t, contracts.GuardOptions{Pacts: ownPacts(t), Excluded: map[string]string{
		"trust.NewAnchors": "qits-integrations-golib has no kit for qits-certificates yet (the anchors read and, through " +
			"trust.Workload, the workload certificate issue); the library should add one, as it has for qits-idp",
	}})
}

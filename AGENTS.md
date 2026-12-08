# AGENTS.md: qits-public-service

The platform's one public host. README.md says what it does; this file is the rules for changing it.

## Build

    go vet ./... && go test ./...

No test skips: a test runs or fails.

## Rules

- **qits-public dials nothing, ever** (qits-3523). It forwards a public request only down a socket a
  service opened, and it makes no call of its own: no idp token, no qits-certificates, no claim
  table fetch, no OTLP. What it needs comes from the deployer at deploy time. A new outbound call is
  a breach of the owner's ruling, not a pact to add.
- **It shares no network with a private service.** `exposure: isolated`; claiming services reach it
  at the public name. Never add `routes:`, `resources:` or a second listener for the services.
- **Only the public port is published.** Never publish 8080.
- **Contracts are the library's.** Declare them in `.config/qits/release.yml` and call
  qits-integrations-golib `contracts` from `internal/contracts`. The call guard runs with no pacts
  (`TestEveryCallHasAPact`). Health probes stay out of any OpenAPI document. An API of its own would
  need `docs/openapi.yml` (`contracts.CheckOpenAPI`) and a golden master for every operation.
- **No auth bypass**, not even in tests: tests use a test CA and real certificates. A missing claim
  table or anchor bundle stops the start.
- The module path is `qits.<QITS_DOMAIN>/qits-public-service`; the domain is never built into
  addresses, which come from the environment.

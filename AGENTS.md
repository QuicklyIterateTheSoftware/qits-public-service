# AGENTS.md: qits-public-service

The platform's one public host. README.md says what it does; this file is the rules for changing it.

## Build

    go vet ./... && go test ./...

No test skips: a test runs or fails.

## Rules

- **qits-public dials nothing for a public request.** It forwards a public request only down a socket
  a service opened. Its own calls (idp token, qits-certificates, the claim table, OTLP) are control
  calls.
- **Only the public listener is published.** Never publish 8080 or 9443.
- **Contracts are the library's.** Declare them in `.config/qits/release.yml` and call
  qits-integrations-golib `contracts` from `internal/contracts`. A new outbound call needs a pact row
  (`TestEveryCallHasAPact`). Health probes stay out of any OpenAPI document. An API of its own would
  need `docs/openapi.yml` (`contracts.CheckOpenAPI`) and a golden master for every operation.
- **No auth bypass**, not even in tests: tests use a test CA and real certificates.
- The module path is `qits.<QITS_DOMAIN>/qits-public-service`; the domain is never built into
  addresses, which come from the environment.

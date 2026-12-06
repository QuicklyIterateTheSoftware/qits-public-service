# qits-public-service

The platform's one public host, `public.qits.<domain>` (epic qits-3262). It serves only paths that a
service on qits-private has claimed. Every other path answers 404.

It deploys as the application `qits-public` (image `qits/qits-public`).

## Listeners

| Port | What | Reachable from |
|---|---|---|
| 8443 | Public TLS, HTTP/2 and HTTP/1.1. Every path answers 404 for now. | The internet, through swarm's routing mesh on the published port (`9444` until the cutover, qits-3262 T9, then `443`). |
| 8080 | Plain HTTP: `/q/health`, `/q/health/live`, `/q/health/ready`, `/q/openapi`, and the same under `/public/q`. | qits-private only (not published). |

Every public answer carries `Content-Security-Policy: frame-ancestors 'none'`.

## The public certificate

Until qits-3262 T10, the certificate is the edge's Let's Encrypt store: the shared volume
`qits-edge-letsencrypt`, mounted read-only at `/run/qits/tls`. The service reads
`current/lets-encrypt.{crt,key}` and reloads when either file changes, checked every minute. A failed
read keeps the pair it holds. Readiness is DOWN until a pair is loaded.

The reader is behind the interface `certsource.CertSource` (`GetCertificate(*tls.ClientHelloInfo)`),
the shape of qits-integrations-golib `tlsserve.CertSource`. The qits-3258 package `tlscert` replaces
`FileSource` there; `certsource` moves to the library when `tlsserve` exists.

## Settings

| Variable | Default | What |
|---|---|---|
| `QITS_HTTP_ADDR` | `:8080` | The plain listener. |
| `QITS_PUBLIC_ADDR` | `:8443` | The public listener. |
| `QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE` | `/run/qits/tls/current/lets-encrypt.crt`, `.key` | The public certificate chain and key, PEM. |
| `QITS_TLS_RELOAD_INTERVAL` | `1m` | How often the certificate files are checked. |
| `QITS_PUBLIC_DRAIN_TIMEOUT` | `110s` | How long SIGTERM lets running public requests finish (inside the 2 m `stop_grace_period`). |

The idp client (`QITS_RESOURCE_IDP_*`) and telemetry come from qits-integrations-golib (`auth`,
`telemetry`).

## Building and tests

    go vet ./... && go test ./...

- No test skips: a test runs or fails.
- The pact tests link libpact_ffi (CGO); see qits-integrations-golib's README.
- Rewrite the pacts with `QITS_GOLDEN_UPDATE=true go test ./internal/contracts/` and review the diff.

## Contracts

Declared in `.config/qits/release.yml`, checked by qits-integrations-golib `contracts`
(`internal/contracts`):

- **OpenAPI.** `docs/openapi.yml` documents the plain listener's routes (`TestOpenAPI`).
- **Its own calls.** The idp token (`auth`) is the library's kit (`TestOwnPacts`); the call guard
  (`TestEveryCallHasAPact`) fails on a call no pact covers.

# qits-public-service

The platform's one public host, `public.qits.<domain>` (epic qits-3262). It serves only paths that a
service on qits-private has claimed. Every other path answers 404.

It deploys as the application `qits-public` (image `qits/qits-public`).

## Listeners

| Port | What | Reachable from |
|---|---|---|
| 8443 | Public TLS, HTTP/2 and HTTP/1.1. Forwards claimed paths; every other path answers 404. | The internet, through swarm's routing mesh on the published port (`9444` until the cutover, qits-3262 T9, then `443`). |
| 9443 | Registration: TLS 1.3 with mTLS, ALPN `qits-public/1`, then yamux. | qits-private only (not published). It also closes every connection whose local address is outside `QITS_PUBLIC_REGISTER_NETWORKS`. |
| 8080 | Plain HTTP: `/q/health`, `/q/health/live`, `/q/health/ready`, and the same under `/public/q`. | qits-private only (not published). |

Readiness is UP when the public certificate, qits-public's own workload certificate, the trust
anchors and the claim table are all held.

## Who may claim what

qits-deployments builds the claim table from each service's `.config/qits/public.yml` and answers it
at `GET /deployments/api/public-claims` (contract C2). qits-public reads it with its `qits:system`
bearer at boot, every 15 s with `If-None-Match`, and again before it refuses a claim (at most once
per second), so a start-first task may claim a prefix its own deploy just declared.

The newest fetch is the table in force, whatever version it carries: fetches run one at a time and
each changed table goes to the route registry in fetch order. A version that goes down (a restored
deployer) or claims that change under an equal version are applied, with a WARN. The ETag is the
version, so at least every 5 minutes a fetch goes without `If-None-Match`. A claim is checked and
installed in one step against the table in force.

When a new table moves a prefix away from a principal, qits-public drops that principal's routes on
the prefix and sends `revoked`. Requests already running finish.

## Registration (contract C3)

A claiming service dials `tasks.<env>-qits-public:9443` and keeps one session per task.

- TLS: the client checks the server certificate (qits-public's workload certificate, DNS name
  `<env>-qits-public`) against the anchors. qits-public requires a client certificate issued by the
  platform's anchors (never the system roots), with clientAuth and exactly one principal URI SAN
  `urn:qits:principal:application:<name>`.
- yamux: the service is the yamux client. The first stream it opens is the control stream, JSON
  lines. Any later stream it opens is closed. Every stream qits-public opens is one HTTP/1.1
  request.
- Control stream, service to qits-public: `{"op":"claim","prefixes":["/a"],"service":"<app>","version":"<calver>"}`,
  `{"op":"release"}`.
- qits-public to service: `{"op":"claimed","prefixes":[...],"task":"<task id>"}`,
  `{"op":"refused","reason":"not-declared|held-by-other|bad-identity|reserved","prefix":"/a"}`,
  `{"op":"revoked","prefixes":[...]}`.
- A claim is all or nothing. It names only prefixes the table grants to the principal. `/`, `/q`,
  `/.well-known` and anything under the last two are reserved. A principal that is no application
  gets `bad-identity` and the session ends.
- `release`: qits-public sends no new request to the session; running ones finish. The service then
  drains and closes the session. Note: closing a yamux session resets its streams, so a service
  must not let `http.Server.Shutdown` close the session before the drain.

## Forwarding (contract C4)

- The longest claimed prefix on a segment boundary wins. The path goes on unchanged. A path with dot
  or empty segments answers 400.
- Sessions of one principal on one prefix take turns.
- Removed from the public request: `Forwarded`, every `X-Forwarded-*` and every `X-Qits-*` header.
  Added: `X-Forwarded-Proto: https`, `X-Forwarded-Host: <QITS_PUBLIC_HOST>`,
  `X-Qits-Public-Prefix: <prefix>`, `Forwarded: for="_swarm-ingress";proto=https`. The client
  address is swarm's ingress address (qits-2797).
- `Set-Cookie` passes only with a `Path` inside the prefix and no `Domain`; others are dropped with a
  WARN.
- Every public answer carries `Content-Security-Policy: frame-ancestors 'none'`, beside any policy
  the service sends, and qits-public's own `Strict-Transport-Security: max-age=31536000`.
- Response headers that act on the whole origin are dropped, because every claimant shares it:
  `Clear-Site-Data`, the service's `Strict-Transport-Security`, `Service-Worker-Allowed` unless its
  scope is inside the claimed prefix, and `Access-Control-Allow-Origin: *` together with
  `Access-Control-Allow-Credentials: true` (both dropped).
- WebSocket upgrades and server-sent events pass (`httputil.ReverseProxy`).
- A path under a granted prefix with no session answers 503 with `Retry-After`. For its first 30 s
  a new task holds such a request for up to 10 s first, so a qits-public redeploy loses nothing
  while the services connect to the new task.
- On SIGTERM qits-public stops taking public requests and lets the running ones finish for up to
  110 s, then ends the sessions.

## The public certificate

The deployment declares `tls: wildcard`. The deployer hands the wildcard certificate and its key out
as swarm secrets and names the files in `QITS_TLS_CERT_FILE` and `QITS_TLS_KEY_FILE`. If
qits-certificates does not answer, the deployer mounts only the certificate and key files of the
edge's store instead. The service never holds the ACME account key. A renewal reaches the service by
a rolling redeploy; the service also reloads when either file changes, checked every minute. A failed
read keeps the pair it holds. Readiness is DOWN until a pair is loaded.

The reader is behind the interface `certsource.CertSource` (`GetCertificate(*tls.ClientHelloInfo)`),
the shape of qits-integrations-golib `tlsserve.CertSource`. The qits-3258 package `tlscert` replaces
`FileSource` there; `certsource` moves to the library when `tlsserve` exists.

## Known limit: one origin

Every claimant is served from the one origin `public.qits.<domain>`. The browser's same-origin
policy does not separate paths: a script on a page of one claimant can read another claimant's
responses, and their cookies and storage, in the browser. The header and cookie rules above narrow
this but cannot close it. So public paths must serve APIs that take bearers, not pages with
scripts. A claimant that needs pages needs its own origin, which this design does not give.

## Settings

| Variable | Default | What |
|---|---|---|
| `QITS_HTTP_ADDR` | `:8080` | The plain listener. |
| `QITS_PUBLIC_ADDR` | `:8443` | The public listener. |
| `QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE` | set by the deployer (`tls: wildcard`) | The public certificate chain and key, PEM. |
| `QITS_TLS_RELOAD_INTERVAL` | `1m` | How often the certificate files are checked. |
| `QITS_PUBLIC_DRAIN_TIMEOUT` | `110s` | How long SIGTERM lets running public requests finish (inside the 2 m `stop_grace_period`). |
| `QITS_PUBLIC_REGISTER_ADDR` | `:9443` | The registration listener. |
| `QITS_PUBLIC_REGISTER_NETWORKS` | `10.231.0.0/20` | Local addresses a registration connection may arrive on (qits-private's subnet), comma-separated CIDRs. |
| `QITS_PUBLIC_HOST` | `public.qits.<QITS_DOMAIN>` | Sent as `X-Forwarded-Host`. |
| `QITS_PUBLIC_CLAIMS_URL` | `https://deployments.qits.<QITS_DOMAIN>/deployments/api/public-claims` | The claim table. |
| `QITS_PUBLIC_CLAIMS_INTERVAL` | `15s` | How often the claim table is read. |
| `QITS_PUBLIC_HOLD_WINDOW`, `QITS_PUBLIC_HOLD_MAX` | `30s`, `10s` | The hold of a new task. |
| `QITS_PUBLIC_TASK_ID` | the host name | Names this task in `claimed`. |

The idp client (`QITS_RESOURCE_IDP_*`), telemetry, the workload certificate
(`QITS_WORKLOAD_CERTIFICATE_URL`) and the trust anchors (`QITS_TRUST_ANCHORS_URL`,
`QITS_TRUST_ANCHORS`) come from qits-integrations-golib (`auth`, `telemetry`, `trust`).
`QITS_DOMAIN` is required unless `QITS_PUBLIC_HOST` and `QITS_PUBLIC_CLAIMS_URL` are both set.

## Building and tests

    go vet ./... && go test ./...

- No test skips: a test runs or fails.
- `internal/story` runs the whole service in one process: a fake qits-deployments, a test CA with
  real workload certificates, and small claiming services (`internal/testclient`, the client side
  of C3; the real client is qits-integrations-golib `publicclaim`).
- The pact tests link libpact_ffi (CGO); see qits-integrations-golib's README.
- Rewrite the pacts with `QITS_GOLDEN_UPDATE=true go test ./internal/contracts/` and review the diff.

## Contracts

Declared in `.config/qits/release.yml`, checked by qits-integrations-golib `contracts`
(`internal/contracts`):

- **No OpenAPI document, no golden masters.** The service has no API of its own; health probes stay
  out of an OpenAPI document, as in qits-githost-goservice. Without `docs/openapi.yml` the CI
  golden-master coverage check reports not applicable.
- **Its own calls** (`TestOwnPacts`): the idp token (`auth`, the library's kit) and the claim table
  (`pacts/qits-public-service_qits-deployments-service.json`, state "a public claim table with one
  claim", operation `getPublicClaims`; written by hand until qits-deployments records a golden
  master for it). The call guard (`TestEveryCallHasAPact`) fails on a call no pact covers. The
  qits-certificates calls (`trust.NewAnchors`, `trust.Workload`) are excluded until the library has
  a kit for them.

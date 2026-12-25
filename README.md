# qits-public-service

The platform's one public host, `public.qits.<domain>` (epic qits-3262). It serves only paths that a
service has claimed. Every other path answers 404, and only to a request with a valid download key
(see "Download keys").

It deploys as the application `qits-public` (image `qits/qits-public`).

**It shares no network with a private service and opens no connection of its own** (qits-3523,
owner ruling 2026-12-08). A claiming service reaches it at the public name, through the internet,
like any outside client; public requests travel back down the session the service opened. So a
compromise of the public host reaches no private service.

## No connection out

`exposure: isolated` puts qits-public on no overlay network, but that alone blocks nothing: a task
that publishes a port is on a bridge (`docker_gwbridge`; in ingress mode also swarm's `ingress`
network), and it routes out through the host. So the service locks itself (qits-3523):

1. The image runs as user 1001 and group 0, never as the root user. Group 0 reads the
   certificate files the deployer mounts as root:root, mode 0440; it grants no capability, and
   nothing in the image is writable by group 0 alone. The binary carries one file capability,
   `cap_net_admin+ep`, and the deployment grants it with `cap_add: NET_ADMIN` (without the grant the
   binary does not start: "operation not permitted"). So only this binary, at its start, holds
   `NET_ADMIN`; the health check's `curl` and any other exec run as 1001 with no capability. It goes
   on only in a container's own namespaces; as root it refuses to start. "In a container" means
   all of: the PID namespace is not the host's; the process is the container's first process, or
   the child of the container's init (`docker-init` or `tini`: swarm tasks run with `Init: true`);
   and no network interface but `lo` is a device or a bridge (a host has both, a container's
   namespace only `lo` and its veth). The swarm task of 2026.1209.183109 failed here: it ran under
   `docker-init`, and the check then demanded pid 1.
2. It installs nftables rules in its own network namespace (table `inet qits_public`, chain
   `output`, policy drop): packets of existing connections pass (the answers to inbound requests),
   and new connections over loopback to `127.0.0.1` or `::1` pass (the container's health check).
   A new TCP connection anywhere else is rejected (`connect` fails at once with "no route to
   host"); anything else is dropped (`send` fails with EPERM). Docker's DNS (`127.0.0.11`) is
   blocked too: no name lookups.
3. It checks that forbidden connections fail: to the default gateway on the swarm port 2377 and on
   22, DNS at the gateway and at `127.0.0.11`, an address beyond the default route (`192.0.2.1`),
   and over IPv6 when there is an IPv6 default route. A TCP connection counts as blocked only when
   the rules' own reject ends it: the ICMP error "administratively prohibited" (IPv4 type 3 code 13,
   IPv6 type 1 code 1), sent by the container's own address, read from the socket's error queue. A
   real "no route" has another code, a firewall further on another sender. The kernel limits how
   many ICMP errors it sends, so a reject can be lost: an attempt that hears nothing in 250 ms is
   made again with a new socket, up to 10 times. Any other answer, or silence in every attempt,
   counts as not blocked. A UDP send counts as blocked only when it fails with EPERM. The check
   usually takes milliseconds, at worst 2.5 s.
4. It clears its ambient, inheritable, permitted and effective capabilities, sets no_new_privs and
   executes itself again. With no_new_privs the binary's file capability grants nothing, and no
   set-uid binary does either. Code that runs later, even with full control of the process, cannot
   change the rules: that needs `CAP_NET_ADMIN`, which nothing can give back. (The bounding set
   stays Docker's; with no_new_privs and no root it is no way back.)
5. The new process checks that it holds no privilege (`/proc/self/status`) and runs the check of
   step 3 again. Then it serves.

If any step fails the service does not start (the log says which step). There is no setting that
skips the lock; outside its container, or without `NET_ADMIN`, the service does not start.

The check of step 3 runs again every minute. When a forbidden connection is not blocked it logs
ERROR (`event: egress-open`) and readiness (`/q/health/ready`, check `egress lock`) is DOWN.

The rules were proven with Docker on a workstation (plain containers, not swarm), with an image
built like this one on UBI minimal: pid 1 ran as 1001 with no capability and no_new_privs; an exec
held no capability; the binary started under no_new_privs gained none. A process as user
1001 in the locked container could not reach the host's ports (2377, 7946, 5355), the internet, or
any DNS, could not open raw or packet sockets, and could not delete the table (EPERM); inbound
requests on the published port and the health check on localhost were answered. Without the lock
the same container reached all of them.

## Listeners

| Port | What | Reachable from |
|---|---|---|
| 8443 | The public port: TLS, HTTP/2 and HTTP/1.1 for the public; with ALPN `qits-public/1`, the registration of a claiming service. | The internet, on the node's port `443` (host mode). |
| 8080 | Plain HTTP: `/q/health`, `/q/health/live`, `/q/health/ready`. | The container itself (the swarm health check is a curl on localhost). Not published. |

Readiness is UP when the public certificate is held. The claim table and the trust anchors are read
at start; without them the service does not start.

## What the deployer hands over, and nothing else

qits-public dials nothing: no idp, no qits-certificates, no qits-deployments, no telemetry
collector. Everything comes from the deployer at deploy time, through the Docker API:

| What | How | Changes by |
|---|---|---|
| The public certificate | `tls: own` (qits-3417): swarm secrets, `QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE` | a redeploy (`certificate_reload: restart`) |
| The trust anchors | `QITS_TRUST_ANCHORS`, PEM CA certificates, injected into every service | a redeploy when the bundle changes |
| The claim table | `QITS_PUBLIC_CLAIM_TABLE`, the body of contract C2, built from every service's `.config/qits/public.yml` | a redeploy when the table's version changes |

## Logs instead of telemetry

qits-public writes structured JSON logs to standard output and nothing else: no metrics or trace
export, because their collector is on the private network (coordinator's decision under the owner's
ruling of 2026-12-08). Every line has `event` where an operator needs to find it:

| `event` | Level | When | Fields |
|---|---|---|---|
| `registered` | INFO | a claim is granted | `principal`, `instance`, `serial`, `service`, `version`, `prefixes`, `session` |
| `handover` | INFO | a task of an application joins a prefix another of its tasks holds | `principal`, `prefix`, `from`, `to` (instances), `fromSerial`, `toSerial` |
| `issuer-keys` | INFO | an issuer sends its public keys (limited per session like the other lines) | `principal`, `session`, `serial`, `kids` |
| `refused` | WARN | an issuer line is ignored | `reason` (`issuer-line-not-issuer`, `issuer-line-before-claim`, `issuer-line-malformed`), `op`, `principal`, `session`, `serial` |
| `refused` | WARN | a claim is refused | `reason` (`not-declared`, `held-by-other`, `reserved`, `draining`, `certificate-expired`), `principal`, `instance`, `serial`, `prefix` |
| `refused` | WARN | a registration is closed before yamux, or a session ends with no claim or by the frame guard | `reason` (`bad-identity`, `too-many-sessions`, `too-many-sessions-of-principal`, `no-claim`, `ping-flood`, `stream-opened`, `bad-label`, `control-flood`, `too-many-registrations`), `principal`, `serial` |
| `refused` | INFO, limited per address | a registration handshake fails | `reason: handshake`, `remote`, `error` |
| `release` | INFO | a service releases its prefixes | `principal`, `instance`, `serial` |
| `evicted` | WARN, at most once per 10 s | a request stalled on its client is ended to make room (see Memory limits) | `reason: stalled`, `principal`, `session`, `age`, `for`, `running` |
| `session-end` | INFO | a session ends | `principal`, `instance`, `serial`, `service` |
| `summary` | INFO | every 5 minutes (`QITS_PUBLIC_SUMMARY_INTERVAL`) and at shutdown | `served` (requests per claimed prefix), `notFound`, `unavailable` (503), `badRequest`, `registrationHandshakesFailed`, `registrationHandshakesBusy` (no check slot within the wait, or no room among the registrations with a certificate), `registrationHandshakeLogsSuppressed`, `registrationHandshakesStalled` (no certificate within the deadline), `registrationHandshakesShed` (closed for a newer one), `handshakesShed`, `handshakesWrongName` (another or no server name), `misdirected` (421), `handshakesTooLarge`, `requestsEvicted`, `rateLimited` (429), `keysRefused` (401, no valid download key), `keysLimited` (429, too many refused keys), `forwardsFailed` (502 or 504: a client or service broke off; logged at most once per 10 s with the count), `connectionsEvicted`, `connectionsRefused`, `requestsRefusedFull` (the memory limits below) |

`instance` is what the client sent; `serial` is its workload certificate's serial (hex), which the
client cannot choose. A line about a session carries both.

Public 404s are only counted, never logged one by one: scanners would flood the log.

## Who may claim what

The claim table is the deployer's (contract C2): every application's `public.yml` prefixes, with
overlaps across applications already refused there. qits-public takes it as handed over and checks
again only that it parses, that every principal is an application and that no two applications
overlap; otherwise it does not start. A table with no claims is valid.

Each claim also lists the cookie names its service may set under that prefix (`"cookies":
["state"]` after `"prefix"`, from `cookies:` in `public.yml`; left out when there are none). The
deployer writes them since 2026.1209.145045 and applies the same rules as below: the name rules,
4 names per application and 31 per table, and the same reserved prefixes; a declaration that
breaks one is refused as a whole there, and stored declarations are checked again before each
table. qits-public refuses a table where
an application declares more than 4 names over all its prefixes, where all claims together declare
more than 31, or where a name is not 1 to 32 of `A-Z a-z 0-9 _ -` starting with a letter or digit
(the names the client libraries forward), is a platform login cookie's (`qits-session`,
`qits-device` (retired, may still be in browsers), `qits-sid` (the prepared new name of
`qits-session`), `__Host-qits-device` (the idp's device cookie), compared in any case and with `_`
for `-`; `__Host-qits-device` already fails the name rule), or comes twice on one prefix.

## Registration (contract C3)

A claiming service dials `public.qits.<domain>:443` and keeps one session.

- One name only. The node's other DNS names (`node.<domain>`, the apex) reach the same address (the
  wildcard certificate covered them before qits-3417), so qits-public answers only for `QITS_PUBLIC_HOST`. A
  ClientHello whose server name (lower-cased, one trailing dot dropped) is absent or another is
  refused in the handshake with the alert `unrecognized_name`: public clients and claiming
  services alike, on the one port (both client libraries dial the public name, so they send it).
  A request whose `Host` (HTTP/2: `:authority`) is not exactly `QITS_PUBLIC_HOST`, with no port or
  port 443, or whose connection named another server, gets 421 from qits-public before it is
  routed, counted per source or forwarded. Both are counted in the summary (`handshakesWrongName`,
  `misdirected`).

- TLS 1.3 with ALPN `qits-public/1`. The server certificate is qits-public's own (`tls: own`, qits-3417), naming only
  `public.qits.<domain>`; the service
  checks it as any public site. qits-public asks a registering client, and only it, for a client
  certificate: the service's workload certificate, verified offline against the handed-over anchors
  (never the system roots), with clientAuth, in its validity, and exactly one principal URI SAN
  `urn:qits:principal:application:<name>`. A public client (no `qits-public/1`) is never asked for
  a certificate.
- The workload certificate proves the application by a TLS signature: no bearer reaches the public
  host, so a compromised host holds nothing it could replay.
- Only a certificate shaped like a workload certificate registers. qits-certificates signs workload
  certificates for one day, back-dated 5 minutes (`qits.certificates.workload.validity=P1D`,
  `AnchorCrypto.BACKDATE`), so a window (NotAfter minus NotBefore) longer than 24 h 10 min
  (`QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY`) is refused: a 7-day leaf under the same anchor, or a
  hand-made certificate, does not pass. The certificate must be signed by an anchor itself: the
  anchors sign every leaf directly and publish no separate issuing CA for workload certificates, so
  the anchor cannot be narrowed further, but a chain through an intermediate is refused.
- The principal must be an application. A certificate with any other principal is closed right
  after the TLS handshake, before yamux starts (logged `refused`, `bad-identity`). An application
  the claim table does not name holds no session (refused `not-declared`, session ended once the client has read the refusal, at
  most 1 s later). A session
  claims only prefixes the table gives that application.
- Sessions are capped: at most 16 per application (`QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL`) and 128
  in all (`QITS_PUBLIC_MAX_SESSIONS`). Each task of a service holds one session, and a start-first
  deploy runs old and new tasks at once, so the default holds a service of up to 8 replicas during
  a deploy; the WARN line of a refusal says so. A registration past a cap is closed before yamux starts
  (logged `refused`, `too-many-sessions-of-principal` or `too-many-sessions`). A session that has no
  granted claim 10 s after it opened (`QITS_PUBLIC_FIRST_CLAIM_TIMEOUT`) ends (`no-claim`).
- A session lives no longer than its certificate, so a stolen key serves only until its
  certificate ends. Measured over the certificate's life (NotBefore to NotAfter): at 5/6 of it
  qits-public says `goaway` on the session, and the client dials a new session with its renewed
  certificate (the Go and Java client libraries renew at 2/3 of the life, the Java one with up to
  10 % jitter, and answer `goaway` this way) while the old session serves on. 1/12 of the life
  before NotAfter (at most 1 min) the old session gets no new request, and a claim on it, or on a
  session opened then, is refused (`certificate-expired`, logged WARN) and the session ends;
  requests running on it have until NotAfter. At NotAfter the session ends (logged `refused`,
  `certificate-expired`). A session that starts after its 5/6 point gets no `goaway`.
- Bad registrations cannot lock out valid ones. Nothing is refused for a source address or a count
  of failures: the claiming services of one node all dial from that node's address, so such a
  limit would let anyone on the internet stop every registration. What bounds the CPU instead: at most
  64 certificate checks run at once (`QITS_PUBLIC_MAX_REGISTERING`). A check takes its slot only
  once the client's certificate has arrived and frees it when the check returns, so a client that
  stalls after its ClientHello holds no slot: it costs a goroutine and a socket. The check admits
  only an application principal; a certificate of any other kind ends the handshake there. A registration must
  send its certificate within 3 s of its ClientHello (`QITS_PUBLIC_CERT_TIMEOUT`); one whose
  certificate finds every slot in use waits up to 5 s for one (`QITS_PUBLIC_SLOT_WAIT`), then ends
  and its client dials again. At most 512 registrations wait for their certificate at once
  (`QITS_PUBLIC_MAX_PENDING`, default 512). One source may hold at most 64 of them
  (`QITS_PUBLIC_MAX_PENDING_PER_SOURCE`; an IPv4 address or an IPv6 /64, twice per /56, four times
  per /48); past it that source's own are closed (below). Past 512 in all, if one source (an IPv4
  address or an IPv6 /48) holds more than its fair share (512 over the sources waiting, at least
  2), one of it is closed, of its busiest /64 if one holds more than one. What holds: a flood cuts
  only the flooding sources' own registrations as long as each of them holds more than its share;
  an honest address waits for one or two at a time. Otherwise (many sources holding about as many)
  the oldest of all is closed once it waited 500 ms, else the new one: no place is held for good,
  but another address then gets a place only about as often as the places turn over (512 per
  500 ms) against the flood's arrivals. Measured, 20 registrations from another address (30 ms per
  read): 6000 registration ClientHellos per second spread over 1, 8, 9, 10, 50 and 200 addresses,
  20 of 20 each time (before, when the oldest of all was closed: 20, 20, 1, 4, 8 and 11 of 20);
  one waiting registration held from each of 200 addresses, 20 of 20; from each of 2000 addresses
  dialing again at about 6000 per second in all, 12 to 14 of 20 (at 2000 per second 16 of 20; unthrottled,
  about 27 000 per second, 1 of 20, and 0 of 20 when the oldest went at once). A flood from more
  than 512 sources therefore does delay registrations, the more the faster it dials; a claiming
  service dials again.
  Registrations whose certificate arrived are counted apart (below) and never closed for one
  without a certificate. Past the cap, half the source's
  places are a reserve: a place there is kept 500 ms (a round trip of a client 100 ms each way and
  the server's own work took about 230 ms under a flood), and a new registration takes one only if
  one is free or its holder waited that long. In the other half the oldest is closed at once. Every
  claiming service of a node dials from the node's address, so a workload on the same node can
  flood its neighbours' registrations, and nothing tells its ClientHellos from theirs before a
  certificate. Then a registration that answers within a few milliseconds mostly goes through
  the fast half, and a slower one gets a reserve place with about its share of the arrivals
  (32 places per 500 ms). Measured at 6000 ClientHellos a second from the same address, with the
  reserve kept 250 ms: 53 to 80 of 100 near registrations, 3 to 8 of 100 registrations whose
  client needs about 100 ms (0 of 20 before); with 500 ms: 58 to 123 of 60 to 123 near ones (97 to 100 %), 1 to 10 of 60 to 123 slow ones. The client libraries dial again with backoff (0.5 s doubling to 30 s), so such a flood
  delays a registration from the same node, possibly for minutes; it does not lock it out for good.
  A failure counts only for a certificate that was
  checked; a stalled, shed or busy registration is counted apart, as no failure.
- The log lines of failed registration handshakes are limited per source address: 20, then one more
  every 3 s (`QITS_PUBLIC_HANDSHAKE_FAILURE_BURST`, `QITS_PUBLIC_HANDSHAKE_FAILURE_REFILL`), at most
  10 000 addresses held. An IPv6 address counts by its /64, and all addresses together get four
  times the burst, refilled four times as fast. The error is cut to 256 bytes. Every failure is
  still counted in the summary.
- A claim may carry `"instance"`, the task's host name (the client libraries send it); without it
  the certificate's serial stands for the task. It tells a hand-over from a second session.
  `instance`, `service` and `version` are at most 128 bytes of `A-Z a-z 0-9 . _ : -`; a claim with
  anything else ends the session (logged `refused`, `bad-label`). A claim with no prefix is refused.
- An application registers at most 32 times at once, then once per second; past that a
  registration is closed before yamux starts (logged `refused`, `too-many-registrations`, at most
  once per 10 s). A claim is logged (`registered`) and checked for a hand-over when its prefixes
  or its certificate change, a session's first claim included; not when the same certificate
  repeats its own last logged prefixes (a task that reconnects). A change of the labels alone
  (service, version, instance: the client chooses them) is logged once per session, then counted
  in its `session-end` line. A hand-over is between two certificates and logged once per pair. A session that held a grant always gets its own `session-end`
  line. Sessions that never held a grant and ended within 10 s are summarised: one `session-end`
  line per 10 s per application with their count.
- A session cannot flood the log. Lines that change what a session holds (`registered`,
  `handover`, `release`) are always logged; a claim identical to the one held is not. Other lines
  about one session (refused claims, unknown ops): 5 at once, then one per 10 s; the rest are
  counted in its `session-end` line (`logLinesSuppressed`). Ten refused claims, unknown ops,
  `release` lines or claims after the first end the session (`control-flood`). A refused registration (`bad-identity`, a
  session cap) is logged at most once per 10 s per reason and application. Values a client sent
  are cut to 128 bytes in the log.
- yamux: the service is the yamux client. The first stream it opens is the control stream, JSON
  lines. Every stream qits-public opens is one HTTP/1.1 request. A frame guard reads the service's
  yamux frames before yamux does and ends the whole session (logged `refused`) when the service
  opens a second stream (`stream-opened`), or sends pings faster than 8 at once and then one per
  second (`ping-flood`; yamux starts a goroutine for every ping it answers). A stream the service
  leaves open after its request ended is dropped 5 s later. A request gives its forwarding place
  back when it ends; qits-public never reads a stream after that (one reader per stream: two reads
  of one yamux stream at once can deadlock inside yamux), so what the service still sends stays in
  the stream's 256 KiB window until the stream is dropped. Open streams are capped at 32 per
  session, 64 per application and 128 in all, twice the forwarding caps. Past a cap a request
  answers 503 and the session stays. A backstop gives a place back after the longest a request
  can run (5 min plus 35 s) whatever happens to it.
- Control stream, service to qits-public: `{"op":"claim","prefixes":["/a"],"service":"<app>","version":"<calver>","instance":"<host name>"}`,
  `{"op":"release"}`; from an issuer only, `{"op":"ended",...}` and `{"op":"issuer-keys",...}` (see
  "Download keys").
- qits-public to service: `{"op":"claimed","prefixes":[...],"task":"<task id>"}`,
  `{"op":"refused","reason":"not-declared|held-by-other|reserved|draining|certificate-expired","prefix":"/a"}`,
  `{"op":"goaway"}`.
- A claim is all or nothing. It names only prefixes the table grants to the principal. `/` is
  reserved, and so are `/q`, `/.well-known` (qits-public's own) and the prefixes with a sign-in
  meaning, `/auth`, `/idp`, `/authorize`, `/token`, `/oauth`, `/oauth2` and `/oidc`, with
  everything under them: no claim takes them whatever the table says, and a table that grants one
  stops the start. The deployer's `public.yml` reader reserves the same list.
- `release`: qits-public sends no new request to the session; running ones finish. The service then
  drains and closes the session. Note: closing a yamux session resets its streams, so a service
  must not let `http.Server.Shutdown` close the session before the drain.
- `goaway`: this task stops, or the session's certificate nears its end (see "Registration"). The service dials the public name again; a claim on the stopping
  task is refused as `draining`, and the client library dials again with backoff (0.5 s doubling to
  30 s) until the task that replaces this one answers (the release is stop-first). The old session keeps carrying the requests that run on it until the task ends it.

## Forwarding (contract C4)

- The longest claimed prefix on a segment boundary wins. The path goes on unchanged. A path the
  service could read as another path answers 400 and never reaches it: dot or empty segments, any
  `;` (so `/a/..;/x`; the claim grammar holds none), a backslash, a control byte, an encoded
  slash or backslash (`%2F`, `%5C`), an encoded `%` (`%25`, so no double encoding such as
  `%252e`), and bytes that are not valid UTF-8 (so no overlong forms such as `%c0%ae`). A query
  with a raw space, control byte or non-ASCII byte answers 400 as well. Otherwise the query goes
  on unchanged, except that Go's proxy encodes anew one with a `;` or a `%` not followed by two
  hex digits, and drops the parameters it cannot parse.
- Sessions of one principal on one prefix take turns.
- The service gets `Host: <QITS_PUBLIC_HOST>`, never the Host the client sent.
- Removed from the public request: `Forwarded`, every `X-Forwarded-*` and every `X-Qits-*` header,
  every header whose name holds `_` (some servers read `X_Qits_User` as `X-Qits-User`), the
  headers other proxies use to name the client or the original URL, host or method (`X-Real-IP`,
  `True-Client-IP`, `X-Client-IP`, `X-Cluster-Client-IP`, `Client-IP`, `CF-Connecting-IP`,
  `Fastly-Client-IP`, `X-ProxyUser-Ip`, `X-Original-URL`, `X-Rewrite-URL`, `X-Original-URI`,
  `X-Original-Host`, `X-Host`, `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`,
  `Via`), and every request trailer. The request side stays a list of what is removed, not an
  allowlist: the public clients of claimed services send headers of their own (webhook
  signatures, API keys, conditional and range requests) that no short list would hold.
  Added: `X-Forwarded-Proto: https`, `X-Forwarded-Host: <QITS_PUBLIC_HOST>`,
  `X-Qits-Public-Prefix: <prefix>`, `Forwarded: for="_hidden";proto=https`: the client's
  address is not passed on.
- `Cookie` is built anew: only the claim cookies qits-public set for this claim in this browser
  (see "Cookies" below), as `<name>=<value>`, none of a name that comes twice, at most 16 and 8 KiB (the rest
  is dropped, the request still goes). Every other cookie stays behind, whatever its name.
- qits-public never passes a service's header line on. It parses each value and writes a new line
  from what it parsed, for the allowlist below only; every other header is dropped. (A browser
  parses more leniently than Go, so a line Go reads as harmless can mean more to a browser.)
  - Content: `Content-Type`, `Content-Disposition` (`inline` or `attachment`), `Content-Encoding`,
    `Content-Language`, `Content-Length`, `Content-Range`, `Accept-Ranges`.
  - Caching: `Cache-Control`, `Pragma`, `Expires` (an invalid date is written as 1970: expired),
    `ETag`, `Last-Modified`, `Age`, `Vary`.
  - `Location`: the host is compared as a browser does (lower case, one trailing dot and port 443
    dropped). On the public host only a path under the claimed prefix passes, written as a path
    without the host (a relative one is resolved against the request first); another host only as
    a new absolute `https` URL. Refused: spaces, tabs, backslashes, `https:host` and
    `https:///host`, user information, another port on the public host, a host that is not plain
    ASCII letters, digits, `-` and `.` (punycode passes as it is).
  - `Retry-After`, `Allow`; `WWW-Authenticate` with the `Bearer` scheme only (Basic, Digest and
    Negotiate make a browser keep credentials for the whole origin).
  - CORS: `Access-Control-Allow-Origin` (`*` or one origin, never `null`), `-Allow-Methods`,
    `-Allow-Headers`, `-Expose-Headers`, `-Max-Age`. Never `Access-Control-Allow-Credentials`: no
    other origin may read an answer made with the public host's cookies.
  - Restrictions of the service's own page: `Content-Security-Policy` (without `report-uri`,
    `report-to` and `sandbox`; qits-public adds its own policy last, and a browser enforces both),
    `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Cross-Origin-Resource-Policy`,
    `-Opener-Policy`, `-Embedder-Policy` (known values only).
  - Dropped, among all others: `Clear-Site-Data`, `Link` (preload, service worker), `Refresh`,
    `Alt-Svc`, `Strict-Transport-Security`, `Public-Key-Pins`, `Set-Login`, `Origin-Agent-Cluster`,
    `Reporting-Endpoints`, `NEL`, `Report-To`, every `Sec-*`, `Service-Worker-Allowed`,
    `Permissions-Policy`, `X-Frame-Options`, `Content-Security-Policy-Report-Only`, `Accept-CH`,
    and trailers. A value with a byte outside visible ASCII is dropped; at most 16 lines per header.
- `Set-Cookie` is written anew, see "Cookies" below. Refused: a line with anything Go leaves
  unparsed, a name or value outside RFC 6265's grammar, a quoted value, `SameSite=None`, the
  `__Host-` and `__Secure-` names, a name the claim does not declare (see "Cookies"), a cookie of
  more than 4 KiB; at most 16 cookies per answer.
- A service worker's scope stays inside the prefix: `Service-Worker-Allowed` is never sent, and a
  service worker script (the browser's `Service-Worker: script` request) at the prefix itself
  answers 403, since the directory of `/b` is `/`. (Under the sandbox below a page cannot register
  a service worker at all; the rule stays for a browser that ignores the sandbox.)
- 1xx answers of a service (such as 103 Early Hints) are not forwarded. qits-public's own
  `Content-Security-Policy: frame-ancestors 'none'; sandbox allow-scripts allow-forms allow-downloads` and
  `Strict-Transport-Security: max-age=31536000` are set last, on every answer. A service's own
  `sandbox` directive is dropped, so qits-public's is the one that acts (and a browser enforces
  every policy: a second one cannot widen it, checked in Chrome).
- The first dropped cookie and the first dropped header of a session are logged (WARN, the name cut
  to 64 bytes); the rest are counted in the session's `session-end` line (`droppedCookies`,
  `droppedHeaders`). `Date`, `Server` and the service's `Strict-Transport-Security` are dropped
  without a count. Nothing is kept per name a service chose.
- No protocol upgrades: the `Upgrade` header never reaches a service, and a service that answers
  101 anyway gets a 502. Server-sent events pass (see "What works end to end").

## Download keys

qits-5197: no public path is to answer a stranger. A path the claim table does not grant as `open`
answers only to a request that carries a valid download key. This step closes nothing: every claim
is `open` until its `public.yml` says `access: key`.

- **The key.** `qk1.<kid>.<payload>.<sig>`, unpadded base64url, 135 characters: `kid` is the first
  8 bytes of the sha256 of the issuer's Ed25519 public key; `payload` the key id (16 bytes) and the
  expiry (8 bytes, big-endian Unix seconds); `sig` the Ed25519 signature over
  `qits-download-key/1\n<kid>.<payload>`. An issuer (qits-onboarding) signs it and puts it into its
  join token (`<prefix><key>~<secret>`), so a key alone joins nobody. qits-public checks it offline
  (`internal/keys`): it dials nothing to ask.
- **Which paths.** The claim table gives each claim `"access": "open" | "key"` (absent: `open`;
  anything else stops the start) and a top-level `"issuers": ["application:<name>"]`. The longest
  claimed prefix covering the path decides, whether or not a session holds it. A path no claim
  covers needs a key too: so a stranger learns neither the table nor which service is up.
- **When.** After the TLS and HTTP checks (server name, 421, 405, the address rate's 429, the 400 of
  a non-canonical path) and before the route lookup: without a valid key a request gets neither a
  404 nor a 503 nor a forward, and no service is asked.
- **Where it is read**, first found wins: the header `Qits-Key`, the password of basic auth (any
  user), the query parameter `k`. All three are removed from every request before it is forwarded,
  open paths too: the `Qits-Key` header, an `Authorization` of the `Basic` scheme (another scheme
  stays), every `k` pair of the query (the rest of the query goes on unchanged). A key is never
  logged, nor is a query.
- **The answers.** Every answer to a request with a valid key, on an open path too, carries
  `Referrer-Policy: no-referrer` and `Cache-Control: private, no-store`, over the service's own. A
  wrong key on an open path is no refusal: the request goes on as without one. Every refusal (missing,
  malformed, unknown kid, bad signature, expired, ended) gets the same `401` with
  `Content-Type: text/plain; charset=utf-8`, the body `401 a valid key is required` and the constant
  `WWW-Authenticate: Basic realm="qits"` (docker and curl send basic auth only after it).
- **The limit of refusals.** 10 refused keys per address a minute (an IPv4 address or an IPv6 /64,
  a token bucket with a burst of 10); past it that address's requests without a valid key answer
  `429` (`Retry-After: 6`) until the bucket refills. A valid key spends nothing and still passes. At
  most 30 000 addresses are held, as for the request rate: past them new addresses share one
  bucket, and an address still limited is never forgotten to make room.
- **How the keys arrive.** Over the registration session of a principal the table names as an
  issuer, after the session's first granted claim, two control lines:
  `{"op":"ended","ended":[{"id":"<22-character key id>","until":<Unix seconds>}, ...]}` (1 to 256
  entries) and `{"op":"issuer-keys","keys":["<base64url 32-byte Ed25519 public key>", ...]}` (1 to
  4). The issuer sends its whole ended backlog first, then `issuer-keys`, then each key id as it
  ends (a token redeemed or revoked). A public key verifies only once it came in `issuer-keys`, so
  after a restart of qits-public, which forgets everything, no used key verifies. An accepted
  `issuer-keys` line replaces the issuer's whole set of public keys with exactly the keys in the
  line: a key left out stops verifying at once, so an issuer withdraws a leaked signing key by
  rotating, and one that rotates sends the old key along with the new while keys signed by the old
  one are still live. Per issuer at most 4096 ended key ids are held (the nearest `until` goes
  first; each is dropped once its `until` has passed, and an `until` in the past is ignored). The
  set and the ended ids stay when the session ends, so keys keep verifying while the issuer dials
  again; a replacing line leaves the ended ids alone.
  A line from a non-issuer, before the first granted claim, or malformed (bad base64, wrong
  length, too many entries, an `until` that is no integer) changes nothing and is a strike (the ten
  strikes of "Registration"); an accepted line is none.

## Cookies

Every claimant shares the public host, and any other host of the domain (a private host, the idp)
can plant a cookie of any name for it with `Domain=<domain>`. So a cookie never passes because of
its name.

- **The browser secret.** qits-public sets one cookie of its own: `__Host-qpb=<128 random bits and
  their MAC>; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=30 days`, with every answer that
  sets a claim cookie (the same value again when the request had one). A browser takes a `__Host-`
  cookie only from this host itself, so no other host can set or replace it (checked in Chrome).
  It is never forwarded to a service. Another host can still make a request carry a pair of that
  name: a nameless cookie is sent as its bare value. So:
  - a value qits-public did not make (its MAC, under the cookie key, does not hold) is no secret:
    none of the request's claim cookies passes, and the answer sets a new one;
  - a request with more than one `__Host-qpb` pair, equal or not, has no secret either.
  What stays: a host that holds a valid secret (from its own browser) could plant it, with its
  own claim cookies, as a nameless cookie in a browser that has no secret yet. That browser would
  then use the planter's claim cookies. Chrome, as tested, refuses a nameless cookie whose value
  starts `__Host-` (RFC 6265bis asks every browser to), and qits-public relies on that for this
  case. In a browser that has its own secret, the planted one makes two, and none passes.
- **A claim cookie.** A service's `name=value` is written as
  `__Secure-qp<12 hex digits of the prefix's SHA-256>-<name>=<issued>.<MAC>.<value>;
  Path=<prefix>; HttpOnly; Secure; SameSite=Lax` (or `Strict`), with the service's `Max-Age` or
  `Expires`, cut to 30 days. `Path=<prefix>`: one claim's cookies never go with another's
  requests.
- **Only declared names.** A service may set only the names its claim declares in the claim table;
  every other `Set-Cookie` is dropped, and a request's claim cookie of another name is not
  forwarded. A browser keeps about 180 cookies per registrable domain (Chrome) and evicts the
  oldest past that, the platform's login cookies included. Each declared (prefix, name) pair is at
  most one cookie in a jar, whatever the service sends, so the public host holds at most 31 + 1
  (`__Host-qpb`) = 32 cookies in a browser, at most 4 of them for one application. That leaves 148
  for the platform's other hosts. Checked in Chrome: 12 redirects over two prefixes, 16 new names
  each, leave the idp's session and the other claim's cookie in place. A claim's own 4 cookies of
  up to 4 KiB each can still make its own requests pass 16 KiB of headers, which the server
  answers 431.
- **The MAC** (HMAC-SHA-256, 16 bytes) covers the claim, the name, the value, the browser secret
  and the issue time. A request's claim cookie is forwarded only when the browser secret is
  present, the MAC holds with it, and the cookie is at most 30 days old. A marked name that comes
  more than once passes not at all: another host may have planted one of them, and which comes
  first is its choice.
- **What this gives a service:** a cookie it receives was set by qits-public for this claim, in
  this browser, within 30 days, with this value. A cookie another host planted, one copied from
  another browser (the attacker's own valid one), another claim's, or one of another name does
  not pass. A host that plants a cookie of a claim cookie's name can make that cookie fail (the
  service sees none of that name), but never make it pass with a value of its choosing.
- **The key** is derived from the private key of the public certificate (an HMAC over it), so it
  is the same after a restart: users stay signed in across a qits-public release. When the
  certificate is renewed with a new key, the key before keeps verifying until the process ends;
  after the next restart cookies made with it no longer pass, and services see none until they
  set them anew. So does deleting `__Host-qpb` in the browser.
- **Limits:** the guarantee holds against other hosts of the domain and other claimants, not
  against the browser's own user, who can copy cookies between their own browsers. Code running in
  qits-public could make cookies that pass, as it could read every request anyway.
- **Who else holds the key:** whoever holds the certificate's private key can make cookies that
  pass, for any claim and any browser whose `__Host-qpb` it knows or sets. qits-public declares
  `tls: own` (qits-3417), so its certificate names only `public.qits.<domain>` and its key is held
  by qits-public, qits-certificates (which orders it) and qits-deployments (which hands it over),
  and by root on a swarm manager, which can read swarm secrets. No other service's compromise
  forges a claim cookie any more. A key no other service holds needs a
  deployer feature that does not exist yet: a secret the deployer generates once per application,
  keeps across deploys and hands over as a swarm secret file (as it does a database password,
  without the database), with the previous value kept for one rotation.

## What works end to end

A public request passes qits-public and then the claim client library in the service. Each side
has its own limits; the smaller one wins.

- No protocol upgrades and no WebSockets: qits-public strips `Upgrade`, and both client libraries
  (Go `publicclaim`, Java `qits-public-core`) answer an upgrade request 400.
- The longest answer is 5 minutes: qits-public ends every request then
  (`QITS_PUBLIC_MAX_REQUEST_DURATION`), and the client libraries end it at the same default
  (`MaxRequestDuration`, `max-request-duration`). The shorter of the two settings wins.
- Silence: the client libraries cut a stream on which no byte moved either way for 60 s (idle
  timeout). So a server-sent events stream must send something, such as a comment line, at least
  every 60 s; qits-public itself does not count the wait between events.
- Bodies: qits-public ends a transfer whose client keeps it waiting 30 s without moving 1 KiB/s
  (above); the client libraries wait at most 60 s for a request body after its headers.
- These numbers are those of the client library branches of qits-3523 (Go at `b59a287`, Java at
  `b08a13f`). An older Go client ends every answer 60 s after it began, whatever moves.
- A path under a granted prefix with no session answers 503 with `Retry-After`: a claimer that
  stopped, also after a qits-public restart, since the table says whose path it is. For its first
  30 s a new task holds such a request for up to 10 s first, so a qits-public redeploy loses nothing
  while the services connect to the new task.
- On SIGTERM qits-public says `goaway` to every session, stops taking connections, and lets the
  running public requests finish for up to 10 s, then ends the sessions.
- A release is stop-first and dark (host port, one binder): the drain (0 to 10 s) plus about 2 to
  5 s for the new task to start and lock its egress (at worst 5 s more, when both checks of the lock
  take their full 2.5 s). Then the hold above covers the services that dial again.

## The public certificate

The deployment declares `tls: own` (qits-3417). The deployer registers qits-public's served host
with qits-certificates and hands that certificate (a temporary platform-CA one until Let's Encrypt
has issued it) and its key out
as swarm secrets and names the files in `QITS_TLS_CERT_FILE` and `QITS_TLS_KEY_FILE`; it fetches
them itself, so the service needs no network for them. The service never holds the ACME account
key. A renewal reaches the service by a rolling redeploy; the service also reloads when either file
changes, checked every minute. A failed read keeps the pair it holds. Readiness is DOWN until a pair
is loaded.

The reader is behind the interface `certsource.CertSource` (`GetCertificate(*tls.ClientHelloInfo)`),
the shape of qits-integrations-golib `tlsserve.CertSource`.

## Memory limits

The deployment declares `memory: 320m`. Everything an anonymous client can fill is capped, so the
worst case fits it:

- TLS handshakes at once: 256; past it one is closed, never the new one: one of the key with the
  highest load (as for waiting registrations, below) when that key holds more than its fair share
  (256 over the sources running any, at least 2), its oldest that has not sent its whole
  ClientHello first; else the oldest that has not sent its whole ClientHello, of any source, else
  the oldest that has. So a flood of empty connections does not cut
  running handshakes, and stalled handshakes (each ends 10 s after its accept) lock out no new
  client. A new connection must send its first byte within 2 s. One source may run at most 16
  handshakes (`QITS_PUBLIC_MAX_HANDSHAKES_PER_SOURCE`; an IPv4 address or an IPv6 /64, twice per
  /56, four times per /48); past it that source's own oldest is closed (logged `shed`,
  `too-many-handshakes-from-source`). So one address sending ClientHellos fast cuts only its own
  handshakes (measured: 20 of 20 handshakes of another client with 30 ms per read at 6000
  ClientHellos per second; 12 of 20 before). The cap of all stays as a backstop against many
  sources.
- A client may send at most 16 KiB of ClientHello and then 16 KiB more until its handshake ends (a
  registration's certificate is one leaf of about 1 KiB). Past that the connection is closed at once
  (logged `refused`, `handshake-too-large`, at most once per 10 s; counted `handshakesTooLarge`).
  Go alone would hold a 64 KiB ClientHello or a 256 KiB certificate message in memory.
- Registrations waiting for their certificate: 512 in all, 64 per source (see "Registration").
- Registrations whose certificate arrived, until their handshake ends: 256 in all (half of
  `QITS_PUBLIC_MAX_PENDING`), 32 per source (half of `QITS_PUBLIC_MAX_PENDING_PER_SOURCE`; twice
  per /56, four times per /48). The certificate proves nothing until CertificateVerify, and
  certificate bytes are public, so this state is capped too. After its check a registration has
  1 s for the rest of its flight. A registration without a certificate never closes one here.
  Registrations are TLS 1.3 only, so a client sends Certificate, CertificateVerify and Finished in
  one flight, in one write: whatever its distance, the rest arrives with the certificate. Room is
  made like this:
  - First goes a registration whose flight stalled: its handshake has not ended 100 ms after its
    certificate check ended, whatever it sent (a fragment of CertificateVerify is no progress). Its
    own source's first, then the longest stalled of all. An honest flight is already in the socket
    when the check ends, and what is left is the server's own CPU work (one signature): measured
    under a flood with the check slots full, at most 2.7 ms (11 ms with the race detector). No
    server resource is waited for after the check, and the wait for a check slot comes before it,
    so neither counts against a client. Only a client that holds back or splits its flight leaves
    a gap (a lost segment too: that client dials again).
  - At a source's cap it evicts only its own: half its places are a reserve, where only a stalled
    flight gives way; in the other half the oldest goes at once.
  - At the cap of all, a source holding more than its fair share (256 over the sources holding
    any), or more than the new one's source would, loses its longest-stalled one, else its oldest
    outside its reserve.
  - Else the new one ends as busy and its client dials again. Without pressure a stalled
    registration is closed by its deadline, 1 s after its check.

  Measured with a real TLS 1.3 client 100 ms away each way (behind a proxy that delays every
  flight, and with 1 % of the chunks split as by a lost segment) under 600 connections at once that
  send a valid certificate and stall, dialing again when closed: at 3000 such connections a second,
  20 of 20 from 200 other addresses and 40 of 40 from the client's own address, with and without
  the split chunks. Unthrottled (about 9000 a second from the client's own address), 2 to 11 of
  40 (and the same before this rule): there the limit is the waiting registrations, not this set.
  A flood from the client's own address cannot be told apart from it before its certificate, so
  it delays the client while it waits for a reserve place among the waiting registrations (above); a flood from
  more sources than 256 holding one each would delay it too. 4000 connections from 200 addresses
  that send a valid certificate and stall held about 300 goroutines and 19 MiB of heap, and 10 of
  10 registrations from another address went through (the review measured, before: 15 000
  connections, 9 591 goroutines, 210 MiB, 468 MiB from the system against the 320 MiB limit).
- Public connections after their handshake: 256 in all, 32 per client address. Past a cap the
  connection idle the longest (in all, or of that address) is closed to make room. A connection is
  busy only while one of its requests holds a forwarding place; one that forwards nothing (an
  unclaimed path, half a request, a body that is never read) is always evictable. Only when every
  connection is busy is the new one closed. So one client holding every place locks no one out. Registrations do not count
  here: their sessions have their own caps.
- HTTP/2: 16 streams per connection, 64 KiB of unread request body per connection and 32 KiB per
  stream, headers at most 16 KiB (also HTTP/1.1). Headers must arrive within 10 s; a request that is
  not forwarded must be read within 30 s; an idle connection stays until the connection cap needs its place (Go's HTTP/2 idle timer held
  closed connections' buffers, so there is none); an HTTP/2
  connection that can write nothing for 30 s closes. An HTTP/1.1 request with a body that is not
  forwarded (400, 404, 503) is answered with `Connection: close` and the connection closes at once;
  the body is not read.
- Bodies, both ways: a transfer has a budget of 30 s of waiting (`QITS_PUBLIC_BODY_TIMEOUT`). Each
  read of a request body and each write of a response spends the time it waits for the client, and
  earns one second per 1024 bytes moved (`QITS_PUBLIC_MIN_TRANSFER_RATE`), up to 30 s. When the
  budget is spent the request ends. So a client must keep up 1 KiB/s while a transfer waits for it;
  time between transfers (server-sent events waiting for the next event) does not count.
- Every forwarded request ends 5 minutes after it started (`QITS_PUBLIC_MAX_REQUEST_DURATION`),
  server-sent events included; their clients connect again.
- Forwarded requests at once: 64 in all, 32 per application (always below the total), 16 per
  claiming session, 8 per client address (an IPv6 /64; its /56 may hold 16 and its /48 32). Inside
  each scope one address (an IPv4 address, or an IPv6 /48: one site) holds at most a quarter of a
  session's places and a quarter of an application's, at least 2: 4 of a session's 16 and 8 of an
  application's 32. Every cap is checked when a request takes its place, and only then. A request
  past a cap waits up to 2 s for a place, with at most 64 waiting, then answers 503 with
  `Retry-After`. Nothing healthy is ever ended for a waiting request.
- While it waits, a request may end one running request, and only one **stalled on its client**:
  over the last 10 s it spent at least half the time waiting inside a read of its request body or
  a write of its answer, and moved less than 8 KiB/s (8 times the minimum rate); each direction's
  wait counts on its own. Or, the fallback: it is older than 30 s, moved less than 1 KiB/s over the
  last 10 s, and does not now wait for its service. A POST or PATCH whose body the service has in
  full may have been acted on: while it waits for the service's answer, the waits of its upload do
  not count. Once the answer's headers came, the usual rules apply: a client that does not read
  the answer stalls, whatever the method. A request whose client keeps up 8 KiB/s, a long poll, an idle server-sent events stream and a
  WebSocket are never ended. One stalled on its client goes before one of the fallback; then one of
  an application above its share; then the oldest. The ended request must hold a place the waiter
  can take: in its session when the session is full, in its application when that is full; when
  only the total is full, in the waiter's own application, or in an application above its share
  (64 over the applications holding places) while the waiter's is below it. A waiter blocked by a
  cap of its own address ends nothing. The waiter takes the ended request's place at once, and the
  ended request's reads and writes stop at once, even a write waiting on a client that grants no
  HTTP/2 window. At most one request is ended per 100 ms, and per second for the waiters of one
  address. The ended request answers 503 with `Retry-After` if its answer had not started (logged
  `evicted`, `stalled`, at most once per 10 s; counted `requestsEvicted`). Each forwarded request
  can hold yamux's smallest receive window, 256 KiB.
- Request rates. One address: 50 requests per second with a burst of 100 (an IPv4 address and an
  IPv6 /64; an IPv6 /56 twice and a /48 four times as much). Past it a request answers 429 with
  `Retry-After: 1` at once and is forwarded nowhere (counted `rateLimited`; logged `refused`,
  `too-fast`, at most once per 10 s). The rates are fixed, not settings. At most 30 000 addresses are kept;
  then a new address takes the place of the least recently used one only if that one's bucket is
  full again, else it shares one overflow bucket with the other new ones, so rotating addresses
  resets no one's rate. There is no rate per claiming session: concurrency bounds what a session
  receives (at most 16 requests at once, 4 of them from one address), and a shared rate would let
  a few addresses within their own rates use it up for everyone.
- Methods other than GET, HEAD, OPTIONS, POST, PUT, PATCH and DELETE (TRACE, CONNECT, unknown
  ones) answer 405 and are forwarded nowhere (counted `badRequest`).
- **What the caps cannot do.** Distinct addresses (IPv4 addresses, or IPv6 /48s) that an attacker
  needs to hold every place with requests that are not stalled (long polls, for example):
  - an application with one replica (16 places): 4 addresses (4 each);
  - an application with N ≥ 2 replicas (its 32 places): 4 addresses (8 each, 4 per session);
  - the whole host (64 places): 8 IPv4 addresses (8 each); IPv6 /48s hold up to 32 each, at most
    8 per application, so as few as 2 when 4 or more applications are claimed.
  A sustained attack from more addresses than this needs DDoS protection upstream of this host;
  this host does not try to tell such an attack from real load.
- A service's response headers: at most 64 KiB, else 502; they must arrive within 60 s of the
  request, else 504. (Go's transport alone takes 10 MiB and waits for ever.)
- Registrations waiting for their certificate: 512; claiming sessions: 128.
- Requests held after a start, waiting for a session to claim their path: as many as forwarded
  requests at once (64); one more answers 503 with `Retry-After` at once.

**Client addresses.** A per-address cap counts an IPv4 address (also written IPv4-mapped) by
itself and an IPv6 address by its /64. The service publishes in host mode (`publish_mode: host`),
so every client shows its own address and the per-address caps and rates act. There is no other
mode: swarm's ingress mode would show every client as the routing mesh's address (qits-2797), and
the caps would then not tell clients apart. `deployment_test.go` requires host mode, and the start
refuses the removed `QITS_PUBLIC_CLIENT_ADDRESSES`. The service cannot see from inside whether a
mesh stands in front of it.

`internal/config` `Budget` adds up the worst case of every limit (~257 MiB with the defaults). At
start the service reads the container's memory from its cgroup, sets the Go heap's soft limit to
85 % of it, and refuses to start if the worst case does not fit under that. A limit past its cap
logs one WARN line per 10 s with the counts, and the summary line counts every refusal.

## Known limit: one site with the platform

`public.qits.<domain>` is one origin for every claimant, and the same site as every private host
(`*.qits.<domain>`, the idp included). The platform's session cookie (`qits-session`, `qits-sid`
once renamed) is set by qits-idp for the whole domain (its device cookie, `__Host-qits-device`, is
host-only), and private services admit every https origin under it.
qits-public closes what this would give a claimant, with two rules (checked in headless Chrome,
`internal/story/browser_test.go`):

- A claimant gets nothing of a visiting platform user: the browser sends the platform cookies to
  the public host, and qits-public forwards none of them (`Cookie` above).
- Every page is sandboxed (`sandbox allow-scripts allow-forms allow-downloads`): its origin is opaque. Its
  requests carry `Origin: null`; it cannot read or write cookies or storage; it gets no same-site
  cookies on its requests. So a claimant's page:
  - cannot read a private API with the visitor's session (the request carries no session, and no
    private service admits `null`);
  - cannot write a cookie for the parent domain (`document.cookie` throws);
  - can send a request to a private host, the idp included, but without the visitor's cookies
    (a POST arrives with `Origin: null` and no `qits-session`);
  - cannot read another claimant's answers, nor its cookies.
  - What it can still do: navigate its own window, submit forms and send requests without
    credentials, to any host, as any web page on the internet can.
  - A page may also start a download of bytes it made itself (a blob) or of a link, which an
    anonymous link to the public host could do anyway; nothing of the visitor's session is
    reachable by it (`allow-downloads`).

So public pages are forms and plain scripts:

- A page's script cannot use cookies or storage, and its `fetch` to its own path is cross-origin
  (from `null`): it carries no cookie and can read the answer only if the service sends
  `Access-Control-Allow-Origin: *`. No credentialed fetch.
- A form POST from a page arrives with `Origin: null` and without the claimant's cookies (the
  POST is cross-site, so `SameSite` Lax and Strict cookies stay home). A top-level GET (a link, a
  typed address) carries them. State a form needs goes into the form.
- No popups, no service workers. A page can start a download (`allow-downloads`).

What stays: another host of the domain can still plant cookies and send requests to the public
host; a planted claim cookie does not pass (see "Cookies"). A visitor's own cookies of other hosts
(the platform session among them) still travel to the public host, where qits-public drops them.

The class goes away only with a registrable domain of its own for the public host, which shares
no site and no cookie scope with the platform. That is an owner decision, recorded on qits-3262.

## Settings

| Variable | Default | What |
|---|---|---|
| `QITS_HTTP_ADDR` | `:8080` | The plain listener. |
| `QITS_PUBLIC_ADDR` | `:8443` | The public port (published as 443). |
| `QITS_TLS_CERT_FILE`, `QITS_TLS_KEY_FILE` | set by the deployer (`tls: own`) | The public certificate chain and key, PEM. |
| `QITS_TLS_RELOAD_INTERVAL` | `1m` | How often the certificate files are checked. |
| `QITS_PUBLIC_CLAIM_TABLE` | required, set by the deployer | The claim table, JSON of contract C2. |
| `QITS_TRUST_ANCHORS` | required, set by the deployer | The platform's anchors, PEM CA certificates. |
| `QITS_PUBLIC_DRAIN_TIMEOUT` | `10s` | How long SIGTERM lets running public requests finish (inside the 15 s `stop_grace_period`; the release is dark meanwhile). |
| `QITS_PUBLIC_HOST` | `public.qits.<QITS_DOMAIN>` | The one name served (TLS server name and `Host`); sent as `Host` and `X-Forwarded-Host`. A bare DNS name, kept in lower case; with a scheme, user, port, path or trailing dot the start is refused. |
| `QITS_PUBLIC_HOLD_WINDOW`, `QITS_PUBLIC_HOLD_MAX` | `30s`, `10s` | The hold of a new task. |
| `QITS_PUBLIC_TASK_ID` | the host name | Names this task in `claimed`. |
| `QITS_PUBLIC_CLIENT_CERT_MAX_VALIDITY` | `24h10m` | The longest window of a registering client certificate. A larger value stops the start. |
| `QITS_PUBLIC_HANDSHAKE_FAILURE_BURST`, `QITS_PUBLIC_HANDSHAKE_FAILURE_REFILL` | `20`, `3s` | The limit on log lines of failed registration handshakes per source address. |
| `QITS_PUBLIC_MAX_REGISTERING` | `64`, at most `256` | Registration certificate checks at once; more wait. |
| `QITS_PUBLIC_SLOT_WAIT` | `5s`, at most `30s` | How long an arrived certificate waits for a check slot. |
| `QITS_PUBLIC_CERT_TIMEOUT` | `3s`, at most `30s` | From a registration's ClientHello to its certificate, and again for the rest of its handshake. |
| `QITS_PUBLIC_MAX_PENDING` | `512`, at most `4096` | Registrations waiting for their certificate; past it the oldest is closed. |
| `QITS_PUBLIC_MAX_HANDSHAKES` | `256`, at most `4096` | TLS handshakes at once; past it the oldest is closed. |
| `QITS_PUBLIC_MAX_HANDSHAKES_PER_SOURCE` | `16`, at most a sixteenth of `QITS_PUBLIC_MAX_HANDSHAKES` | TLS handshakes of one IPv4 address or IPv6 /64 (twice per /56, four times per /48); past it that source's own oldest is closed. |
| `QITS_PUBLIC_MAX_PENDING_PER_SOURCE` | `64`, at most an eighth of `QITS_PUBLIC_MAX_PENDING` | Registrations of one source waiting for their certificate (scopes as above); past it that source's own oldest is closed. |
| `QITS_PUBLIC_MAX_CONNECTIONS` | `256`, at most `4096` | Public connections after their handshake; past it the one idle the longest is closed, or the new one when none is idle. |
| `QITS_PUBLIC_MAX_REQUESTS` | `64`, at most `1024` | Public requests forwarded at once; past it a request waits up to 2 s, then 503. |
| `QITS_PUBLIC_MAX_REQUESTS_PER_SESSION` | `16`, at most `16` | Forwarded requests on one claiming session; past it 503. Not above the cap per application. At most 16: a session holds up to twice its requests in streams of 256 KiB, and the Go client library holds at most 8 MiB (32 windows) of unread data per session. |
| `QITS_PUBLIC_MAX_REQUESTS_PER_PRINCIPAL` | `32`, below `QITS_PUBLIC_MAX_REQUESTS` | Forwarded requests of one application. |
| `QITS_PUBLIC_BODY_TIMEOUT` | `30s`, at most `5m` | The waiting budget of a body transfer, each way. |
| `QITS_PUBLIC_MIN_TRANSFER_RATE` | `1024` bytes/s, from `64` to `1048576` | The slowest a client may send or read a body while the transfer waits for it. |
| `QITS_PUBLIC_MAX_REQUEST_DURATION` | `5m`, at most `1h` | Every forwarded request ends then. |
| `QITS_PUBLIC_MAX_CONNECTIONS_PER_SOURCE` | `32`, at most `4096` | Public connections of one client address (IPv6: one /64). |
| `QITS_PUBLIC_MAX_REQUESTS_PER_SOURCE` | `8`, at most `1024` | Forwarded requests of one client address (IPv6: one /64; its /56 twice, its /48 four times as many). |
| `QITS_PUBLIC_HANDSHAKE_TIMEOUT` | `10s`, at most `1m` | A public (browser) TLS handshake. |
| `QITS_PUBLIC_SUMMARY_INTERVAL` | `5m` | How often the `summary` line is written. |
| `QITS_PUBLIC_FIRST_CLAIM_TIMEOUT` | `10s`, at most `1m` | A session with no granted claim by then ends. |
| `QITS_PUBLIC_MAX_SESSIONS` | `128`, at most `1024` | Claiming sessions in all. |
| `QITS_PUBLIC_MAX_SESSIONS_PER_PRINCIPAL` | `16`, at most `64` and half of `QITS_PUBLIC_MAX_SESSIONS` | Claiming sessions of one application: twice its replicas. |

A limit cannot be turned off: zero, a negative value or one above its maximum stops the start.
`QITS_DOMAIN` is required unless `QITS_PUBLIC_HOST` is set. No `QITS_RESOURCE_IDP_*`: the service
has no idp client.

## Building and tests

The service starts only in a container's own namespaces, as 1001 with `NET_ADMIN` from its file
capability (see "No connection out"); `go run .` on a workstation refuses to start. The tests do not need it.

    go vet ./... && go test ./...

- The browser tests (`internal/story/browser_test.go`, and the review's Chrome checks beside it)
  run Chrome's headless shell (`chrome-headless-shell`): from `PATH`, else the newest under
  `PLAYWRIGHT_BROWSERS_PATH` (the ci-slot image: `/ms-playwright`) or `~/.cache/ms-playwright`
  (`npx playwright install chromium-headless-shell`). Not the full Chrome: Chrome for Testing 153
  with `--headless=new --dump-dom` never prints the page nor exits. Without the shell they skip on a
  workstation and fail in a CI step (where `QITS_CI_SHA` is set), so CI cannot pass without them.
  Chrome runs with `--no-sandbox` (a step container has no user namespace and sets
  no_new_privs; the pages are the test's own, on loopback), in a process group of its own that is
  killed and reaped after each page; a page that takes 30 s, or whose load fails with `ERR_NETWORK_CHANGED`, is tried once more. Every other test
  runs or fails.
- `internal/story` runs the whole service in one process: the handed-over table and anchors, the
  one public listener, two CAs (the public certificate's issuer and the anchors), and small claiming
  services (`internal/testclient`, the client side of C3; the real client is
  qits-integrations-golib `publicclaim`).
- `deployment_test.go` holds `.config/qits/deployments.yml` to an isolated deployment and the code
  free of the old internal registration address.
- The call guard links libpact_ffi (CGO); see qits-integrations-golib's README.

## Contracts

Declared in `.config/qits/release.yml`, checked by qits-integrations-golib `contracts`
(`internal/contracts`):

- **No OpenAPI document, no golden masters.** The service has no API of its own; health probes stay
  out of an OpenAPI document, as in qits-githost-goservice.
- **No pacts.** The service makes no call. The call guard (`TestEveryCallHasAPact`) runs with no
  pacts, so any call site fails the build.

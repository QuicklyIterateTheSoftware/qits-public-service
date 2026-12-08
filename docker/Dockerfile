# qits-public: one static Go binary on UBI minimal.
#
# Build from the repository root:
#
#     docker build -f docker/Dockerfile --build-arg QITS_DOMAIN=<domain> \
#       --secret id=qits-client-id,src=<file> --secret id=qits-client-secret,src=<file> .
#
# MODULES COME THROUGH THE PLATFORM, never from proxy.golang.org: GOPROXY is the platform
# registry's hosted modules, then qits-mirror's cache of proxy.golang.org, then off. The go-service
# recipe passes GOPROXY and GONOSUMDB as build args; without them both are derived from
# QITS_DOMAIN. Both hosts are gated: the RUN that downloads turns the two secrets into a netrc
# (login = id, password = secret). go.mod and go.sum are copied first, so the download is a cached
# layer until they change, and the build runs with GOPROXY=off.

ARG QITS_DOMAIN=wohlben.eu

# --- build: the static binary -----------------------------------------------------------------
FROM mirror.qits.${QITS_DOMAIN}/hub/library/golang:1.27 AS build
ARG QITS_DOMAIN
ARG GOPROXY
ARG GONOSUMDB
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=qits-client-id \
    --mount=type=secret,id=qits-client-secret \
    set -eu; \
    GOPROXY="${GOPROXY:-https://registry.qits.$QITS_DOMAIN/artifacts/go/go,https://mirror.qits.$QITS_DOMAIN/mirror/go/golang,off}"; \
    GONOSUMDB="${GONOSUMDB:-qits.$QITS_DOMAIN}"; \
    export GOPROXY GONOSUMDB; \
    id="$(cat /run/secrets/qits-client-id 2>/dev/null || true)"; \
    secret="$(cat /run/secrets/qits-client-secret 2>/dev/null || true)"; \
    if [ -n "$secret" ]; then \
      NETRC=/tmp/qits-netrc; export NETRC; \
      (umask 077; printf 'machine registry.qits.%s login %s password %s\nmachine mirror.qits.%s login %s password %s\n' \
        "$QITS_DOMAIN" "$id" "$secret" "$QITS_DOMAIN" "$id" "$secret" > "$NETRC"); \
    fi; \
    status=0; \
    go mod download || status=$?; \
    rm -f /tmp/qits-netrc; \
    exit "$status"
COPY . .
RUN GOPROXY=off go build -trimpath -ldflags '-s -w' -o /out/qits-public .

# --- runtime ------------------------------------------------------------------------------------
FROM mirror.qits.${QITS_DOMAIN}/redhat/ubi9/ubi-minimal:9.6
WORKDIR /work

# curl-minimal is already in the image, for the deployer's health check.
# Owned by root and not writable by the service's user 1001.
COPY --from=build --chown=0:0 --chmod=0755 /out/qits-public /work/qits-public

# 8443: public TLS and the registration of claiming services (the only published port).
# 8080: health, for the container's own health check.
EXPOSE 8080 8443
# NET_ADMIN ONLY FOR THE FIRST MOMENT, AND ONLY FOR THIS BINARY (qits-3523): the image runs as
# 1001:1001, and the binary's file capability gives it NET_ADMIN at start (the deployment grants it
# with `cap_add: NET_ADMIN`; without it the binary does not start). It installs nftables rules in
# its own network namespace that block every new outbound connection, checks them, drops every
# capability, sets no_new_privs and executes itself again, now with nothing. It refuses to start if
# any step fails, and refuses to run as root. Every other process in the container (the health
# check's curl, any exec) runs as 1001 with no capability. See the README, "No connection out".
RUN setcap cap_net_admin+ep /work/qits-public
USER 1001:1001

# CLIENT ADDRESSES: the deployment publishes in swarm's ingress mode (`publish_mode: ingress` in
# .config/qits/deployments.yml), so every client shows the routing mesh's address, never its own
# (qits-2797). A per-source cap would be one cap on everyone, so it is switched off here, where the
# publish mode is decided; deployment_test.go keeps the two in step. Without this value the
# per-source caps apply.
ENV QITS_PUBLIC_CLIENT_ADDRESSES=shared-ingress
ENTRYPOINT ["/work/qits-public"]

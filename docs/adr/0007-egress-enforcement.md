# ADR 0007: Upstream destination and egress enforcement

- Status: Accepted
- Date: 28 November 2026
- Work package: WP6.2 (findings M6-F03, F04, F05, F06, F13, F14, F15)

## Context

Milestone 6 checked upstream hostnames against an allowlist and checked the
DNS answer, then let the SDK open its own connection. That left four gaps:

- any port on an allowlisted host was accepted;
- the client resolved the name a second time, so a DNS-rebinding answer could
  differ from the one that was checked;
- the client inherited `HTTP(S)_PROXY` from the environment and followed
  same-origin redirects;
- nothing at the network layer stopped the gateway from reaching internal
  services or cloud metadata endpoints.

Invariant I-4 requires that only gateway-managed configuration and approved
endpoints decide where a tool executes.

## Decision

1. **Exact destinations.** `UPSTREAM_ALLOWED_DESTINATIONS` lists exact
   `scheme://host[:port]` entries. HTTPS defaults to port 443; any other port
   must be listed explicitly. Plain HTTP is accepted only in `local`/`test`.
   One parser (`app/mcp_gateway/destinations.py`) canonicalizes hosts and
   rejects ambiguous forms:
   - userinfo, query strings and fragments;
   - non-ASCII hosts (punycode is required);
   - IPv6 zone identifiers;
   - every non-dotted-quad numeric IPv4 spelling (`127.1`, `0x7f000001`,
     `2130706433`, octal, leading zeros).

   `UPSTREAM_ALLOWED_HOSTS` is removed and refused at startup.
2. **Address policy.** Every resolved address must pass; a mixed answer is
   refused. Always blocked:
   - unspecified, link-local and cloud metadata addresses (AWS, GCP, Azure,
     Alibaba);
   - shared CGNAT, multicast, reserved, documentation and benchmarking ranges;
   - IPv4-mapped, NAT64, 6to4 and Teredo IPv6.

   Loopback, RFC 1918 and ULA addresses are permitted only through the
   development exception `UPSTREAM_ALLOW_PRIVATE_NETWORKS`. Startup refuses
   that exception outside `local`/`test`.
3. **Pinned connections (direct mode).** The gateway resolves once before
   dispatch. It then connects only to the validated addresses, through a
   custom httpcore2 network backend that refuses any other host or port.
   TLS SNI and certificate verification still use the hostname.
4. **Egress proxy (proxy mode).** When `UPSTREAM_EGRESS_PROXY_URL` is set,
   all upstream traffic goes through it. The gateway does not resolve names
   itself: the proxy resolves once, applies the same address deny list and
   admits only the allowlisted host/port pairs. Production startup requires a
   proxy.
5. **Proxy product: Squid** (`ubuntu/squid`, pinned by digest). Squid is
   mature, small to configure, and available as a maintained container image.
   Its destination rules are generated from `UPSTREAM_ALLOWED_DESTINATIONS`
   by `app.cli.render_egress_config`, so the proxy and the gateway cannot
   drift apart. Smokescreen was considered; it would need a custom image
   built from source for Compose.
6. **Network isolation in Compose.** `api` sits only on `asg_internal`
   (`internal: true`), which has no route out. `egress-proxy` is the only
   service on an external network. socat forwarders publish the API and
   PostgreSQL to the host loopback, because a container on an internal
   network cannot publish ports.
7. **Client hygiene.** The outbound client:
   - ignores environment proxies;
   - refuses every 3xx response, including the SDK's own same-origin
     redirect following;
   - strips `Authorization`, `Cookie` and `Proxy-Authorization`;
   - refuses any request whose destination differs from the approved one.

## Consequences

- `deploy/egress/verify_egress.py` proves enforcement from inside the
  gateway container, and the CI `egress` job runs it. Direct IPv4 and IPv6
  egress fail; the proxy refuses non-allowlisted hosts, other ports,
  metadata, loopback and container addresses.
- Proxy mode has no gateway-side DNS check. This is deliberate: a second
  resolution would reopen the check/use gap. The proxy is the enforcement
  point.
- The local Compose proxy blocks private ranges, so mock upstreams that run
  inside Compose need an explicit, reviewed development exception (M7A).
- Production hardening is Milestone 8: managed destination policy,
  private-CA support, per-tenant connection pools and circuit breakers.

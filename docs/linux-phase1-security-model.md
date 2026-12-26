# FocusGuard Linux Phase 1 security model

## Protection layers

1. Policy validation and curated, digest-verified domain feeds.
2. Local dnsmasq configuration generated from the effective policy.
3. Firefox enterprise policy disables Firefox DNS-over-HTTPS.
4. Chromium enterprise policy disables Chromium's built-in DoH and QUIC.
5. nftables rules can reject conventional outbound TCP/UDP DNS on port 53.
6. Atomic, backup-preserving deployment and explicit preflight reporting.

## Important limits

These layers are defense in depth, not a claim of absolute bypass resistance.
DoH can use many changing endpoints and ordinary HTTPS; VPNs and proxies tunnel
traffic; alternate browser builds may ignore managed policies; administrator
access can remove local controls. A local dnsmasq configuration does not become
the system resolver merely because its file exists. Resolver integration must
be installed and verified for the active network manager and distribution.

FocusGuard must not silently rewrite NetworkManager, systemd-resolved,
`/etc/resolv.conf`, firewall policy, or browser installations. Before enabling
enforcement, the installer must detect the active resolver, preserve its
configuration, verify dnsmasq health, and provide a tested rollback path.

## Feed trust

A SHA-256 digest detects content changes only if the expected digest is obtained
through an independently trusted review/update channel. A digest downloaded
from the same untrusted feed server is not an authenticity guarantee. Never
ship an unreviewed feed as a mandatory list.

## Acceptance evidence

Automated unit tests prove deterministic rendering and validation. They do not
prove live DNS interception, browser policy pickup, firewall persistence, or
resistance to VPN/DoH bypass. Those require real-device integration tests on
the target Linux distribution.

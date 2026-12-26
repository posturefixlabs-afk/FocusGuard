# FocusGuard Linux Phase 1 security model

## Protection layers

1. Validated policy and locally reviewed SHA-256-verified domain feeds.
2. NetworkManager dnsmasq plugin integration for local DNS filtering, with pre-activation backups, resolver verification, a blocked-domain lookup check and automatic rollback on failure.
3. Reversible hosts-file filtering that preserves unmanaged entries.
4. Firefox and Chromium managed-policy generation to disable supported browser DoH paths.
5. Reviewable nftables rules for conventional outbound TCP/UDP DNS on port 53.
6. Atomic configuration writes and explicit rollback state.

## NetworkManager activation

FocusGuard uses NetworkManager's dnsmasq plugin rather than replacing /etc/resolv.conf directly or running a competing standalone dnsmasq service. It writes:
- /etc/NetworkManager/conf.d/90-focusguard-dns.conf
- /etc/NetworkManager/dnsmasq.d/focusguard.conf

Before writing, it rejects conflicting DNS plugin settings in NetworkManager configuration. It stores first-original backups and a rollback manifest under /var/lib/focusguard. After restarting NetworkManager it verifies that /etc/resolv.conf points to the local DNS proxy and that one configured blocked domain resolves to 0.0.0.0. Failure triggers restoration and a best-effort NetworkManager restart with the old configuration.

The integration is deliberately explicit; merely installing FocusGuard does not restart networking. If a system uses a resolver layout that does not cooperate with NetworkManager's dnsmasq plugin, activation should fail and roll back rather than silently replace the resolver.

## Feed trust

The importer accepts a local feed plus an expected SHA-256 digest. A digest detects content changes only if the expected value comes from an independently trusted review/update channel. A digest calculated from the same untrusted downloaded file is not an authenticity guarantee. FocusGuard does not silently download or trust a remote feed. Review the source, scope, licensing, false-positive risk and update process before importing it.

## Browser and firewall limits

Browser policy generation does not prove that a particular Firefox/Chromium package reads that policy path. Snap, Flatpak and vendor builds may use different policy locations or ignore system policies. Confirm policy pickup in each installed browser.

The nftables template only blocks ordinary outbound TCP/UDP DNS on port 53. It is not automatically applied and does not comprehensively block DoH, DoT, VPNs, proxies, tunnels, QUIC-based alternatives or direct-IP access. Never replace a user's existing firewall ruleset wholesale.

## Important limits

These layers are defence in depth, not a claim of absolute bypass resistance. Administrator access can remove local controls; encrypted transports and tunnelling can bypass conventional DNS filtering. No software running on a device can guarantee literal zero bypass if its owner retains unrestricted root access or can reset/reinstall the operating system.

## Acceptance evidence

Automated tests prove deterministic rendering, policy validation, feed integrity checks and transactional file rollback logic. They do not prove live DNS interception, NetworkManager compatibility on a particular Linux Mint installation, browser policy pickup, firewall persistence, real-world feed coverage or resistance to VPN/DoH bypass. Those require real-device integration tests on the target distribution.


## systemd-resolved backend (separate implementation)

On systems using the systemd-resolved stub at 127.0.0.53, FocusGuard has a separate backend; do not use the NetworkManager dnsmasq-plugin activation command. The backend installs:
- /etc/systemd/resolved.conf.d/99-focusguard.conf, routing the catch-all DNS route to 127.0.0.1 while retaining the 127.0.0.53 stub listener.
- /etc/focusguard/dnsmasq-resolved.conf, a dedicated loopback-only dnsmasq configuration with explicit upstream servers and block rules.
- /etc/systemd/system/focusguard-dnsmasq.service, a dedicated service independent of NetworkManager's dnsmasq plugin.

The default upstreams are Cloudflare DNS (1.1.1.1 and 1.0.0.1). Choose different upstream IPs explicitly with repeated --upstream options if desired. The dnsmasq configuration uses no-resolv and rejects loopback upstreams so it cannot forward back into systemd-resolved. Existing explicit global DNS or routing directives in resolved.conf and its drop-ins cause activation to refuse rather than silently override them.

Activation backs up the first original versions, validates the dnsmasq configuration, starts the dedicated service, restarts systemd-resolved, and checks a configured blocked domain through resolvectl. Rollback disables the dedicated service, restores the files, reloads systemd units and restarts systemd-resolved. The backend refuses unmanaged files at its target paths and refuses duplicate activation until rollback.

Commands:
```bash
sudo focusguard resolved-activate
sudo focusguard resolved-rollback
```

For another upstream:
```bash
sudo focusguard resolved-activate --upstream 9.9.9.9 --upstream 149.112.112.112
```

This backend is implemented and covered by isolated tests, but has not yet been exercised on the target Linux Mint machine. Do not activate it until local tests pass and the live acceptance procedure is reviewed. In particular, test normal permitted lookups, blocked lookups, reboot persistence, network reconnection, service failure recovery and rollback with the machine's actual resolver configuration. A static upstream choice will not automatically follow changes to DNS servers advertised by DHCP. This remains a known limitation to resolve or explicitly accept before Phase 1 acceptance.

# FocusGuard Linux Phase 1 security model

## Protection layers

1. Validated policy and locally reviewed SHA-256-verified domain feeds.
2. NetworkManager dnsmasq plugin integration for compatible resolver configurations.
3. A separate systemd-resolved backend for hosts using the 127.0.0.53 stub.
4. Reversible hosts-file filtering that preserves unmanaged entries.
5. Firefox and Chromium managed-policy generation to disable supported browser DoH paths.
6. Reviewable nftables rules for conventional outbound TCP/UDP DNS on port 53.
7. Atomic configuration writes, first-original backups and explicit rollback state.

## DNS integration selection

Do not activate both DNS backends together.

### NetworkManager backend

FocusGuard uses NetworkManager's dnsmasq plugin rather than replacing /etc/resolv.conf directly or running a competing standalone dnsmasq service. It writes:
- /etc/NetworkManager/conf.d/90-focusguard-dns.conf
- /etc/NetworkManager/dnsmasq.d/focusguard.conf

Before writing, it rejects conflicting DNS plugin settings in NetworkManager configuration. It stores first-original backups and a rollback manifest under /var/lib/focusguard. After restarting NetworkManager it verifies the local resolver and a configured blocked-domain lookup. Failure triggers restoration and a best-effort NetworkManager restart with the old configuration.

This integration is deliberately explicit. If a system uses a resolver layout that does not cooperate with NetworkManager's dnsmasq plugin, activation should fail and roll back rather than silently replace the resolver.

### systemd-resolved backend

On systems using the systemd-resolved stub at 127.0.0.53, use this separate backend rather than the NetworkManager dnsmasq-plugin activation command. It installs:
- /etc/systemd/resolved.conf.d/99-focusguard.conf, routing the catch-all DNS route to 127.0.0.1 while retaining the 127.0.0.53 stub listener.
- /etc/focusguard/dnsmasq-resolved.conf, a dedicated loopback-only dnsmasq configuration with explicit upstream servers and block rules.
- /etc/systemd/system/focusguard-dnsmasq.service, a dedicated service independent of NetworkManager's dnsmasq plugin.

The default upstreams are Cloudflare DNS (1.1.1.1 and 1.0.0.1). Choose different upstream IPs explicitly with repeated --upstream options if desired. The dnsmasq configuration uses no-resolv and rejects loopback upstreams so it cannot forward back into systemd-resolved. Existing explicit global DNS or routing directives in resolved.conf and its drop-ins cause activation to refuse rather than silently override them.

Activation backs up first-original versions, validates the dnsmasq configuration, starts the dedicated service, restarts systemd-resolved, and verifies both A and AAAA blocking answers for a configured blocked domain. Rollback disables the dedicated service first, restores the files, reloads systemd units and restarts systemd-resolved. The backend refuses unmanaged files at its target paths, rejects target symlinks and refuses duplicate activation until rollback.

The default upstream IPs are static; the backend does not automatically follow DNS servers advertised by DHCP. A change in the network's upstream DNS therefore requires an explicit configuration update and reactivation.

Commands:
```bash
sudo focusguard resolved-activate
sudo focusguard resolved-rollback
```

For another upstream:
```bash
sudo focusguard resolved-activate --upstream 9.9.9.9 --upstream 149.112.112.112
```

## Feed trust

The importer accepts a local feed plus an expected SHA-256 digest. A digest detects content changes only if the expected value comes from an independently trusted review/update channel. A digest calculated from the same untrusted downloaded file is not an authenticity guarantee. FocusGuard does not silently download or trust a remote feed. Review the source, scope, licensing, false-positive risk and update process before importing it.

## Browser and firewall limits

Browser policy generation does not prove that a particular Firefox/Chromium package reads that policy path. Snap, Flatpak and vendor builds may use different policy locations or ignore system policies. Confirm policy pickup in each installed browser.

The nftables template only blocks ordinary outbound TCP/UDP DNS on port 53. It is not automatically applied and does not comprehensively block DoH, DoT, VPNs, proxies, tunnels, QUIC-based alternatives or direct-IP access. Never replace a user's existing firewall ruleset wholesale.

## Important limits

These layers are defence in depth, not a claim of absolute bypass resistance. Administrator access can remove local controls; encrypted transports and tunnelling can bypass conventional DNS filtering. No software running on a device can guarantee literal zero bypass if its owner retains unrestricted root access or can reset/reinstall the operating system.

## Acceptance evidence

### Automated tests

On 2026-12-26, 90 tests passed locally on commit `e642f89`; `pip check` reported no broken requirements. GitHub Actions also passed 90 tests on `e642f89`. The subsequent `.gitignore`-only commit did not change application code. Automated CI validates deterministic feed generation, policy validation, rendering and rollback logic; it is not a substitute for target-machine acceptance.

### Target Linux Mint machine (2026-12-26)

The systemd-resolved backend was tested on the target Linux Mint machine using the committed 76,831-domain adult policy.

**Activation and live DNS checks**
- Activation reported successful verification.
- The configured test domain returned `0.0.0.0` for A and `::` for AAAA.
- `example.com` resolved normally.
- Outbound connectivity to `1.1.1.1` succeeded with no packet loss in the three-packet check.

**Rollback**
- The rollback command reported that the previous systemd-resolved configuration was restored.
- The dedicated dnsmasq service was inactive.
- The global resolver override disappeared.
- Wi-Fi DNS returned to `192.168.18.1`.
- `example.com` resolved normally after rollback.

**Reboot persistence**
- Filtering was left active before reboot.
- After reboot, `focusguard-dnsmasq.service` was both enabled and active.
- Global DNS remained routed through `127.0.0.1`.
- The configured test domain remained blocked for both A and AAAA.
- `example.com` resolved normally and outbound connectivity succeeded with no packet loss in the three-packet check.

**Wi-Fi reconnection**
- The active `Home` Wi-Fi profile was disconnected and reconnected through NetworkManager.
- NetworkManager reported successful reconnection.
- The dnsmasq service remained active and global DNS remained routed through `127.0.0.1`.
- The configured test domain remained blocked for A and AAAA.
- `example.com` resolved normally and outbound connectivity succeeded with no packet loss in the three-packet check.

### Remaining acceptance work

The target-machine tests establish activation/rollback, reboot persistence and recovery after disconnecting/reconnecting the same Wi-Fi profile. They do not establish:
- Switching to a different Wi-Fi/network.
- Recovery when DHCP advertises a different upstream DNS server.
- Automatic upstream DNS discovery or updates; the current systemd-resolved backend uses explicitly configured static upstream IPs.
- Browser policy pickup in the actual installed Firefox/Chromium packages.
- Live nftables enforcement or firewall persistence.
- Resistance to DoH, DoT, VPN, proxy, tunnel or direct-IP bypasses.

Keep these as open acceptance items. Do not describe Phase 1 as tamper-resistant, universally bypass-proof or fully accepted until the release scope and remaining checks are resolved.

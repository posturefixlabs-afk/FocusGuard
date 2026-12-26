# FocusGuard

FocusGuard is a personal website-blocking project with a Linux Mint enforcement stack and an independent Android DNS-filtering companion. Each platform has its own enforcement and acceptance requirements. See [Android setup, signing and security limits](android/README.md).

## Linux Phase 1 capabilities

- Validates policy domains and keeps the adult category mandatory.
- Imports locally reviewed domain feeds only after exact SHA-256 verification.
- Supports hosts-file filtering with a first-original backup and rollback.
- Supports explicit NetworkManager dnsmasq integration and a separate systemd-resolved backend, both with backups, resolver verification and rollback.
- Generates managed Firefox and Chromium policy files.
- Generates reviewable nftables rules for conventional DNS port 53 restrictions.
- Includes automated tests for policy, feed parsing, configuration rendering, deployment and rollback logic.

## Requirements

- Linux Mint / Ubuntu-based distribution
- Python 3.10+
- sudo access for system changes
- NetworkManager and dnsmasq for DNS integration

## Development install

```bash
git clone https://github.com/posturefixlabs-afk/FocusGuard.git
cd FocusGuard
git switch feature/phase2-protection-diagnostics
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e . pytest
pytest -q
```

## Configure a reviewed adult-domain feed

FocusGuard deliberately ships without silently trusting an unreviewed third-party list. Obtain a feed from a source you have reviewed, save it locally as a plain-domain or hosts-format text file, and obtain its expected SHA-256 through a separately trusted review channel.

```bash
sha256sum domains.txt
sudo focusguard import-feed domains.txt --sha256 YOUR_REVIEWED_SHA256 --category adult
```

The SHA-256 must be independently reviewed. Computing a digest from the same untrusted download does not establish that the feed is safe or authentic. Feed parsing has a 10 MiB size limit and rejects invalid/empty content.

A reviewed snapshot is maintained in this repository. Its seven immutable source revisions, attribution notes, exclusion record, source hashes and generated-feed hash are in `data/adult-sources.json`. Rebuild it with:

```bash
python tools/build_adult_blocklist.py
```

The current committed snapshot contains 369,783 unique domains. Its expected SHA-256 is recorded in the manifest. Review the source and attribution documentation in [docs/adult-blocklist.md](docs/adult-blocklist.md) before importing it. To import this exact reviewed snapshot:

```bash
sudo focusguard import-feed data/adult-domains.txt --sha256 043211fb40f2bce6c2c7e8d2cb9f2d1e6415b481a823626d24e2351eba275ad3 --category adult
```

Importing only updates the local policy; it does not activate DNS enforcement.

You can also add an individual domain:

```bash
sudo focusguard add example.com --category adult
```

## Activate DNS filtering

First inspect the machine and policy:

```bash
focusguard status
focusguard doctor
```

`focusguard doctor` selects the recorded DNS backend and performs read-only
checks. For systemd-resolved it checks service activity, global resolver
routing, a blocked-domain answer and normal DNS. For NetworkManager it checks
the local resolver route and blocked/normal lookups. It refuses ambiguous
state where both backend manifests exist. It never changes the system.

For a host using NetworkManager's dnsmasq plugin, use:

```bash
sudo focusguard network-activate
sudo focusguard network-rollback
```

For a host whose `/etc/resolv.conf` uses the systemd-resolved stub at `127.0.0.53`, use the separate systemd-resolved backend instead:

```bash
sudo focusguard resolved-activate
sudo focusguard resolved-rollback
```

For the systemd-resolved backend, an optional conservative watchdog can restart
only the dedicated dnsmasq service if it becomes inactive. It does not rewrite
DNS routes or configuration and does not attempt recovery for the
NetworkManager backend. Install or remove it explicitly:

```bash
sudo focusguard watchdog-install
sudo systemctl status focusguard-watchdog.timer
sudo focusguard watchdog-remove
```

The timer checks every minute. In systemd-resolved mode it can restart only
the dedicated dnsmasq service if it becomes inactive. In NetworkManager mode
it runs read-only DNS checks and issues `nmcli general reload` only when a
check fails; it does not restart NetworkManager or rewrite connection profiles.
This is recovery, not tamper protection: a privileged user can disable it, and
it cannot repair an invalid upstream network or defeat a VPN/proxy bypass.

Do not run both DNS backends together. The systemd-resolved backend installs a dedicated loopback-only dnsmasq service and routes the global DNS domain to it while retaining the systemd-resolved stub listener. Its default upstreams are Cloudflare DNS (1.1.1.1 and 1.0.0.1); choose another provider with repeatable `--upstream` options:

```bash
sudo focusguard resolved-activate --upstream 9.9.9.9 --upstream 149.112.112.112
```

Both activation paths are explicit and transactional: they inspect for conflicting settings, preserve first-original backups, verify a blocked-domain lookup and attempt restoration if activation fails. Review the resolver-specific limitations in [the Linux security model](docs/linux-phase1-security-model.md) before activation. In particular, systemd-resolved uses static upstream IPs and does not automatically follow DHCP-advertised DNS changes.

## Hosts-file, browser and firewall layers

The separate hosts-file layer can be applied and rolled back with:

```bash
sudo focusguard apply
sudo focusguard rollback
```

The deployment module can generate managed Firefox and Chromium policies and a reviewable nftables rules file. These artifacts are not automatically applied by DNS activation. Browser policy locations vary between distro packages, Snap, Flatpak and vendor builds; verify that the actual installed browser reads the policy before relying on it.

The nftables rules only restrict conventional outbound TCP/UDP DNS on port 53. They are not a complete encrypted-DNS, VPN, proxy or tunnel defence and are not automatically loaded into the live firewall.

## Optional application blocking

The Linux app blocker can terminate selected processes owned by one non-root
desktop account. It matches the Linux process `comm` field (1–15 characters),
not executable paths; inspect a process with `ps -o comm= -p PID` before
adding it. It does not kill system services or processes belonging to other
users. Choose names carefully; do not block shells, terminals or essential
desktop components.

```bash
sudo focusguard app-block-add firefox
sudo focusguard app-block-add vlc
sudo focusguard app-block-list
sudo focusguard app-blocker-install
sudo focusguard app-block-remove vlc
sudo focusguard app-blocker-remove
```

When invoked through `sudo`, the default target is `SUDO_USER`; use
`--user USERNAME` to choose explicitly. The service runs with only the
`CAP_KILL` capability, checks the configured user's process table once per
second, and reloads the list while running. A matched process receives
SIGTERM and then SIGKILL after a short grace period. This is intentionally
opt-in: it can cause unsaved work to be lost. A user with administrator/root
access can disable or bypass it, and alternate executable names can evade
process-name matching.

## Local management dashboard

Start the authenticated, loopback-only dashboard from a terminal:

```bash
sudo focusguard dashboard
```

Open `http://127.0.0.1:8765` on the same computer and enter the access token
printed in the terminal. The dashboard can inspect policy state, toggle the
optional social/entertainment categories, and manage timed focus sessions.
Policy changes are applied to the single recorded DNS backend and rolled back
if verification fails. The server refuses non-loopback binding and requires a
bearer token for API requests. Do not expose this dashboard through a reverse
proxy or port forward.

## Browser and firewall enforcement

After importing the reviewed domain policy, install the managed browser
policies and reviewable DNS/firewall configuration:

```bash
sudo focusguard configs-install
```

This installs Firefox and Chromium enterprise policies intended to disable
their built-in encrypted DNS, plus the generated dnsmasq and nftables files.
Browser package formats differ; verify that your installed browser actually
loads its enterprise policy before relying on it. Restore the first-original
files with `sudo focusguard configs-rollback`.

Activate exactly one DNS backend first and verify it with `focusguard doctor`.
The firewall activation also verifies that the active dnsmasq process runs
under the dedicated `dnsmasq` account before it installs the exception for
upstream DNS.

To activate the separate nftables layer:

```bash
sudo focusguard firewall-activate
sudo focusguard firewall-rollback
```

The firewall rules block outbound conventional DNS on port 53 and DNS-over-TLS
or DNS-over-QUIC on port 853, while allowing loopback DNS to FocusGuard and
allowing upstream port-53 queries only from the dedicated unprivileged
`dnsmasq` system account. FocusGuard verifies that account exists and runs
its resolver under that account before enabling the exception. This
is a system-wide change, so activate it only after reviewing the generated
`/etc/focusguard/firewall.nft` file. The activation is explicit and installs a dedicated systemd service so the
rules are restored at boot. It can be rolled back with the command above;
rollback disables the service and removes the table. Do not edit the FocusGuard
table manually while it is active. Roll back the firewall before running
`configs-rollback`, because that command removes the generated rules file.

No firewall rule can reliably distinguish all DNS-over-HTTPS traffic from
ordinary HTTPS. Managed browser policies help only in browsers that enforce
them. VPNs, proxies, tunnels, alternate browser builds, direct IP connections
and unrestricted administrator access remain possible bypasses.

## Focus sessions and recurring schedules

Add reviewed social and/or entertainment domain lists before using focus mode.
A timed focus session temporarily enables those categories, refreshes the active
DNS backend, and restores the previous category selection when it expires:

```bash
sudo focusguard focus-start 50
focusguard focus-status
sudo focusguard focus-stop
```

For automatic expiry and recurring schedules, install the watchdog timer:

```bash
sudo focusguard watchdog-install
sudo focusguard schedule-add weekday-study --days mon,tue,wed,thu,fri --start 08:00 --duration 50
focusguard schedule-list
sudo focusguard schedule-remove weekday-study
```

Schedules use the machine's local timezone and are evaluated once per minute.
The timer also attempts the limited service recovery described above. Remove
the timer with `sudo focusguard watchdog-remove`. Scheduled focus changes only
the configured DNS categories; it does not terminate running applications or
override VPNs, encrypted DNS, administrator access or other bypass paths.

## Security limits and acceptance

No local program can promise zero bypass when a device owner retains unrestricted root access or can reinstall the OS. DNS filtering does not comprehensively defeat DNS-over-HTTPS, DNS-over-TLS, VPNs, proxies, tunnels, alternate browsers or direct-IP access.

Automated CI validates code paths in GitHub's Ubuntu runner. It does not prove compatibility with every Linux Mint installation, browser policy pickup, firewall behavior, reboot persistence, network reconnection or real-world blocklist coverage.

### Target-machine integration evidence (Linux Mint, 2026-12-26)

The systemd-resolved backend was exercised on the target Linux Mint machine using the committed 76,831-domain adult policy.

- **Activation and DNS behavior:** activation reported successful verification. The configured test domain returned `0.0.0.0` for A and `::` for AAAA. `example.com` resolved normally, and outbound connectivity to `1.1.1.1` succeeded with no packet loss in the three-packet check.
- **Rollback:** rollback restored the previous systemd-resolved configuration. The dedicated dnsmasq service became inactive, the global resolver override disappeared, Wi-Fi DNS returned to `192.168.18.1`, and `example.com` resolved normally.
- **Reboot persistence:** with filtering deliberately left active, the machine was rebooted. After startup, the dnsmasq service was still enabled and active, global DNS still routed through `127.0.0.1`, the test domain remained blocked for A and AAAA, `example.com` resolved, and outbound connectivity succeeded with no packet loss in the three-packet check.
- **Wi-Fi reconnection:** the active `Home` Wi-Fi profile was disconnected and reconnected through NetworkManager. The connection returned successfully; dnsmasq remained active, global DNS remained routed through `127.0.0.1`, both test DNS families remained blocked, `example.com` resolved and outbound connectivity succeeded with no packet loss in the three-packet check.
- **Automated verification:** 90 tests passed locally on commit `e642f89` before the subsequent `.gitignore`-only commit; `pip check` reported no broken requirements. GitHub Actions also passed 90 tests on `e642f89`. The later `.gitignore` commit did not change application code.

These results establish activation/rollback, reboot persistence and same-profile Wi-Fi reconnection on one Linux Mint machine. They do **not** establish recovery when switching to a different network or when DHCP advertises different upstream DNS servers. Browser policy pickup, live firewall enforcement and resistance to DoH/VPN/proxy bypass also remain unverified. The backend's upstream DNS addresses are static unless explicitly reconfigured. Do not describe Phase 1 as tamper-resistant or universally bypass-proof.

See [the Linux security model](docs/linux-phase1-security-model.md) for the protection layers, limitations and acceptance evidence.

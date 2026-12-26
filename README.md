# FocusGuard

FocusGuard is a personal website-blocking project. Phase 1 targets Linux Mint; Android support follows only after Linux acceptance tests pass on real hardware.

## Linux Phase 1 capabilities

- Validates policy domains and keeps the adult category mandatory.
- Imports locally reviewed domain feeds only after exact SHA-256 verification.
- Supports hosts-file filtering with a first-original backup and rollback.
- Supports explicit NetworkManager dnsmasq integration, with backups, resolver verification, a blocked-domain lookup test, and automatic file restoration if activation fails.
- Generates managed Firefox and Chromium policy files.
- Generates reviewable nftables rules for conventional DNS port 53 restrictions.
- Includes automated tests for policy, feed parsing, configuration rendering, deployment and rollback logic.

## Requirements

- Linux Mint / Ubuntu-based distribution
- Python 3.10+
- sudo access for system changes
- NetworkManager and dnsmasq for the NetworkManager DNS integration

## Development install

```bash
git clone https://github.com/posturefixlabs-afk/FocusGuard.git
cd FocusGuard
git switch feature/linux-phase1-complete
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

A reviewed snapshot is maintained in this repository. Its five immutable source revisions, attribution notes, exclusion record, source hashes and generated-feed hash are in `data/adult-sources.json`. Rebuild it with:

```bash
python tools/build_adult_blocklist.py
```

The current committed snapshot contains 76,836 unique domains. Its expected SHA-256 is recorded in the manifest. Review the source and attribution documentation in [docs/adult-blocklist.md](docs/adult-blocklist.md) before importing it. To import this exact reviewed snapshot:

```bash
sudo focusguard import-feed data/adult-domains.txt --sha256 e18509a5549080ab5aac8548e77e45591b064f06b6c2d580b44318d446381e0a --category adult
```

Importing only updates the local policy; it does not activate DNS enforcement.

You can also add an individual domain:

```bash
sudo focusguard add example.com --category adult
```

## Activate NetworkManager DNS filtering

First inspect the machine and policy:

```bash
focusguard status
```

After a non-empty reviewed policy has been imported, activate explicitly:

```bash
sudo focusguard network-activate
```

Activation is intentionally fail-closed. It refuses conflicting NetworkManager DNS settings, requires NetworkManager tools and dnsmasq, backs up files, restarts NetworkManager, checks that the system resolver points to the local DNS proxy, and verifies that a configured blocked domain resolves to 0.0.0.0. If a check fails, it restores the previous files and attempts to restart NetworkManager with the prior configuration.

To undo the NetworkManager integration:

```bash
sudo focusguard network-rollback
```

The separate hosts-file layer can be applied and rolled back with:

```bash
sudo focusguard apply
sudo focusguard rollback
```

## Browser and firewall configuration

The deployment module can generate managed Firefox and Chromium policies and a reviewable nftables rules file. These artifacts are not automatically applied by NetworkManager activation. Browser policy locations vary between distro packages, Snap, Flatpak and vendor builds; verify the actual installed browser reads the policy before relying on it.

The nftables rules only restrict conventional outbound TCP/UDP DNS on port 53. They are not a complete encrypted-DNS, VPN, proxy or tunnel defence and are not automatically loaded into the live firewall.

## Security limits and acceptance

No local program can promise zero bypass when a device owner retains unrestricted root access or can reinstall the OS. DNS filtering does not comprehensively defeat DNS-over-HTTPS, DNS-over-TLS, VPNs, proxies, tunnels, alternate browsers or direct-IP access.

Automated CI validates code paths in GitHub's Ubuntu runner. It does not prove compatibility with this particular Linux Mint installation, the machine's active resolver, browser package formats, live firewall or real blocklist coverage. Phase 1 is not accepted until the consolidated integration procedure passes on the target machine.

See [the Linux security model](docs/linux-phase1-security-model.md) for the protection layers, limitations and acceptance evidence.


## Activate on a systemd-resolved host

If /etc/resolv.conf points to the systemd-resolved stub at 127.0.0.53, use the separate backend below rather than network-activate. The backend installs a dedicated FocusGuard dnsmasq service and a resolved drop-in; it does not replace /etc/resolv.conf or change NetworkManager's DNS plugin.

```bash
sudo focusguard resolved-activate
sudo focusguard resolved-rollback
```

The default upstream DNS servers are Cloudflare (1.1.1.1 and 1.0.0.1). You can specify another provider with repeatable options, for example:

```bash
sudo focusguard resolved-activate --upstream 9.9.9.9 --upstream 149.112.112.112
```

The backend refuses existing explicit global DNS/routing directives, backs up its target files, validates dnsmasq configuration, and verifies a blocked lookup before reporting success. It currently uses static upstream IPs and will not automatically follow DHCP-advertised DNS changes. It has not yet passed live integration tests on the target machine; do not activate until local automated tests pass and the live acceptance procedure is ready. See the security model for exact limitations.

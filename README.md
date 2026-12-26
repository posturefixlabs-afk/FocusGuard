# FocusGuard

FocusGuard is a personal website-blocking project. The first milestone targets Linux Mint; Android support will follow after the Linux protection engine has been tested on real hardware.

## Goals

- Block selected domains across browsers using operating-system-level controls.
- Keep adult-content protection mandatory in the policy model.
- Make productivity categories (social media, entertainment, custom sites) configurable.
- Make system changes explicit, reversible, and auditable.
- Add browser policy and DNS enforcement in later Linux milestones.
- Add an Android agent after Linux acceptance tests pass.

## Linux MVP status

The current branch contains the first policy and hosts-file engine. It is an early development build, not yet a complete tamper-resistant blocker.

### Requirements

- Linux Mint / Ubuntu-based distribution
- Python 3.10+
- sudo access for system installation and applying /etc/hosts changes

### Install for development

```bash
git clone https://github.com/posturefixlabs-afk/FocusGuard.git
cd FocusGuard
git switch feature/linux-protection-v1
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e . pytest
pytest -q
```

### Initial commands

```bash
sudo focusguard init
focusguard status
sudo focusguard add example.com --category adult
sudo focusguard apply
```

Replace example.com with a domain you deliberately want to test. Do not add a large list until its source and quality have been reviewed.

To restore the original hosts file:

```bash
sudo focusguard rollback
```

The rollback backup is created once at /var/lib/focusguard/hosts.original. Keep it safe.

## Security limitations

No software running on a device can promise literal zero bypass when the device owner retains unrestricted administrator/root access or can reset/reinstall the operating system. The Linux MVP currently uses /etc/hosts; this does not by itself block every DNS-over-HTTPS implementation, VPN, proxy, alternate network, or direct-IP connection. Browser policies, enforced DNS, firewall rules, service hardening, tamper detection, and recovery controls are planned and must be tested before describing the system as strict.

Adult protection is mandatory in the policy model, but a mandatory setting in application code is not equivalent to an unbypassable operating-system security boundary.

## Development principles

- Never silently overwrite unrelated system configuration.
- Back up before changing system files.
- Prefer atomic writes and explicit rollback.
- Test policy logic without requiring root.
- Do not claim a protection layer works until it has passed real-device tests.

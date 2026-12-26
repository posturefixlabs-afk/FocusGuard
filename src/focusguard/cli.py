"""Command-line interface for the Linux MVP."""

from __future__ import annotations
import argparse
import os
import pwd
import shutil
from pathlib import Path
import sys

from .deploy import install_reviewed_configs, preflight, rollback_reviewed_configs
from .firewall import activate_firewall, rollback_firewall
from .runtime import diagnose_active_backend, recover_networkmanager
from .focus import DEFAULT_STATE as DEFAULT_FOCUS_STATE, focus_status, start_focus, stop_focus, tick_focus
from .scheduler import DEFAULT_SCHEDULES, add_schedule, list_schedules, remove_schedule, tick_schedules
from .dashboard import create_dashboard_certificate, serve_dashboard
from .app_blocker import (add_blocked_app, install_app_blocker, load_app_config, remove_app_blocker, remove_blocked_app, run_blocker)
from .watchdog import install_watchdog, recover_resolved_service, remove_watchdog
from .dns import DEFAULT_UPSTREAMS
from .domains import normalize_domain
from .feeds import parse_verified_feed
from .hosts import BEGIN, apply_hosts, rollback_hosts
from .networkmanager import activate_networkmanager, rollback_networkmanager
from .systemd_resolved import activate_systemd_resolved, rollback_systemd_resolved
from .policy import Policy, default_policy

CONFIG = Path("/etc/focusguard/policy.json")
HOSTS = Path("/etc/hosts")
BACKUP = Path("/var/lib/focusguard/hosts.original")
NETWORKMANAGER_STATE = Path("/var/lib/focusguard/networkmanager-state.json")
SYSTEMD_RESOLVED_STATE = Path("/var/lib/focusguard/systemd-resolved-state.json")
FOCUS_STATE = DEFAULT_FOCUS_STATE
SCHEDULES = DEFAULT_SCHEDULES


def load_policy() -> Policy:
    return Policy.load(CONFIG) if CONFIG.exists() else default_policy()


def require_root() -> None:
    if os.geteuid() != 0:
        raise PermissionError("this command changes system protection; run it with sudo")


def command_dashboard(args: argparse.Namespace) -> int:
    require_root()
    serve_dashboard(port=args.port, host=args.host,
                    certfile=Path(args.cert) if args.cert else None,
                    keyfile=Path(args.key) if args.key else None)
    return 0


def command_dashboard_cert(args: argparse.Namespace) -> int:
    require_root()
    fingerprint = create_dashboard_certificate(
        args.ip, certfile=Path(args.cert), keyfile=Path(args.key)
    )
    print(f"Created TLS certificate for {args.ip}.")
    print(f"SHA-256 fingerprint: {fingerprint}")
    print("Keep the private key secret. The Android app must pin this exact fingerprint.")
    return 0


def command_preflight(_: argparse.Namespace) -> int:
    print("FocusGuard Linux preflight")
    for name, available in preflight().items():
        state = "available" if available else "missing"
        print(f"{name}: {state}")
    return 0


def command_init(_: argparse.Namespace) -> int:
    require_root()
    if CONFIG.exists():
        print(f"Policy already exists: {CONFIG}")
        return 0
    default_policy().save(CONFIG)
    print(f"Created policy: {CONFIG}")
    print("Adult category is mandatory. Add reviewed domain lists before applying.")
    return 0


def command_status(_: argparse.Namespace) -> int:
    policy = load_policy()
    hosts_text = HOSTS.read_text(encoding="utf-8")
    print("FocusGuard Linux status")
    print(f"Policy: {CONFIG} ({'present' if CONFIG.exists() else 'defaults in use'})")
    print(f"Managed hosts block: {'present' if BEGIN in hosts_text else 'not installed'}")
    print(f"Mandatory adult domains configured: {len(policy.categories.get('adult', set()))}")
    print(f"Effective blocked domains: {len(policy.effective_domains())}")
    print(f"NetworkManager integration state: {'recorded' if NETWORKMANAGER_STATE.exists() else 'not configured'}")
    print(f"systemd-resolved integration state: {'recorded' if SYSTEMD_RESOLVED_STATE.exists() else 'not configured'}")
    print("Note: recorded integration state does not verify service health or the live DNS route.")
    print("Warning: DNS and hosts filtering do not defeat every DoH, VPN, proxy or administrator bypass.")
    return 0


def command_doctor(_: argparse.Namespace) -> int:
    """Run read-only checks against the recorded DNS backend."""
    policy = load_policy()
    backend, checks = diagnose_active_backend(
        policy, networkmanager_state=NETWORKMANAGER_STATE,
        resolved_state=SYSTEMD_RESOLVED_STATE,
    )
    print(f"FocusGuard protection diagnostics (read-only; backend: {backend})")
    failed = 0
    for name, passed, detail in checks:
        state = "PASS" if passed else "FAIL"
        print(f"[{state}] {name}: {detail}")
        failed += not passed
    print(f"Result: {len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


def command_watchdog(_: argparse.Namespace) -> int:
    """Perform conservative service-only recovery for systemd-resolved."""
    require_root()
    policy = load_policy()
    schedule_result = tick_schedules(
        policy, policy_path=CONFIG, schedules_path=SCHEDULES, state_path=FOCUS_STATE
    )
    if schedule_result != "unchanged":
        print(f"Schedule engine: {schedule_result}")
    expired = tick_focus(load_policy(), policy_path=CONFIG, state_path=FOCUS_STATE)
    if expired:
        print("Expired focus session ended; previous category settings restored.")
    if NETWORKMANAGER_STATE.exists() and SYSTEMD_RESOLVED_STATE.exists():
        print("[WARN] Both DNS backend manifests exist; refusing automatic recovery.")
        return 1
    if NETWORKMANAGER_STATE.exists() and not SYSTEMD_RESOLVED_STATE.exists():
        passed, detail = recover_networkmanager(
            load_policy(), state_path=NETWORKMANAGER_STATE
        )
        print(f"[{'OK' if passed else 'WARN'}] {detail}")
        return 0 if passed else 1
    if not SYSTEMD_RESOLVED_STATE.exists():
        print("[WARN] No systemd-resolved activation manifest; run 'focusguard doctor'.")
        return 1
    passed, detail = recover_resolved_service(state_path=SYSTEMD_RESOLVED_STATE)
    print(f"[{'OK' if passed else 'WARN'}] {detail}")
    return 0 if passed else 1


def command_install_watchdog(_: argparse.Namespace) -> int:
    require_root()
    install_watchdog(executable=_focusguard_executable())
    print("FocusGuard watchdog timer installed and enabled (checks every minute).")
    return 0


def command_remove_watchdog(_: argparse.Namespace) -> int:
    require_root()
    remove_watchdog()
    print("FocusGuard watchdog timer removed; previous unit files restored where backed up.")
    return 0


def _focusguard_executable() -> str:
    candidate = shutil.which(sys.argv[0]) or shutil.which("focusguard")
    if candidate is None and Path(sys.argv[0]).exists():
        candidate = str(Path(sys.argv[0]).resolve())
    if candidate is None:
        raise RuntimeError("cannot locate the FocusGuard executable for the systemd service")
    return str(Path(candidate).resolve())


def command_app_block_add(args: argparse.Namespace) -> int:
    require_root()
    username = args.user or os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
    config = add_blocked_app(args.process, username)
    print(f"Added {args.process} to the blocklist for {config['target_user']}.")
    print("This process will be terminated while the FocusGuard app-blocker service is active.")
    return 0


def command_app_block_remove(args: argparse.Namespace) -> int:
    require_root()
    removed = remove_blocked_app(args.process)
    print(f"Removed {args.process}." if removed else f"{args.process} was not in the blocklist.")
    return 0


def command_app_block_list(_: argparse.Namespace) -> int:
    config = load_app_config()
    if not config["process_names"]:
        print("No blocked applications configured.")
        return 0
    print(f"Target user: {config['target_user']} (uid {config['target_uid']})")
    for name in config["process_names"]:
        print(name)
    return 0


def command_app_blocker_install(_: argparse.Namespace) -> int:
    require_root()
    install_app_blocker(_focusguard_executable())
    print("FocusGuard application blocker installed and enabled.")
    return 0


def command_app_blocker_remove(_: argparse.Namespace) -> int:
    require_root()
    remove_app_blocker()
    print("FocusGuard application blocker removed.")
    return 0


def command_app_blocker_daemon(_: argparse.Namespace) -> int:
    require_root()
    run_blocker()
    return 0


def command_schedule_add(args: argparse.Namespace) -> int:
    require_root()
    item = add_schedule(args.name, args.days, args.start, args.duration, path=SCHEDULES)
    print(f"Added schedule {item['name']} for {args.days} at {args.start} ({args.duration} minutes).")
    return 0


def command_schedule_remove(args: argparse.Namespace) -> int:
    require_root()
    removed = remove_schedule(args.name, path=SCHEDULES)
    print(f"Removed schedule {args.name}." if removed else f"No schedule named {args.name}.")
    return 0


def command_schedule_list(_: argparse.Namespace) -> int:
    schedules = list_schedules(path=SCHEDULES)
    if not schedules:
        print("No recurring focus schedules configured.")
        return 0
    day_names = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
    for item in schedules:
        days = ",".join(day_names[day] for day in item["days"])
        print(f"{item['name']}: {days} {item['start']} for {item['duration_minutes']}m ({'enabled' if item.get('enabled', True) else 'disabled'})")
    return 0


def command_focus_start(args: argparse.Namespace) -> int:
    require_root()
    state = start_focus(load_policy(), args.minutes, policy_path=CONFIG, state_path=FOCUS_STATE)
    print(f"Focus session started for {args.minutes} minutes.")
    print("Social and entertainment categories are temporarily enabled.")
    print("Automatic expiry requires the FocusGuard watchdog timer; install it with sudo focusguard watchdog-install.")
    return 0


def command_focus_stop(_: argparse.Namespace) -> int:
    require_root()
    stopped = stop_focus(load_policy(), policy_path=CONFIG, state_path=FOCUS_STATE)
    print("Focus session stopped and previous category settings restored." if stopped else "No active focus session.")
    return 0


def command_focus_status(_: argparse.Namespace) -> int:
    state = focus_status(state_path=FOCUS_STATE)
    if state is None:
        print("No focus session recorded.")
        return 0
    if not state["active"]:
        print("Focus session expired; run 'sudo focusguard focus-tick' or install the watchdog timer.")
        return 1
    minutes, seconds = divmod(state["remaining_seconds"], 60)
    print(f"Focus session active: {minutes}m {seconds}s remaining.")
    return 0


def command_focus_tick(_: argparse.Namespace) -> int:
    require_root()
    expired = tick_focus(load_policy(), policy_path=CONFIG, state_path=FOCUS_STATE)
    print("Expired focus session ended and previous settings restored." if expired else "No expired focus session.")
    return 0


def command_add(args: argparse.Namespace) -> int:
    require_root()
    policy = load_policy()
    domain = normalize_domain(args.domain)
    if args.category == "custom":
        policy.custom_domains.add(domain)
    else:
        policy.categories.setdefault(args.category, set()).add(domain)
        policy.enabled_categories.add(args.category)
    policy.save(CONFIG)
    print(f"Added {domain} to {args.category}. Re-run network activation or apply to update enforcement.")
    return 0


def command_import_feed(args: argparse.Namespace) -> int:
    require_root()
    content = Path(args.file).read_bytes()
    domains = parse_verified_feed(content, args.sha256)
    policy = load_policy()
    if args.category == "custom":
        policy.custom_domains.update(domains)
    else:
        policy.categories.setdefault(args.category, set()).update(domains)
        policy.enabled_categories.add(args.category)
    policy.save(CONFIG)
    print(f"Imported {len(domains)} verified domains into {args.category}.")
    print("The supplied SHA-256 must come from a separately trusted review channel.")
    return 0


def command_apply(_: argparse.Namespace) -> int:
    require_root()
    policy = load_policy()
    apply_hosts(HOSTS, BACKUP, policy.effective_domains())
    print(f"Applied {len(policy.effective_domains())} domains to {HOSTS}")
    print(f"Original hosts file backup: {BACKUP}")
    return 0


def command_rollback(_: argparse.Namespace) -> int:
    require_root()
    rollback_hosts(HOSTS, BACKUP)
    print("Restored the original hosts file.")
    return 0


def command_configs_install(_: argparse.Namespace) -> int:
    require_root()
    written = install_reviewed_configs(load_policy())
    print(f"Installed {len(written)} managed configuration files.")
    print("Use 'sudo focusguard configs-rollback' to restore first-original backups.")
    return 0


def command_configs_rollback(_: argparse.Namespace) -> int:
    require_root()
    rollback_reviewed_configs()
    print("Restored original browser and generated configuration files.")
    return 0


def command_firewall_activate(_: argparse.Namespace) -> int:
    require_root()
    activate_firewall()
    print("FocusGuard nftables rules activated for conventional DNS and DoT/DoQ.")
    print("Rollback command: sudo focusguard firewall-rollback")
    return 0


def command_firewall_rollback(_: argparse.Namespace) -> int:
    require_root()
    rollback_firewall()
    print("Removed the FocusGuard nftables table.")
    return 0


def command_network_activate(_: argparse.Namespace) -> int:
    require_root()
    activate_networkmanager(load_policy())
    print("NetworkManager DNS filtering activated and local resolver verified.")
    print("Rollback command: sudo focusguard network-rollback")
    return 0


def command_network_rollback(_: argparse.Namespace) -> int:
    require_root()
    rollback_networkmanager()
    print("Restored the previous NetworkManager DNS configuration.")
    return 0


def command_resolved_activate(args: argparse.Namespace) -> int:
    require_root()
    activate_systemd_resolved(load_policy(), upstreams=tuple(args.upstream) if args.upstream else DEFAULT_UPSTREAMS)
    print("systemd-resolved DNS filtering activated and verified.")
    print("Rollback command: sudo focusguard resolved-rollback")
    return 0


def command_resolved_rollback(_: argparse.Namespace) -> int:
    require_root()
    rollback_systemd_resolved()
    print("Restored the previous systemd-resolved configuration.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="focusguard", description="Linux website-blocking engine")
    sub = parser.add_subparsers(dest="command", required=True)
    commands = [
        ("preflight", command_preflight, "check Linux protection prerequisites"),
        ("init", command_init, "create the system policy"),
        ("status", command_status, "show current protection status"),
        ("dashboard", command_dashboard, "run the authenticated management dashboard"),
        ("dashboard-cert", command_dashboard_cert, "create a pinned TLS certificate for explicit LAN access"),
        ("doctor", command_doctor, "run read-only live protection diagnostics"),
        ("watchdog", command_watchdog, "recover an inactive dedicated DNS service and expire focus sessions"),
        ("focus-start", command_focus_start, "start a timed focus session"),
        ("focus-stop", command_focus_stop, "stop a focus session and restore previous categories"),
        ("focus-status", command_focus_status, "show the timed focus session"),
        ("focus-tick", command_focus_tick, "expire and restore an elapsed focus session"),
        ("schedule-add", command_schedule_add, "add a recurring weekday focus schedule"),
        ("schedule-remove", command_schedule_remove, "remove a recurring focus schedule"),
        ("schedule-list", command_schedule_list, "list recurring focus schedules"),
        ("app-block-add", command_app_block_add, "add an application process name to the blocklist"),
        ("app-block-remove", command_app_block_remove, "remove an application process name"),
        ("app-block-list", command_app_block_list, "list blocked application process names"),
        ("app-blocker-install", command_app_blocker_install, "install the per-user process blocker service"),
        ("app-blocker-remove", command_app_blocker_remove, "remove the per-user process blocker service"),
        ("app-blocker-daemon", command_app_blocker_daemon, "run the process blocker service loop"),
        ("watchdog-install", command_install_watchdog, "install the periodic DNS recovery timer"),
        ("watchdog-remove", command_remove_watchdog, "remove the periodic DNS recovery timer"),
        ("add", command_add, "add a domain to a category"),
        ("import-feed", command_import_feed, "import a locally reviewed SHA-256-verified domain feed"),
        ("apply", command_apply, "apply the policy to /etc/hosts"),
        ("rollback", command_rollback, "restore the original /etc/hosts backup"),
        ("configs-install", command_configs_install, "install managed browser and reviewable config files"),
        ("configs-rollback", command_configs_rollback, "restore pre-FocusGuard config files"),
        ("firewall-activate", command_firewall_activate, "activate DNS and encrypted-DNS nftables restrictions"),
        ("firewall-rollback", command_firewall_rollback, "remove the managed nftables table"),
        ("network-activate", command_network_activate, "activate NetworkManager DNS filtering with automatic failure rollback"),
        ("network-rollback", command_network_rollback, "restore the previous NetworkManager DNS configuration"),
        ("resolved-activate", command_resolved_activate, "activate dedicated systemd-resolved DNS filtering"),
        ("resolved-rollback", command_resolved_rollback, "restore the previous systemd-resolved configuration"),
    ]
    for name, handler, help_text in commands:
        command = sub.add_parser(name, help=help_text)
        if name == "dashboard":
            command.add_argument("--port", type=int, default=8765)
            command.add_argument("--host", default="127.0.0.1", help="loopback by default; a private LAN IPv4 address requires TLS")
            command.add_argument("--cert", help="TLS certificate path for LAN mode")
            command.add_argument("--key", help="TLS private key path for LAN mode")
        if name == "dashboard-cert":
            command.add_argument("--ip", required=True, help="private LAN IPv4 address to include in the certificate")
            command.add_argument("--cert", default="/etc/focusguard/dashboard.crt")
            command.add_argument("--key", default="/etc/focusguard/dashboard.key")
        if name == "focus-start":
            command.add_argument("minutes", type=int)
        if name == "schedule-add":
            command.add_argument("name")
            command.add_argument("--days", required=True, help="comma-separated days: mon,tue,wed,thu,fri,sat,sun")
            command.add_argument("--start", required=True, help="local 24-hour time, HH:MM")
            command.add_argument("--duration", required=True, type=int, help="duration in minutes (5-480)")
        if name == "schedule-remove":
            command.add_argument("name")
        if name in {"app-block-add", "app-block-remove"}:
            command.add_argument("process")
        if name == "app-block-add":
            command.add_argument("--user", help="local account to protect; defaults to SUDO_USER")
        if name == "resolved-activate":
            command.add_argument("--upstream", action="append", metavar="IP", help="explicit upstream DNS server (repeatable; defaults to Cloudflare 1.1.1.1 and 1.0.0.1)")
        if name == "add":
            command.add_argument("domain")
            command.add_argument("--category", default="custom", choices=["custom", "adult", "social", "entertainment"])
        if name == "import-feed":
            command.add_argument("file")
            command.add_argument("--sha256", required=True)
            command.add_argument("--category", default="adult", choices=["custom", "adult", "social", "entertainment"])
        command.set_defaults(handler=handler)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    try:
        result = args.handler(args)
    except (OSError, ValueError, PermissionError, RuntimeError) as exc:
        print(f"FocusGuard: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    raise SystemExit(result)


if __name__ == "__main__":
    main()

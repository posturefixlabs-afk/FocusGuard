import hashlib
from argparse import Namespace

import focusguard.cli as cli
from focusguard.policy import Policy


def test_import_feed_adds_verified_domains_to_adult_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    config = tmp_path / "policy.json"
    monkeypatch.setattr(cli, "CONFIG", config)
    feed = tmp_path / "adult.txt"
    payload = b"adult.example\nsub.adult.example\n"
    feed.write_bytes(payload)
    result = cli.command_import_feed(
        Namespace(file=str(feed), sha256=hashlib.sha256(payload).hexdigest(), category="adult")
    )
    assert result == 0
    policy = Policy.load(config)
    assert policy.categories["adult"] == {"adult.example", "sub.adult.example"}
    assert policy.is_enabled("adult")


def test_resolved_activate_cli_accepts_repeatable_upstreams():
    args = cli.build_parser().parse_args([
        "resolved-activate", "--upstream", "9.9.9.9", "--upstream", "149.112.112.112"
    ])
    assert args.command == "resolved-activate"
    assert args.upstream == ["9.9.9.9", "149.112.112.112"]


def test_status_reports_configuration_state_without_claiming_runtime_health(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "policy.json")
    monkeypatch.setattr(cli, "HOSTS", tmp_path / "hosts")
    monkeypatch.setattr(cli, "NETWORKMANAGER_STATE", tmp_path / "networkmanager-state.json")
    monkeypatch.setattr(cli, "SYSTEMD_RESOLVED_STATE", tmp_path / "resolved-state.json")
    cli.HOSTS.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    cli.SYSTEMD_RESOLVED_STATE.write_text("{}", encoding="utf-8")

    assert cli.command_status(Namespace()) == 0
    output = capsys.readouterr().out
    assert "systemd-resolved integration state: recorded" in output
    assert "NetworkManager integration state: not configured" in output
    assert "does not verify service health or the live DNS route" in output
    assert "systemd-resolved integration: active" not in output

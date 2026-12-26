from subprocess import CompletedProcess

import pytest

from focusguard.enforcement import apply_active_policy
from focusguard.networkmanager import DNS_CONF_REL, STATE_REL as NM_STATE_REL
from focusguard.policy import Policy
from focusguard.systemd_resolved import DNSMASQ_CONF_REL, STATE_REL as RESOLVED_STATE_REL


def test_refreshes_resolved_config_preserving_upstreams_and_restarts(tmp_path):
    state = tmp_path / RESOLVED_STATE_REL
    state.parent.mkdir(parents=True)
    state.write_text("{}")
    config = tmp_path / DNSMASQ_CONF_REL
    config.parent.mkdir(parents=True)
    config.write_text("server=9.9.9.9\nserver=149.112.112.112\naddress=/old.example/#\n")
    calls = []

    def runner(args, **kwargs):
        calls.append(args)
        if args[0] == "resolvectl":
            return CompletedProcess(args, 0, "new.example: 0.0.0.0\n", "")
        return CompletedProcess(args, 0, "", "")

    backend = apply_active_policy(
        Policy(categories={"adult": {"new.example"}}), root=tmp_path, runner=runner, manage_system=True
    )
    rendered = config.read_text()
    assert backend == "systemd-resolved"
    assert "server=9.9.9.9" in rendered
    assert "server=149.112.112.112" in rendered
    assert "address=/new.example/#" in rendered
    assert calls[0] == ["systemctl", "restart", "focusguard-dnsmasq.service"]


def test_refresh_refuses_ambiguous_backend_state(tmp_path):
    (tmp_path / NM_STATE_REL).parent.mkdir(parents=True)
    (tmp_path / NM_STATE_REL).write_text("{}")
    (tmp_path / RESOLVED_STATE_REL).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / RESOLVED_STATE_REL).write_text("{}")
    with pytest.raises(RuntimeError, match="exactly one"):
        apply_active_policy(Policy(categories={"adult": {"a.example"}}), root=tmp_path)


def test_refresh_rolls_resolved_config_back_when_verification_fails(tmp_path):
    state = tmp_path / RESOLVED_STATE_REL
    state.parent.mkdir(parents=True)
    state.write_text("{}")
    config = tmp_path / DNSMASQ_CONF_REL
    config.parent.mkdir(parents=True)
    original = "server=1.1.1.1\naddress=/old.example/#\n"
    config.write_text(original)

    def runner(args, **kwargs):
        if args[0] == "resolvectl":
            return CompletedProcess(args, 1, "", "not found")
        return CompletedProcess(args, 0, "", "")

    with pytest.raises(RuntimeError, match="verification failed"):
        apply_active_policy(
            Policy(categories={"adult": {"new.example"}}), root=tmp_path, runner=runner, manage_system=True
        )
    assert config.read_text() == original


def test_refresh_updates_networkmanager_snippet(tmp_path):
    state = tmp_path / NM_STATE_REL
    state.parent.mkdir(parents=True)
    state.write_text("{}")
    config = tmp_path / DNS_CONF_REL
    config.parent.mkdir(parents=True)
    config.write_text("# old config\n")

    backend = apply_active_policy(
        Policy(categories={"adult": {"new.example"}}), root=tmp_path
    )
    assert backend == "networkmanager"
    assert "address=/new.example/#" in config.read_text()

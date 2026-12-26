import json

import pytest

from focusguard.focus import focus_status, start_focus, stop_focus, tick_focus
from focusguard.policy import Policy


def policy():
    return Policy(
        categories={"adult": {"adult.example"}, "social": {"social.example"},
                    "entertainment": {"video.example"}},
        enabled_categories={"adult"},
    )


def test_start_focus_temporarily_enables_distraction_categories(tmp_path):
    config = tmp_path / "policy.json"
    state = tmp_path / "session.json"
    p = policy()
    calls = []
    result = start_focus(p, 25, policy_path=config, state_path=state,
                         apply=lambda current: calls.append(current.to_dict()), now=1000)
    saved = Policy.load(config)
    assert saved.enabled_categories == {"adult", "social", "entertainment"}
    assert result["ends_at"] == 2500
    assert calls


def test_start_rejects_invalid_duration_and_duplicate_active_session(tmp_path):
    config, state = tmp_path / "policy.json", tmp_path / "session.json"
    p = policy()
    with pytest.raises(ValueError):
        start_focus(p, 2, policy_path=config, state_path=state, apply=lambda p: None, now=100)
    start_focus(p, 20, policy_path=config, state_path=state, apply=lambda p: None, now=100)
    with pytest.raises(RuntimeError, match="already active"):
        start_focus(p, 20, policy_path=config, state_path=state, apply=lambda p: None, now=101)


def test_stop_restores_previous_category_selection(tmp_path):
    config, state = tmp_path / "policy.json", tmp_path / "session.json"
    p = policy()
    start_focus(p, 25, policy_path=config, state_path=state, apply=lambda p: None, now=100)
    assert stop_focus(Policy.load(config), policy_path=config, state_path=state,
                      apply=lambda p: None)
    assert Policy.load(config).enabled_categories == {"adult"}
    assert not state.exists()


def test_expired_session_is_restored_by_tick(tmp_path):
    config, state = tmp_path / "policy.json", tmp_path / "session.json"
    p = policy()
    start_focus(p, 5, policy_path=config, state_path=state, apply=lambda p: None, now=100)
    assert focus_status(state_path=state, now=401)["active"] is False
    assert tick_focus(Policy.load(config), policy_path=config, state_path=state,
                      apply=lambda p: None, now=401)
    assert Policy.load(config).enabled_categories == {"adult"}
    assert not state.exists()


def test_start_rolls_policy_back_when_enforcement_fails(tmp_path):
    config, state = tmp_path / "policy.json", tmp_path / "session.json"
    p = policy()
    def fail(_):
        raise RuntimeError("backend failed")
    with pytest.raises(RuntimeError, match="backend failed"):
        start_focus(p, 25, policy_path=config, state_path=state, apply=fail, now=100)
    assert Policy.load(config).enabled_categories == {"adult"}
    assert not state.exists()

from datetime import datetime, timezone

import pytest

from focusguard.policy import Policy
from focusguard.scheduler import add_schedule, list_schedules, remove_schedule, tick_schedules


def make_policy():
    return Policy(categories={"adult": {"adult.example"}, "social": {"social.example"}})


def test_add_list_remove_schedule(tmp_path):
    path = tmp_path / "schedules.json"
    item = add_schedule("weekday-study", "mon,tue,wed,thu,fri", "08:30", 50, path=path)
    assert item["days"] == [0, 1, 2, 3, 4]
    assert list_schedules(path=path) == [item]
    assert remove_schedule("weekday-study", path=path)
    assert list_schedules(path=path) == []


def test_schedule_rejects_bad_day_time_and_duration(tmp_path):
    path = tmp_path / "schedules.json"
    with pytest.raises(ValueError, match="weekday"):
        add_schedule("study", "mondayish", "08:00", 30, path=path)
    with pytest.raises(ValueError, match="HH:MM"):
        add_schedule("study", "mon", "8am", 30, path=path)
    with pytest.raises(ValueError, match="duration"):
        add_schedule("study", "mon", "08:00", 2, path=path)


def test_schedule_starts_focus_when_window_is_active(tmp_path):
    schedules = tmp_path / "schedules.json"
    policy_path = tmp_path / "policy.json"
    state_path = tmp_path / "session.json"
    add_schedule("study", "mon", "08:00", 50, path=schedules)
    now = datetime(2026, 12, 28, 8, 10, tzinfo=timezone.utc)  # Monday
    result = tick_schedules(make_policy(), policy_path=policy_path,
                            schedules_path=schedules, state_path=state_path,
                            apply=lambda p: None, now=now)
    assert result == "started:study"
    assert "social" in __import__("json").loads(policy_path.read_text())["enabled_categories"]


def test_schedule_stops_managed_focus_outside_window(tmp_path):
    schedules = tmp_path / "schedules.json"
    policy_path = tmp_path / "policy.json"
    state_path = tmp_path / "session.json"
    add_schedule("study", "mon", "08:00", 50, path=schedules)
    active = datetime(2026, 12, 28, 8, 10, tzinfo=timezone.utc)
    tick_schedules(make_policy(), policy_path=policy_path, schedules_path=schedules,
                   state_path=state_path, apply=lambda p: None, now=active)
    later = datetime(2026, 12, 28, 9, 0, tzinfo=timezone.utc)
    result = tick_schedules(Policy.load(policy_path), policy_path=policy_path,
                            schedules_path=schedules, state_path=state_path,
                            apply=lambda p: None, now=later)
    assert result == "stopped"
    assert Policy.load(policy_path).enabled_categories == {"adult"}


def test_overnight_schedule_continues_into_next_day(tmp_path):
    schedules = tmp_path / "schedules.json"
    add_schedule("night-study", "mon", "23:00", 120, path=schedules)
    now = datetime(2026, 12, 29, 0, 15, tzinfo=timezone.utc)  # Tuesday
    result = tick_schedules(make_policy(), policy_path=tmp_path / "policy.json",
                            schedules_path=schedules, state_path=tmp_path / "session.json",
                            apply=lambda p: None, now=now)
    assert result == "started:night-study"

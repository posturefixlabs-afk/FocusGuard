"""Recurring local-time focus schedules."""
from __future__ import annotations

from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from typing import Callable

from .focus import DEFAULT_STATE, focus_status, start_focus, stop_focus
from .hosts import atomic_write
from .policy import Policy

DEFAULT_SCHEDULES = Path("/etc/focusguard/schedules.json")
DAY_NAMES = {"mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}


def _load(path: Path) -> list[dict]:
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"schedule file is unreadable: {exc}") from exc
    if not isinstance(data, list):
        raise RuntimeError("schedule file must contain a JSON array")
    names = []
    for item in data:
        _validate_schedule(item)
        names.append(item["name"])
    if len(names) != len(set(names)):
        raise RuntimeError("schedule file contains duplicate schedule names")
    return data


def _validate_schedule(item: dict) -> None:
    if not isinstance(item, dict):
        raise ValueError("each schedule must be an object")
    name = item.get("name")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", name):
        raise ValueError("schedule name must be 1-32 lowercase letters, digits or hyphens")
    days = item.get("days")
    if not isinstance(days, list) or not days or any(type(day) is not int or day not in range(7) for day in days):
        raise ValueError("schedule days must be a non-empty list of weekday numbers 0-6")
    start = item.get("start")
    if not isinstance(start, str) or not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", start):
        raise ValueError("schedule start must use 24-hour HH:MM")
    duration = item.get("duration_minutes")
    if type(duration) is not int or not 5 <= duration <= 480:
        raise ValueError("schedule duration must be between 5 and 480 minutes")
    if type(item.get("enabled", True)) is not bool:
        raise ValueError("schedule enabled must be boolean")


def add_schedule(
    name: str, days: str, start: str, duration_minutes: int, *, path: Path = DEFAULT_SCHEDULES
) -> dict:
    try:
        day_values = sorted({DAY_NAMES[item.strip().lower()] for item in days.split(",")})
    except KeyError as exc:
        raise ValueError(f"unknown weekday: {exc.args[0]}") from exc
    item = {"name": name, "days": day_values, "start": start,
            "duration_minutes": duration_minutes, "enabled": True}
    _validate_schedule(item)
    schedules = _load(path)
    if any(existing["name"] == name for existing in schedules):
        raise ValueError(f"schedule already exists: {name}")
    schedules.append(item)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, json.dumps(schedules, indent=2) + "\n")
    return item


def remove_schedule(name: str, *, path: Path = DEFAULT_SCHEDULES) -> bool:
    schedules = _load(path)
    updated = [item for item in schedules if item["name"] != name]
    if len(updated) == len(schedules):
        return False
    atomic_write(path, json.dumps(updated, indent=2) + "\n")
    return True


def list_schedules(*, path: Path = DEFAULT_SCHEDULES) -> list[dict]:
    return _load(path)


def _active_window(item: dict, now: datetime) -> int | None:
    hour, minute = map(int, item["start"].split(":"))
    start_minute = hour * 60 + minute
    now_minute = now.hour * 60 + now.minute
    duration = item["duration_minutes"]
    if now.weekday() in item["days"] and start_minute <= now_minute < start_minute + duration:
        return start_minute + duration - now_minute
    previous_day = (now.weekday() - 1) % 7
    if start_minute + duration > 1440 and previous_day in item["days"] and now_minute < (start_minute + duration) % 1440:
        return (start_minute + duration) % 1440 - now_minute
    return None


def tick_schedules(
    policy: Policy, *, policy_path: Path, schedules_path: Path = DEFAULT_SCHEDULES,
    state_path: Path = DEFAULT_STATE, apply: Callable | None = None,
    now: datetime | None = None,
) -> str:
    current = now or datetime.now().astimezone()
    active = []
    for item in _load(schedules_path):
        if not item.get("enabled", True):
            continue
        remaining = _active_window(item, current)
        if remaining is not None:
            active.append((item["name"], remaining))
    desired = sorted(active)[0] if active else None
    session = focus_status(state_path=state_path, now=current.timestamp())
    if desired is None:
        if session and str(session.get("source", "")).startswith("schedule:"):
            stop_focus(policy, policy_path=policy_path, state_path=state_path,
                      **({"apply": apply} if apply else {}))
            return "stopped"
        return "unchanged"
    name, remaining = desired
    source = f"schedule:{name}"
    if session and session["active"] and session.get("source") == source:
        return "unchanged"
    if session and str(session.get("source", "")).startswith("schedule:"):
        stop_focus(policy, policy_path=policy_path, state_path=state_path,
                   **({"apply": apply} if apply else {}))
        policy = Policy.load(policy_path)
    minutes = max(5, min(480, remaining))
    start_focus(policy, minutes, policy_path=policy_path, state_path=state_path,
                source=source, **({"apply": apply} if apply else {}))
    return f"started:{name}"

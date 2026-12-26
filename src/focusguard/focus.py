"""Timed focus sessions that temporarily enable distraction categories."""
from __future__ import annotations

import json
import os
from pathlib import Path
import time
from typing import Callable

from .enforcement import apply_active_policy
from .policy import Policy
from .hosts import atomic_write

DEFAULT_STATE = Path("/var/lib/focusguard/focus-session.json")
MAX_DURATION_MINUTES = 480


def _read_state(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"focus session state is unreadable: {exc}") from exc
    if not isinstance(state, dict) or not isinstance(state.get("previous_enabled_categories"), list):
        raise RuntimeError("focus session state is invalid")
    if not isinstance(state.get("ends_at"), (int, float)):
        raise RuntimeError("focus session expiry is invalid")
    return state


def start_focus(
    policy: Policy, minutes: int, *, policy_path: Path, state_path: Path = DEFAULT_STATE,
    apply: Callable = apply_active_policy, now: float | None = None, source: str = "manual",
) -> dict:
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 5 <= minutes <= MAX_DURATION_MINUTES:
        raise ValueError(f"focus duration must be between 5 and {MAX_DURATION_MINUTES} minutes")
    current = now if now is not None else time.time()
    existing = _read_state(state_path)
    if existing and existing["ends_at"] > current:
        raise RuntimeError("a focus session is already active; stop it before starting another")
    if existing:
        policy.enabled_categories = set(existing["previous_enabled_categories"]) | {"adult"}
        policy.save(policy_path)
        apply(policy)
        state_path.unlink(missing_ok=True)
    if not (policy.categories.get("social") or policy.categories.get("entertainment")):
        raise RuntimeError("add reviewed social or entertainment domains before starting a focus session")

    previous = policy.to_dict()
    state = {
        "previous_enabled_categories": sorted(policy.enabled_categories),
        "ends_at": current + minutes * 60,
        "duration_minutes": minutes,
        "source": source,
    }
    policy.enabled_categories.update({"social", "entertainment"})
    try:
        policy.save(policy_path)
        apply(policy)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(state_path, json.dumps(state, indent=2) + "\n")
    except Exception:
        restored = Policy.from_dict(previous)
        restored.save(policy_path)
        try:
            apply(restored)
        except Exception:
            pass
        raise
    return state


def stop_focus(
    policy: Policy, *, policy_path: Path, state_path: Path = DEFAULT_STATE,
    apply: Callable = apply_active_policy,
) -> bool:
    state = _read_state(state_path)
    if state is None:
        return False
    previous = policy.to_dict()
    policy.enabled_categories = set(state["previous_enabled_categories"]) | {"adult"}
    try:
        policy.save(policy_path)
        apply(policy)
        state_path.unlink(missing_ok=True)
    except Exception:
        restored = Policy.from_dict(previous)
        restored.save(policy_path)
        try:
            apply(restored)
        except Exception:
            pass
        raise
    return True


def focus_status(*, state_path: Path = DEFAULT_STATE, now: float | None = None) -> dict | None:
    state = _read_state(state_path)
    if state is None:
        return None
    current = now if now is not None else time.time()
    remaining = max(0, int(state["ends_at"] - current))
    return {**state, "active": remaining > 0, "remaining_seconds": remaining}


def tick_focus(
    policy: Policy, *, policy_path: Path, state_path: Path = DEFAULT_STATE,
    apply: Callable = apply_active_policy, now: float | None = None,
) -> bool:
    state = focus_status(state_path=state_path, now=now)
    if state is None or state["active"]:
        return False
    return stop_focus(policy, policy_path=policy_path, state_path=state_path, apply=apply)

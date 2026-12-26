"""Validated policy model. Adult protection is mandatory."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Iterable

from .domains import normalize_domain

MANDATORY_CATEGORIES = frozenset({"adult"})
SUPPORTED_CATEGORIES = frozenset({"adult", "social", "entertainment"})


def _validated_domains(values: Iterable[str], field_name: str) -> set[str]:
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple, set, frozenset)):
        raise ValueError(f"{field_name} must be a collection of domain strings")
    try:
        return {normalize_domain(value) for value in values}
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid domain in {field_name}: {exc}") from exc


@dataclass
class Policy:
    categories: dict[str, set[str]] = field(
        default_factory=lambda: {"adult": set(), "social": set(), "entertainment": set()}
    )
    enabled_categories: set[str] = field(default_factory=lambda: {"adult"})
    custom_domains: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        if not isinstance(self.categories, dict):
            raise ValueError("categories must be an object")
        if any(not isinstance(category, str) for category in self.categories):
            raise ValueError("category names must be strings")
        unknown_categories = set(self.categories) - SUPPORTED_CATEGORIES
        if unknown_categories:
            raise ValueError(f"unsupported categories: {', '.join(sorted(unknown_categories))}")

        validated_categories = {
            category: _validated_domains(values, f"categories.{category}")
            for category, values in self.categories.items()
        }
        for category in SUPPORTED_CATEGORIES:
            validated_categories.setdefault(category, set())
        self.categories = validated_categories

        if isinstance(self.enabled_categories, (str, bytes)) or not isinstance(
            self.enabled_categories, (list, tuple, set, frozenset)
        ):
            raise ValueError("enabled_categories must be a collection")
        if any(not isinstance(category, str) for category in self.enabled_categories):
            raise ValueError("enabled category names must be strings")
        unknown_enabled = set(self.enabled_categories) - SUPPORTED_CATEGORIES
        if unknown_enabled:
            raise ValueError(f"unsupported enabled categories: {', '.join(sorted(unknown_enabled))}")
        self.enabled_categories = set(self.enabled_categories) | MANDATORY_CATEGORIES
        self.custom_domains = _validated_domains(self.custom_domains, "custom_domains")

    def is_enabled(self, category: str) -> bool:
        return category in MANDATORY_CATEGORIES or category in self.enabled_categories

    def effective_domains(self) -> set[str]:
        result = set(self.custom_domains)
        for category, domains in self.categories.items():
            if self.is_enabled(category):
                result.update(domains)
        return result

    def disable_category(self, category: str) -> None:
        if category not in SUPPORTED_CATEGORIES:
            raise ValueError(f"unsupported category: {category!r}")
        if category in MANDATORY_CATEGORIES:
            raise ValueError(f"{category!r} is mandatory and cannot be disabled")
        self.enabled_categories.discard(category)

    def to_dict(self) -> dict:
        return {
            "categories": {key: sorted(values) for key, values in sorted(self.categories.items())},
            "enabled_categories": sorted(self.enabled_categories | MANDATORY_CATEGORIES),
            "custom_domains": sorted(self.custom_domains),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        if not isinstance(data, dict):
            raise ValueError("policy document must be a JSON object")
        allowed_keys = {"categories", "enabled_categories", "custom_domains"}
        unknown_keys = set(data) - allowed_keys
        if unknown_keys:
            raise ValueError(f"unsupported policy fields: {', '.join(sorted(map(str, unknown_keys)))}")

        categories = data.get("categories", {})
        enabled = data.get("enabled_categories", [])
        custom = data.get("custom_domains", [])
        if not isinstance(categories, dict):
            raise ValueError("categories must be an object")
        if not isinstance(enabled, list) or any(not isinstance(item, str) for item in enabled):
            raise ValueError("enabled_categories must be a JSON array of strings")
        if not isinstance(custom, list):
            raise ValueError("custom_domains must be a JSON array")
        return cls(categories=categories, enabled_categories=set(enabled), custom_domains=custom)

    @classmethod
    def load(cls, path: Path) -> "Policy":
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"policy file contains invalid JSON: {exc}") from exc
        return cls.from_dict(data)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        temporary.replace(path)


def default_policy() -> Policy:
    return Policy()

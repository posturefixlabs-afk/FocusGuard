"""Policy model. Adult protection is mandatory and cannot be disabled."""

from __future__ import annotations
from dataclasses import dataclass, field
import json
from pathlib import Path

MANDATORY_CATEGORIES = frozenset({"adult"})


@dataclass
class Policy:
    categories: dict[str, set[str]] = field(default_factory=lambda: {"adult": set(), "social": set(), "entertainment": set()})
    enabled_categories: set[str] = field(default_factory=lambda: {"adult"})
    custom_domains: set[str] = field(default_factory=set)

    def is_enabled(self, category: str) -> bool:
        return category in MANDATORY_CATEGORIES or category in self.enabled_categories

    def effective_domains(self) -> set[str]:
        result = set(self.custom_domains)
        for category, domains in self.categories.items():
            if self.is_enabled(category):
                result.update(domains)
        return result

    def disable_category(self, category: str) -> None:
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
        categories = {
            str(key): set(values)
            for key, values in data.get("categories", {}).items()
            if isinstance(values, list)
        }
        categories.setdefault("adult", set())
        enabled = set(data.get("enabled_categories", [])) | MANDATORY_CATEGORIES
        custom = set(data.get("custom_domains", []))
        return cls(categories=categories, enabled_categories=enabled, custom_domains=custom)

    @classmethod
    def load(cls, path: Path) -> "Policy":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        temporary.replace(path)


def default_policy() -> Policy:
    return Policy()

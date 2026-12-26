#!/usr/bin/env python3
"""Rebuild FocusGuard's adult domain list from immutable upstream snapshots."""
from __future__ import annotations

import hashlib
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "data" / "adult-sources.json"
OUTPUT = ROOT / "data" / "adult-domains.txt"
HEADER = (
    "# FocusGuard adult-domain blocklist\n"
    "# Generated from pinned source snapshots; see data/adult-sources.json and docs/adult-blocklist.md\n"
)
LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
LOOPBACK = {"0.0.0.0", "127.0.0.1", "::", "::1"}


def parse_domains(content: str) -> set[str]:
    domains: set[str] = set()
    for raw in content.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "!")):
            continue
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        candidate = fields[1] if len(fields) >= 2 and fields[0] in LOOPBACK else fields[0]
        candidate = candidate.lower().removesuffix(".")
        if (
            len(candidate) > 253
            or len(candidate) < 4
            or "." not in candidate
            or any(char in candidate for char in "*/:")
        ):
            continue
        if candidate in {"localhost", "local"} or candidate.endswith((".localhost", ".local")):
            continue
        labels = candidate.split(".")
        if any(not label or len(label) > 63 or not LABEL.fullmatch(label) for label in labels):
            continue
        domains.add(candidate)
    return domains


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    domains: set[str] = set()
    for source in manifest["sources"]:
        request = urllib.request.Request(
            source["raw_url"],
            headers={"User-Agent": "FocusGuard-blocklist-builder/1"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = response.read(10 * 1024 * 1024 + 1)
        if len(payload) > 10 * 1024 * 1024:
            raise SystemExit(f"source exceeds 10 MiB: {source['key']}")
        actual = sha256(payload)
        if actual != source["source_sha256"]:
            raise SystemExit(f"SHA-256 mismatch for {source['key']}: {actual}")
        domains.update(parse_domains(payload.decode("utf-8")))

    ordered = sorted(domains)
    output = HEADER + f"# Domains: {len(ordered)}\n" + "\n".join(ordered) + "\n"
    encoded = output.encode("utf-8")
    OUTPUT.write_bytes(encoded)
    print(f"domains={len(ordered)}")
    print(f"sha256={sha256(encoded)}")
    print(f"output={OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

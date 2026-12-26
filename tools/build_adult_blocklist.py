#!/usr/bin/env python3
"""Rebuild FocusGuard's adult domain list from immutable upstream snapshots."""
from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from focusguard.domains import parse_domain_lines  # noqa: E402

MANIFEST = ROOT / "data" / "adult-sources.json"
OUTPUT = ROOT / "data" / "adult-domains.txt"
HEADER = (
    "# FocusGuard adult-domain blocklist\n"
    "# Generated from pinned source snapshots; see data/adult-sources.json and docs/adult-blocklist.md\n"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download_source(url: str, key: str) -> bytes:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "FocusGuard-blocklist-builder/1"},
    )
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = response.read(10 * 1024 * 1024 + 1)
            return payload
        except urllib.error.HTTPError as exc:
            if exc.code not in {429, 500, 502, 503, 504} or attempt == 4:
                raise
        except urllib.error.URLError:
            if attempt == 4:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise RuntimeError(f"unable to download source: {key}")


def main() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    domains: set[str] = set()
    for source in manifest["sources"]:
        payload = download_source(source["raw_url"], source["key"])
        if len(payload) > 10 * 1024 * 1024:
            raise SystemExit(f"source exceeds 10 MiB: {source['key']}")
        actual = sha256(payload)
        if actual != source["source_sha256"]:
            raise SystemExit(f"SHA-256 mismatch for {source['key']}: {actual}")
        domains.update(parse_domain_lines(payload.decode("utf-8")))

    ordered = sorted(domains)
    output = HEADER + f"# Domains: {len(ordered)}\n" + "\n".join(ordered) + "\n"
    encoded = output.encode("utf-8")
    actual_feed_hash = sha256(encoded)
    expected_count = manifest["feed"]["unique_domains"]
    expected_hash = manifest["feed"]["sha256"]
    if len(ordered) != expected_count or actual_feed_hash != expected_hash:
        raise SystemExit(
            "generated feed does not match manifest: "
            f"domains={len(ordered)} sha256={actual_feed_hash}"
        )
    OUTPUT.write_bytes(encoded)
    print(f"domains={len(ordered)}")
    print(f"sha256={actual_feed_hash}")
    print(f"output={OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

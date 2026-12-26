#!/usr/bin/env python3
"""Build a deterministic adult-domain snapshot from immutable upstream commits."""
from __future__ import annotations

import hashlib
import json
import re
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
ANDROID_OUTPUT = ROOT / "android" / "app" / "src" / "main" / "assets" / "adult-domains.txt"
HEADER = (
    "# FocusGuard adult-domain blocklist\n"
    "# Generated from pinned source snapshots; see data/adult-sources.json and docs/adult-blocklist.md\n"
)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def download_source(url: str, key: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "FocusGuard-blocklist-builder/1"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                payload = response.read(10 * 1024 * 1024 + 1)
            if len(payload) > 10 * 1024 * 1024:
                raise SystemExit(f"source exceeds 10 MiB: {key}")
            return payload
        except urllib.error.HTTPError as exc:
            if exc.code not in {429, 500, 502, 503, 504} or attempt == 4:
                raise
        except urllib.error.URLError:
            if attempt == 4:
                raise
        time.sleep(min(2 ** attempt, 8))
    raise RuntimeError(f"unable to download source: {key}")


def parse_adblock_domains(content: str) -> set[str]:
    """Extract only explicit whole-host rules; ignore paths, regexes and cosmetics."""
    rules = []
    for line in content.splitlines():
        match = re.match(r"^\\|\\|([a-z0-9.-]+)\\^", line.strip(), re.IGNORECASE)
        if match:
            rules.append(match.group(1))
    return parse_domain_lines("\\n".join(rules))


def main() -> None:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    domains: set[str] = set()
    for source in manifest["sources"]:
        payload = download_source(source["raw_url"], source["key"])
        actual = sha256(payload)
        expected_source_hash = source.get("source_sha256")
        if expected_source_hash and actual != expected_source_hash:
            raise SystemExit(f"SHA-256 mismatch for {source['key']}: {actual}")
        text = payload.decode("utf-8-sig")
        if source.get("format") == "adblock":
            parsed = parse_adblock_domains(text)
        else:
            parsed = parse_domain_lines(text)
        expected_parsed = source.get("parsed_domains")
        if expected_parsed is not None and len(parsed) != expected_parsed:
            raise SystemExit(
                f"parsed-domain count mismatch for {source['key']}: "
                f"expected={expected_parsed} actual={len(parsed)}"
            )
        domains.update(parsed)
        print(f"source={source['key']} parsed={len(parsed)} sha256={actual}")

    required = set(manifest.get("required_domains", []))
    missing = sorted(required - domains)
    if missing:
        raise SystemExit(f"required regression domains missing: {', '.join(missing)}")

    ordered = sorted(domains)
    output = HEADER + f"# Domains: {len(ordered)}\\n" + "\\n".join(ordered) + "\\n"
    encoded = output.encode("utf-8")
    actual_feed_hash = sha256(encoded)
    expected_count = manifest["feed"].get("unique_domains")
    expected_hash = manifest["feed"].get("sha256")
    if expected_count is not None and len(ordered) != expected_count:
        raise SystemExit(f"generated feed count mismatch: expected={expected_count} actual={len(ordered)}")
    if expected_hash and actual_feed_hash != expected_hash:
        raise SystemExit(f"generated feed SHA-256 mismatch: {actual_feed_hash}")

    OUTPUT.write_bytes(encoded)
    ANDROID_OUTPUT.write_bytes(encoded)
    print(f"domains={len(ordered)}")
    print(f"sha256={actual_feed_hash}")
    print(f"output={OUTPUT.relative_to(ROOT)}")
    print(f"android_output={ANDROID_OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()

import ast
import hashlib
import json
from pathlib import Path

from focusguard.domains import parse_domain_lines
from focusguard.feeds import parse_verified_feed

ROOT = Path(__file__).resolve().parents[1]


def test_adult_feed_matches_manifest_and_core_importer():
    manifest = json.loads((ROOT / "data/adult-sources.json").read_text(encoding="utf-8"))
    content = (ROOT / "data/adult-domains.txt").read_bytes()

    assert hashlib.sha256(content).hexdigest() == manifest["feed"]["sha256"]
    domains = parse_verified_feed(content, manifest["feed"]["sha256"])
    assert len(domains) == manifest["feed"]["unique_domains"]
    assert content.endswith(b"\n")


def test_manifest_has_expanded_pinned_sources_and_excludes_snuff():
    manifest = json.loads((ROOT / "data/adult-sources.json").read_text(encoding="utf-8"))

    assert len(manifest["sources"]) >= 7
    assert all(len(source["commit"]) == 40 for source in manifest["sources"])
    assert {"hagezi-nsfw", "shadowwhisperer-adult"} <= {
        source["key"] for source in manifest["sources"]
    }
    assert all("snuff" not in source["path"].lower() for source in manifest["sources"])
    assert manifest["excluded_sources"][0]["path"] == "snuff-hosts"
    assert "xvideos.com" in manifest["required_domains"]


def test_core_parser_handles_multiple_hosts_and_normalizes_domains():
    content = """
# comment
127.0.0.1 EXAMPLE.com. www.example.com
0.0.0.0 tracker.example
localhost
bad..example
"""
    assert parse_domain_lines(content) == {
        "example.com",
        "www.example.com",
        "tracker.example",
    }


def test_committed_feed_is_sorted_and_unique():
    lines = [
        line.strip()
        for line in (ROOT / "data/adult-domains.txt").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    assert lines == sorted(set(lines))


def test_blocklist_builder_is_valid_python():
    source = (ROOT / "tools/build_adult_blocklist.py").read_text(encoding="utf-8")
    ast.parse(source)

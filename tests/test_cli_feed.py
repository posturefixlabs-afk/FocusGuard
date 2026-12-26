import hashlib
from argparse import Namespace

import focusguard.cli as cli
from focusguard.policy import Policy


def test_import_feed_adds_verified_domains_to_adult_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)
    config = tmp_path / "policy.json"
    monkeypatch.setattr(cli, "CONFIG", config)
    feed = tmp_path / "adult.txt"
    payload = b"adult.example\nsub.adult.example\n"
    feed.write_bytes(payload)
    result = cli.command_import_feed(
        Namespace(file=str(feed), sha256=hashlib.sha256(payload).hexdigest(), category="adult")
    )
    assert result == 0
    policy = Policy.load(config)
    assert policy.categories["adult"] == {"adult.example", "sub.adult.example"}
    assert policy.is_enabled("adult")

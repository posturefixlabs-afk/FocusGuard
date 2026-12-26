import pytest
from focusguard.hosts import BEGIN, END, render_block, replace_managed_block


def test_render_block_is_deterministic_and_covers_ipv4_ipv6():
    result = render_block({"z.example", "a.example"})
    assert result.index("a.example") < result.index("z.example")
    assert "0.0.0.0 a.example" in result
    assert ":: a.example" in result
    assert result.startswith(BEGIN)
    assert result.endswith(END)


def test_replace_preserves_unmanaged_entries():
    result = replace_managed_block("127.0.0.1 localhost\n", {"example.com"})
    assert "127.0.0.1 localhost" in result
    assert "0.0.0.0 example.com" in result


def test_replace_updates_existing_block_without_duplicates():
    first = replace_managed_block("127.0.0.1 localhost\n", {"old.example"})
    second = replace_managed_block(first, {"new.example"})
    assert "old.example" not in second
    assert second.count(BEGIN) == 1
    assert second.count(END) == 1
    assert "new.example" in second


def test_incomplete_or_duplicate_markers_fail_closed():
    with pytest.raises(ValueError):
        replace_managed_block(BEGIN + "\n", set())
    duplicate = BEGIN + "\n" + END + "\n" + BEGIN + "\n" + END
    with pytest.raises(ValueError):
        replace_managed_block(duplicate, set())

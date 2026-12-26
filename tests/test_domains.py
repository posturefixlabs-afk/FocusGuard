import pytest
from focusguard.domains import domain_matches, normalize_domain, parse_domain_lines


def test_normalize_domain():
    assert normalize_domain("  WWW.Example.COM. ") == "www.example.com"


@pytest.mark.parametrize("value", ["https://example.com", "example.com/path", "127.0.0.1", "localhost", "bad_domain.com"])
def test_reject_invalid_domain(value):
    with pytest.raises(ValueError):
        normalize_domain(value)


def test_subdomain_matching_is_boundary_aware():
    assert domain_matches("m.example.com", "example.com")
    assert domain_matches("example.com", "example.com")
    assert not domain_matches("notexample.com", "example.com")


def test_parse_hosts_and_plain_lists():
    parsed = parse_domain_lines("# comment\n0.0.0.0 example.com www.example.com\nother.example\n")
    assert parsed == {"example.com", "www.example.com", "other.example"}

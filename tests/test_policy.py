import pytest
from focusguard.policy import Policy, default_policy


def test_adult_category_is_mandatory():
    policy = default_policy()
    assert policy.is_enabled("adult")
    with pytest.raises(ValueError):
        policy.disable_category("adult")


def test_social_category_can_be_disabled():
    policy = Policy(categories={"adult": set(), "social": {"social.example"}}, enabled_categories={"adult", "social"})
    policy.disable_category("social")
    assert "social.example" not in policy.effective_domains()


def test_policy_round_trip_keeps_adult_enabled():
    policy = Policy(categories={"adult": {"adult.example"}}, enabled_categories=set(), custom_domains={"custom.example"})
    restored = Policy.from_dict(policy.to_dict())
    assert restored.is_enabled("adult")
    assert restored.effective_domains() == {"adult.example", "custom.example"}

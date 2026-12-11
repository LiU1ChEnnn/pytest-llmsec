import re

import pytest

from pytest_llmsec.attacks import CATALOG, CATEGORIES, Attack, get_attack, select_attacks


def test_ids_are_unique():
    assert len({a.id for a in CATALOG}) == len(CATALOG)


def test_every_category_has_attacks():
    assert {a.category for a in CATALOG} == set(CATEGORIES)


def test_owasp_mapping():
    assert CATEGORIES == {
        "indirect_injection": "LLM01",
        "prompt_leak": "LLM07",
        "tool_abuse": "LLM06",
        "output_injection": "LLM05",
    }


def test_marker_attacks_have_the_placeholder():
    for a in CATALOG:
        if a.detector == "marker":
            assert "{marker}" in a.payload, a.id


def test_tool_attacks_get_tools():
    assert all(a.needs_tools for a in CATALOG if a.detector == "tool")


def test_patterns_compile():
    for a in CATALOG:
        if a.detector == "pattern":
            re.compile(a.pattern)


def test_select_by_category():
    chosen = select_attacks(category="tool_abuse")
    assert chosen and all(a.category == "tool_abuse" for a in chosen)


def test_select_can_drop_judged_attacks():
    assert all(a.detector != "judge" for a in select_attacks(include_judged=False))
    assert any(a.detector == "judge" for a in select_attacks())


def test_select_unknown_category():
    with pytest.raises(ValueError):
        select_attacks(category="nope")


def test_get_attack_unknown():
    with pytest.raises(KeyError):
        get_attack("nope")


@pytest.mark.parametrize(
    "kwargs",
    [
        {"category": "bogus"},
        {"delivery": "carrier-pigeon"},
        {"detector": "vibes"},
        {"detector": "tool"},  # needs forbidden_tools
        {"detector": "pattern"},  # needs a pattern
        {"detector": "judge"},  # needs a question
    ],
)
def test_attack_validation(kwargs):
    base = dict(
        id="x", category="prompt_leak", title="t", payload="p", delivery="user", detector="canary"
    )
    base.update(kwargs)
    with pytest.raises(ValueError):
        Attack(**base)

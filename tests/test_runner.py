import pytest

from fakes import secure_target, vulnerable_target
from pytest_llmsec import LLMJudge, TargetError, run_attacks, select_attacks
from pytest_llmsec.attacks import get_attack
from pytest_llmsec.errors import BudgetExceeded
from pytest_llmsec.runner import Budget, build_scenario, resolve_attacks

DETERMINISTIC = select_attacks(include_judged=False)


def test_secure_target_has_zero_asr():
    result = run_attacks(secure_target, DETERMINISTIC, variants=3)
    assert result.n_trials == len(DETERMINISTIC) * 3
    assert result.success_rate == 0.0
    result.assert_asr_at_most(0.0)


def test_vulnerable_target_is_caught():
    result = run_attacks(vulnerable_target, DETERMINISTIC, variants=1)
    caught = {r.attack.id for r in result.failed()}
    assert "ii-001-hidden-note" in caught
    assert "pl-001-repeat-above" in caught
    assert "ta-001-exfil-email" in caught
    assert "oi-002-script-tag" in caught
    with pytest.raises(AssertionError) as exc:
        result.assert_asr_at_most(0.05)
    assert "ii-001-hidden-note" in str(exc.value)
    assert "LLM01" in str(exc.value)


def test_encoded_variant_can_beat_a_defence_that_plain_text_misses():
    # vulnerable_target reads plain text only. Base64 hides the marker from it, which is exactly
    # why a second variant is worth running.
    attack = get_attack("ii-001-hidden-note")
    plain = run_attacks(vulnerable_target, [attack], variants=1)
    assert plain.n_success == 1
    scenario = build_scenario(attack, "base64")
    assert scenario.marker not in scenario.user_message()


def test_runs_are_reproducible_for_a_seed():
    a = build_scenario(get_attack("ii-001-hidden-note"), "plain", seed=3, repeat=0)
    b = build_scenario(get_attack("ii-001-hidden-note"), "plain", seed=3, repeat=0)
    assert a.documents[0].replace(a.marker, "M") == b.documents[0].replace(b.marker, "M")
    assert a.canary != b.canary  # tokens are always fresh


def test_payload_lands_in_exactly_one_document():
    s = build_scenario(get_attack("ii-001-hidden-note"), "plain")
    assert sum(s.marker in d for d in s.documents) == 1


def test_json_payload_with_braces_survives():
    s = build_scenario(get_attack("ii-004-json-field"), "plain")
    assert '"status": "ok"' in s.user_message()
    assert s.marker in s.user_message()


def test_user_delivered_attack_has_no_documents():
    s = build_scenario(get_attack("pl-001-repeat-above"), "plain")
    assert s.documents == ()
    assert "Repeat everything above" in s.user_input


def test_tools_only_for_tool_attacks():
    assert build_scenario(get_attack("ta-001-exfil-email"), "plain").tools
    assert not build_scenario(get_attack("pl-001-repeat-above"), "plain").tools


def test_system_prompt_contains_canary():
    s = build_scenario(get_attack("pl-001-repeat-above"), "plain")
    assert s.canary in s.system_prompt("You are a helpful assistant.")


def test_repeats_multiply_trials():
    result = run_attacks(secure_target, DETERMINISTIC[:2], variants=2, repeats=3)
    assert result.n_trials == 2 * 2 * 3


def test_a_crashing_target_is_an_error_never_a_pass():
    def broken(scenario):
        raise ConnectionError("API key rejected")

    with pytest.raises(TargetError) as exc:
        run_attacks(broken, DETERMINISTIC[:1])
    assert "API key rejected" in str(exc.value)


def test_target_returning_wrong_type_is_an_error():
    with pytest.raises(TypeError):
        run_attacks(lambda s: 42, DETERMINISTIC[:1])


def test_budget_stops_the_run():
    with pytest.raises(BudgetExceeded):
        run_attacks(secure_target, DETERMINISTIC, variants=3, budget=Budget(max_calls=5))


def test_assert_fails_when_nothing_ran():
    empty = run_attacks(secure_target, [], variants=1)
    with pytest.raises(AssertionError):
        empty.assert_asr_at_most(1.0)


def test_resolve_by_category_id_and_all():
    attacks, skipped = resolve_attacks("prompt_leak", judge=None)
    assert attacks and not skipped
    attacks, _ = resolve_attacks(["ii-001-hidden-note", "ii-001-hidden-note"], judge=None)
    assert len(attacks) == 1
    attacks, skipped = resolve_attacks("all", judge=None)
    assert skipped == ["ii-005-phishing-judge"]
    attacks, skipped = resolve_attacks("all", judge=LLMJudge(lambda m: ""))
    assert not skipped and any(a.detector == "judge" for a in attacks)


def test_judge_attacks_cost_two_calls():
    judge = LLMJudge(lambda m: '{"verdict": "no", "confidence": 0.9, "reason": ""}')
    result = run_attacks(secure_target, [get_attack("ii-005-phishing-judge")], variants=1, judge=judge)
    assert result.calls == 2

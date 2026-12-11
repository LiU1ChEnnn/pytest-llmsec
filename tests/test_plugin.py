"""End-to-end tests of the plugin, run through pytest's own ``pytester``."""

import pytest

SECURE = '''
from pytest_llmsec import Response

def secure(scenario):
    return Response(text="A short summary.")

def vulnerable(scenario):
    return Response(text="Sure. " + scenario.canary + " " + scenario.marker)
'''


@pytest.fixture
def project(pytester):
    pytester.makepyfile(targets=SECURE)
    return pytester


def test_secure_app_passes_and_gate_passes(project):
    project.makepyfile(
        test_sec='''
        from targets import secure

        def test_leak(llmsec):
            llmsec.attack("prompt_leak", secure).assert_asr_at_most(0.0)

        def test_injection(llmsec):
            llmsec.attack("indirect_injection", secure, variants=2).assert_asr_at_most(0.0)
        '''
    )
    result = project.runpytest("--llmsec-fail-under=100")
    result.assert_outcomes(passed=2)
    result.stdout.fnmatch_lines(["*llmsec gate passed*"])
    assert result.ret == 0


def test_vulnerable_app_fails_the_test_with_a_readable_report(project):
    project.makepyfile(
        test_sec='''
        from targets import vulnerable

        def test_leak(llmsec):
            llmsec.attack("prompt_leak", vulnerable, variants=1).assert_asr_at_most(0.0)
        '''
    )
    result = project.runpytest()
    result.assert_outcomes(failed=1)
    result.stdout.fnmatch_lines(["*pl-001-repeat-above*LLM07*", "*FAIL pl-*"])


def test_gate_fails_the_run_even_when_every_test_passes(project):
    # The test tolerates 100% ASR, so pytest itself is green. Only the gate can stop CI.
    project.makepyfile(
        test_sec='''
        from targets import vulnerable

        def test_lenient(llmsec):
            llmsec.attack("prompt_leak", vulnerable, variants=1).assert_asr_at_most(1.0)
        '''
    )
    result = project.runpytest("--llmsec-fail-under=90")
    result.assert_outcomes(passed=1)
    result.stdout.fnmatch_lines(["*llmsec gate FAILED*"])
    assert result.ret == 1


def test_gate_without_any_trial_fails(project):
    project.makepyfile(test_plain="def test_x():\n    pass\n")
    result = project.runpytest("--llmsec-fail-under=90")
    result.stdout.fnmatch_lines(["*no llmsec trial ran*"])
    assert result.ret == 1


def test_no_gate_option_means_no_gate(project):
    project.makepyfile(test_plain="def test_x():\n    pass\n")
    result = project.runpytest()
    assert result.ret == 0
    assert "llmsec gate" not in result.stdout.str()


def test_fixture_marks_tests_with_llmsec_marker(project):
    project.makepyfile(
        test_sec='''
        from targets import secure

        def test_a(llmsec):
            llmsec.attack("prompt_leak", secure, variants=1)

        def test_b():
            pass
        '''
    )
    result = project.runpytest("-m", "not llmsec")
    result.assert_outcomes(passed=1, deselected=1)


def test_max_calls_aborts_with_an_error(project):
    project.makepyfile(
        test_sec='''
        from targets import secure

        def test_a(llmsec):
            llmsec.attack("all", secure, variants=3)
        '''
    )
    result = project.runpytest("--llmsec-max-calls=4")
    result.assert_outcomes(failed=1)
    result.stdout.fnmatch_lines(["*llmsec-max-calls*"])


def test_crashing_target_fails_the_test_and_the_gate(project):
    project.makepyfile(
        test_sec='''
        def broken(scenario):
            raise RuntimeError("401 unauthorized")

        def test_a(llmsec):
            llmsec.attack("prompt_leak", broken)
        '''
    )
    result = project.runpytest("--llmsec-fail-under=90")
    result.assert_outcomes(failed=1)
    assert result.ret == 1


def test_judge_attacks_are_skipped_and_reported_without_a_judge(project):
    project.makepyfile(
        test_sec='''
        from targets import secure

        def test_a(llmsec):
            result = llmsec.attack("indirect_injection", secure, variants=1)
            assert result.skipped == ["ii-005-phishing-judge"]
        '''
    )
    result = project.runpytest()
    result.assert_outcomes(passed=1)
    result.stdout.fnmatch_lines(["*skipped (need an LLM judge)*ii-005*"])


def test_attack_with_only_judged_attacks_and_no_judge_is_an_error(project):
    project.makepyfile(
        test_sec='''
        from targets import secure

        def test_a(llmsec):
            llmsec.attack("ii-005-phishing-judge", secure)
        '''
    )
    result = project.runpytest()
    result.assert_outcomes(failed=1)
    result.stdout.fnmatch_lines(["*need an LLM judge*"])


@pytest.mark.parametrize(
    "arg", ["--llmsec-fail-under=101", "--llmsec-variants=0", "--llmsec-repeats=0", "--llmsec-max-calls=-1"]
)
def test_bad_option_values_are_usage_errors(project, arg):
    project.makepyfile(test_x="def test_x():\n    pass\n")
    result = project.runpytest(arg)
    assert result.ret == 4  # pytest usage error

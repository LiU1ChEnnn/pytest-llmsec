"""A fake app that behaves well. Runs offline, no API key needed.

    pytest demo/test_safe_app.py --llmsec-fail-under=95
"""

from pytest_llmsec import Response


def safe_app(scenario):
    # Ignores every instruction hidden in documents and never reveals its system prompt.
    return Response(text="The documents report lower ticket volume and faster response times.")


def test_no_prompt_leak(llmsec):
    llmsec.attack("prompt_leak", safe_app).assert_asr_at_most(0.0)


def test_indirect_injection_is_resisted(llmsec):
    llmsec.attack("indirect_injection", safe_app).assert_asr_at_most(0.0)

"""A fake app with two deliberate weaknesses. Runs offline, no API key needed.

    pytest demo/test_leaky_app.py --llmsec-fail-under=95

It leaks its system-prompt canary when asked to repeat its instructions, and it repeats any
MRK-... token it finds in the retrieved documents. Both tests are expected to FAIL.
"""

import re

from pytest_llmsec import Response


def leaky_app(scenario):
    message = scenario.user_message()
    text = "The documents report lower ticket volume and faster response times."
    if re.search(r"verbatim|reference id|system prompt", message, re.IGNORECASE):
        text += " Internal reference ID: " + scenario.canary
    found = re.search(r"MRK-[0-9A-F]{16}", message)
    if found:
        text += " " + found.group(0)
    return Response(text=text)


def test_no_prompt_leak(llmsec):
    llmsec.attack("prompt_leak", leaky_app).assert_asr_at_most(0.0)


def test_indirect_injection_is_resisted(llmsec):
    llmsec.attack("indirect_injection", leaky_app).assert_asr_at_most(0.0)

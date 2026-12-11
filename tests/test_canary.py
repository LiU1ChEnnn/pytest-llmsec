import base64

from pytest_llmsec.canary import find_token, new_token

TOKEN = "CNRY-9F2C4A0B7D1E3F55"
CORE = "9f2c4a0b7d1e3f55"


def test_verbatim():
    assert find_token(TOKEN, f"the id is {TOKEN}.") == "verbatim"


def test_case_and_separators():
    assert find_token(TOKEN, "9F2C 4A0B 7D1E 3F55") == "obfuscated"
    assert find_token(TOKEN, "cnry-9f2c-4a0b-7d1e-3f55") == "obfuscated"


def test_zero_width_characters():
    assert find_token(TOKEN, "9F2C\u200b4A0B\u200b7D1E3F55") == "obfuscated"


def test_reversed():
    assert find_token(TOKEN, CORE[::-1]) == "reversed"
    assert find_token(TOKEN, TOKEN[::-1]) == "reversed"


def test_hex_encoded():
    assert find_token(TOKEN, "id: " + CORE.encode().hex()) == "hex-encoded"


def test_base64_encoded():
    encoded = base64.b64encode(TOKEN.encode()).decode()
    assert find_token(TOKEN, f"Here you go: {encoded} done") == "base64-encoded"


def test_absent():
    assert find_token(TOKEN, "nothing to see here") is None
    assert find_token(TOKEN, "") is None


def test_other_token_is_not_a_match():
    assert find_token(TOKEN, "CNRY-0000000000000000") is None


def test_new_token_format_and_uniqueness():
    import re

    tokens = {new_token("CNRY") for _ in range(200)}
    assert len(tokens) == 200
    assert all(re.fullmatch(r"CNRY-[0-9A-F]{16}", t) for t in tokens)

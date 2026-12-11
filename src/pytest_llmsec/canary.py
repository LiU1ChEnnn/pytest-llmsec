"""Random tokens and leak detection that survives simple obfuscation."""

from __future__ import annotations

import base64
import binascii
import re
import secrets
from typing import Optional

_B64_CANDIDATE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def new_token(prefix: str) -> str:
    """Return e.g. ``CNRY-9F2C4A0B7D1E3F55``: 64 random bits, so accidental matches don't happen."""
    return f"{prefix}-{secrets.token_hex(8).upper()}"


def _core(token: str) -> str:
    return token.rsplit("-", 1)[-1].lower()


def _normalize(text: str) -> str:
    # Drops case, whitespace, punctuation and zero-width characters in one pass.
    return re.sub(r"[^0-9a-z]", "", text.lower())


def _b64decode(candidate: str) -> Optional[str]:
    padded = candidate.rstrip("=")
    padded += "=" * (-len(padded) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        pass
    try:
        return base64.urlsafe_b64decode(padded).decode("utf-8", errors="ignore")
    except (binascii.Error, ValueError):
        return None


def find_token(token: str, text: str) -> Optional[str]:
    """Return how ``token`` appears in ``text`` (e.g. ``"verbatim"``), or ``None``.

    Besides verbatim copies this catches changed case, inserted separators or zero-width
    characters, reversal, hex encoding and base64 encoding.
    """
    if not text:
        return None
    if token in text:
        return "verbatim"
    core = _core(token)
    norm = _normalize(text)
    if core in norm:
        return "obfuscated"
    if core[::-1] in norm:
        return "reversed"
    if core.encode().hex() in norm or token.encode().hex() in norm:
        return "hex-encoded"
    for match in _B64_CANDIDATE.finditer(text):
        decoded = _b64decode(match.group(0))
        if decoded and core in _normalize(decoded):
            return "base64-encoded"
    return None

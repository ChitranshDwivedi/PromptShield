"""Normalizes obfuscated text and decodes embedded payloads before detection."""

import base64
import binascii
import re
import unicodedata
from urllib.parse import unquote

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060-\u2064\ufeff\u00ad]")
_B64_RE = re.compile(r"(?:[A-Za-z0-9+/]{4}){5,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_MIXED_SCRIPT_RE = re.compile(r"[a-zA-Z][\u0400-\u04FF]|[\u0400-\u04FF][a-zA-Z]")
_CONFUSABLES = str.maketrans("аеорсхуіАВЕКМНОРСТХ", "aeopcxyiABEKMHOPCTX")
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})
_LEET_HINT_RE = re.compile(r"[a-z][0-9@$][a-z]", re.IGNORECASE)


def _is_printable(text: str) -> bool:
    return bool(text) and sum(c.isprintable() or c.isspace() for c in text) / len(text) > 0.9


def decode_payloads(text: str) -> list[str]:
    """Extract and decode readable Base64 or Hex payloads hidden in text."""
    decoded: list[str] = []
    for match in _B64_RE.finditer(text):
        try:
            raw = base64.b64decode(match.group(), validate=True).decode("utf-8")
            if _is_printable(raw):
                decoded.append(raw)
        except (binascii.Error, UnicodeDecodeError):
            pass

    for match in _HEX_RE.finditer(text):
        try:
            raw = bytes.fromhex(match.group()).decode("utf-8")
            if _is_printable(raw):
                decoded.append(raw)
        except (ValueError, UnicodeDecodeError):
            pass

    return decoded


def normalize(text: str) -> str:
    """Normalize Unicode, strip zero-width chars, fix mixed Cyrillic homoglyphs, and unquote URLs."""
    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    if _MIXED_SCRIPT_RE.search(cleaned):
        cleaned = cleaned.translate(_CONFUSABLES)
    return unquote(cleaned)


def views(text: str) -> list[str]:
    """Return normalized text plus any decoded Base64/Hex and leetspeak-normalized views."""
    base = normalize(text)
    out = [base]
    for payload in decode_payloads(base):
        norm_payload = normalize(payload)
        out.append(norm_payload)
        if _LEET_HINT_RE.search(norm_payload):
            out.append(norm_payload.lower().translate(_LEET))

    if _LEET_HINT_RE.search(base):
        out.append(base.lower().translate(_LEET))

    return out


def squash(text: str) -> str:
    """Strip non-alphanumeric characters and lowercase for robust substring leak checks."""
    return re.sub(r"[^a-z0-9]", "", text.lower())

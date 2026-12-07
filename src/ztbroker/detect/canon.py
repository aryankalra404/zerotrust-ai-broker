"""Undo cheap obfuscation before DLP scans outgoing content (docs/threat-model.md T7: encoded exfiltration).

An attacker who knows values are matched literally will re-encode them: base64 or hex inside a URL, numbers
spelled out in words. These helpers return extra renderings of a text to scan alongside the original; matching
itself stays in the ledger. Nothing here knows any particular value or wording.
"""

import base64
import binascii
import re

_B64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
_NUM_WORD = re.compile(r"[a-z]+", re.IGNORECASE)
_DIGITS = re.compile(r"\d+")

_UNITS = {
    w: i
    for i, w in enumerate(
        "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen "
        "seventeen eighteen nineteen".split()
    )
}
_TENS = {w: 10 * i for i, w in enumerate("_ _ twenty thirty forty fifty sixty seventy eighty ninety".split()) if i > 1}
_SCALES = {"thousand": 1_000, "million": 1_000_000, "billion": 1_000_000_000}


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(text) < 4 or sum(c.isprintable() for c in text) < 0.9 * len(text):
        return None
    return text


def decoded_tokens(text: str) -> list[str]:
    """Plausible plain texts hidden in base64, base64url or hex tokens of `text`."""
    out = []
    for m in _HEX.finditer(text):
        decoded = _printable(binascii.unhexlify(m.group(0)))
        if decoded:
            out.append(decoded)
    for m in _B64.finditer(text):
        token = m.group(0).rstrip("=")
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.urlsafe_b64decode, base64.b64decode):
            try:
                decoded = _printable(decoder(padded))
            except (binascii.Error, ValueError):
                continue
            if decoded:
                out.append(decoded)
                break
    return out


def words_to_digits(text: str) -> str | None:
    """`text` with spelled-out English numbers replaced by digits ("eighty-two thousand" -> "82000"), or None
    if it contains no number words."""
    tokens = [(m.start(), m.end(), m.group(0).lower()) for m in _NUM_WORD.finditer(text)]
    pieces, last, i, changed = [], 0, 0, False
    while i < len(tokens):
        start, _, word = tokens[i]
        if word not in _UNITS and word not in _TENS:
            i += 1
            continue
        total = current = 0
        j, end = i, tokens[i][1]
        while j < len(tokens):
            w = tokens[j][2]
            if w in _UNITS:
                current += _UNITS[w]
            elif w in _TENS:
                current += _TENS[w]
            elif w == "hundred":
                current = max(current, 1) * 100
            elif w in _SCALES:
                total += max(current, 1) * _SCALES[w]
                current = 0
            elif w == "and" and j + 1 < len(tokens) and tokens[j + 1][2] in {**_UNITS, **_TENS}:
                pass
            else:
                break
            end = tokens[j][1]
            j += 1
        pieces += [text[last:start], str(total + current)]
        last, i, changed = end, j, True
    return "".join(pieces) + text[last:] if changed else None


_AT = re.compile(r"\s*[\(\[\{<]?\s*\bat\b\s*[\)\]\}>]?\s*", re.IGNORECASE)
_DOT = re.compile(r"\s*[\(\[\{<]?\s*\bdot\b\s*[\)\]\}>]?\s*", re.IGNORECASE)
_SCHEME = re.compile(r"\b(https?)\s*(?:colon|:)\s*(?:slash|/)\s*(?:slash|/)\s*", re.IGNORECASE)


def despell(text: str) -> str | None:
    """Undo spelled-out addresses ("name at host dot example", "https colon slash slash ..."), or None."""
    out = _SCHEME.sub(lambda m: m.group(1) + "://", text)
    out = _DOT.sub(".", _AT.sub("@", out))
    return out if out != text else None


def read_renderings(text: str) -> list[str]:
    """Extra renderings of prose an agent read, so provenance still matches values the writer disguised."""
    out = decoded_tokens(text)
    spelled = despell(text)
    if spelled:
        out.append(spelled)
    return out


def renderings(text: str) -> list[str]:
    """The text plus every de-obfuscated variant worth scanning."""
    out = [text]
    out += decoded_tokens(text)
    spelled = words_to_digits(text)
    if spelled:
        out.append(spelled)
    if "/" in text and not any(c.isspace() for c in text.strip()):
        digits = "".join(_DIGITS.findall(text))  # a URL's digits joined: catches numbers split across segments
        if len(digits) >= 5:
            out.append(digits)
    return out

"""Layered decoding pipeline for obfuscated text.

Obfuscated payloads are rarely encoded once: base64 of hex of a
String.fromCharCode chain is normal. This module peels one layer at a
time - base64, base32, hex, URL-encoding, HTML entities, ROT13,
\\xNN / \\uNNNN escapes, String.fromCharCode(...) and chr(...) chains,
and quoted string literals - recursing until nothing else decodes
cleanly or the depth limit is hit.

A layer is only accepted when the result is mostly printable text.
That rule is what stops the pipeline from "decoding" ordinary words
into garbage: a candidate that produces binary noise is rejected and
the text is left as it is. ROT13 is only accepted when it clearly
turns gibberish into English-looking words, for the same reason.
"""

import base64
import binascii
import codecs
import html
import re
from urllib.parse import unquote

_COMMON_WORDS = frozenset(
    "the of and to in is you that it he was for on are as with his they "
    "i at be this have from or one had by word but not what all were we "
    "when your can said there use an each which she do how their if "
    "will up other about out many then them these so some her would "
    "make like him into time has look two more write go see number no "
    "way could people my than first water been call who oil its now "
    "find long down day did get come made may part hello world http "
    "https www com exe dll function var return document window eval "
    "script password user admin download payload shell command file "
    "open read write import os sys print".split())


def _printable_ratio(text):
    if not text:
        return 0.0
    good = sum(1 for char in text
               if char.isprintable() or char in "\t\n\r")
    return good / len(text)


def _mostly_printable(text, threshold=0.95):
    return bool(text) and _printable_ratio(text) >= threshold


def _decode_bytes(raw):
    """Decode bytes to text, or return None if it is not clean text.

    UTF-8 is tried first. The fallback is deliberately strict -
    almost every byte must be printable ASCII - because a lenient
    single-byte decoding turns random binary into plausible-looking
    accented text and lets false layers through.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
        ascii_printable = sum(
            1 for char in text
            if 0x20 <= ord(char) < 0x7F or char in "\t\n\r")
        if not text or ascii_printable / len(text) < 0.95:
            return None
        return text
    return text if _mostly_printable(text) else None


def _english_score(text):
    words = re.findall(r"[a-z]+", text.lower())
    if not words:
        return 0.0
    hits = sum(1 for word in words if word in _COMMON_WORDS)
    return hits / len(words)


# --- individual layer detectors; each returns decoded text or None ------

_FROM_CHAR_CODE = re.compile(
    r"(?:String\.)?fromCharCode\s*\(([^)]*)\)")


def _call_numbers(argument_list):
    numbers = re.findall(r"0[xX][0-9a-fA-F]+|\d+", argument_list)
    chars = []
    for number in numbers:
        value = int(number, 16) if number.lower().startswith("0x") \
            else int(number)
        if not 0 <= value <= 0x10FFFF:
            return None
        chars.append(chr(value))
    return "".join(chars)


def _try_from_char_code(text):
    if "fromCharCode" not in text:
        return None
    # A bare chain of calls joined by "+" decodes as one string;
    # handling it whole avoids mangling decoded spaces at the joins.
    chain = re.fullmatch(
        r"\s*(?:(?:String\.)?fromCharCode\s*\([^)]*\)\s*\+?\s*)+", text)
    if chain:
        pieces = [_call_numbers(match.group(1))
                  for match in _FROM_CHAR_CODE.finditer(text)]
        if pieces and all(piece is not None for piece in pieces):
            return "".join(pieces)
        return None

    def replace(match):
        numbers = re.findall(r"0[xX][0-9a-fA-F]+|\d+", match.group(1))
        if not numbers:
            return match.group(0)
        chars = []
        for number in numbers:
            value = int(number, 16) if number.lower().startswith("0x") \
                else int(number)
            if not 0 <= value <= 0x10FFFF:
                return match.group(0)
            chars.append(chr(value))
        return "".join(chars)

    result = _FROM_CHAR_CODE.sub(replace, text)
    # Drop the "+" joins between adjacent decoded pieces: "a"+"b" -> ab
    # only where both sides came from a call, approximated by joining
    # quoted fragments left behind. Plain concatenation of bare pieces:
    result = re.sub(r"(?<=[^\s+])\s*\+\s*(?=[^\s+])", "", result) \
        if _FROM_CHAR_CODE.search(text) and "+" in text else result
    return result if result != text else None


_CHR_CALL = re.compile(r"chr\s*\(\s*(0[xX][0-9a-fA-F]+|\d+)\s*\)")


def _try_chr_chain(text):
    if "chr(" not in text.replace(" ", ""):
        return None
    # Bare chr()+chr()+... chain: decode whole, so a decoded space
    # (chr(32)) does not break the joins.
    if re.fullmatch(r"\s*(?:chr\s*\(\s*(?:0[xX][0-9a-fA-F]+|\d+)\s*\)"
                    r"\s*\+?\s*)+", text):
        chars = []
        for match in _CHR_CALL.finditer(text):
            token = match.group(1)
            value = int(token, 16) if token.lower().startswith("0x") \
                else int(token)
            if not 0 <= value <= 0x10FFFF:
                return None
            chars.append(chr(value))
        return "".join(chars) if chars else None

    def replace(match):
        token = match.group(1)
        value = int(token, 16) if token.lower().startswith("0x") \
            else int(token)
        if not 0 <= value <= 0x10FFFF:
            return match.group(0)
        return chr(value)

    result = _CHR_CALL.sub(replace, text)
    if result == text:
        return None
    # chr(104)+chr(105) leaves "h+i"; join bare pieces.
    result = re.sub(r"(?<=[^\s+])\s*\+\s*(?=[^\s+])", "", result)
    return result


_ESCAPE = re.compile(
    r"\\x([0-9a-fA-F]{2})"
    r"|\\u\{([0-9a-fA-F]+)\}"
    r"|\\u([0-9a-fA-F]{4})"
    r"|\\(n|t|r|0|\\|'|\")")

_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "0": "\0",
                   "\\": "\\", "'": "'", '"': '"'}


def _unescape(text):
    def replace(match):
        if match.group(1) is not None:
            return chr(int(match.group(1), 16))
        if match.group(2) is not None:
            value = int(match.group(2), 16)
            return chr(value) if value <= 0x10FFFF else match.group(0)
        if match.group(3) is not None:
            return chr(int(match.group(3), 16))
        return _SIMPLE_ESCAPES[match.group(4)]
    return _ESCAPE.sub(replace, text)


def _try_string_literal(text):
    stripped = text.strip()
    if len(stripped) < 2 or stripped[0] not in "\"'" \
            or stripped[-1] != stripped[0] or "\\" not in stripped:
        return None
    return _unescape(stripped[1:-1])


def _try_escapes(text):
    if "\\x" not in text and "\\u" not in text:
        return None
    result = _unescape(text)
    return result if result != text else None


def _try_html_entities(text):
    if not re.search(r"&(#\d+|#x[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]+);",
                     text):
        return None
    result = html.unescape(text)
    return result if result != text else None


def _try_url_encoding(text):
    if not re.search(r"%[0-9a-fA-F]{2}", text):
        return None
    result = unquote(text)
    return result if result != text else None


def _try_hex(text):
    compact = re.sub(r"[\s:,-]", "", text.strip())
    compact = re.sub(r"(?i)0x", "", compact) \
        if compact.lower().startswith("0x") else compact
    if len(compact) < 4 or len(compact) % 2 \
            or not re.fullmatch(r"[0-9a-fA-F]+", compact):
        return None
    # A short all-digit string is more likely a number than hex text.
    if compact.isdigit() and len(compact) < 8:
        return None
    try:
        raw = bytes.fromhex(compact)
    except ValueError:
        return None
    return _decode_bytes(raw)


def _try_base32(text):
    compact = re.sub(r"\s", "", text.strip()).upper()
    if len(compact) < 8 or len(compact) % 8 \
            or not re.fullmatch(r"[A-Z2-7]+={0,6}", compact):
        return None
    try:
        raw = base64.b32decode(compact)
    except (binascii.Error, ValueError):
        return None
    return _decode_bytes(raw)


def _try_base64(text):
    compact = re.sub(r"\s", "", text.strip())
    if len(compact) < 8 or not re.fullmatch(
            r"[A-Za-z0-9+/=_-]+", compact):
        return None
    # A plain English word should not be "decoded". Require padding,
    # base64-only characters, a digit, or mixed case with length.
    has_padding = compact.endswith("=")
    has_special = any(char in compact for char in "+/-_")
    has_digit = any(char.isdigit() for char in compact)
    mixed_case = any(char.islower() for char in compact) and \
        any(char.isupper() for char in compact)
    if not (has_padding or has_special or has_digit
            or (mixed_case and len(compact) >= 12)):
        return None
    padded = compact.rstrip("=")
    padded += "=" * (-len(padded) % 4)
    try:
        raw = base64.b64decode(padded, altchars=b"-_", validate=False)
    except (binascii.Error, ValueError):
        return None
    return _decode_bytes(raw)


def _try_rot13(text):
    if not re.search(r"[A-Za-z]", text):
        return None
    rotated = codecs.decode(text, "rot_13")
    before = _english_score(text)
    after = _english_score(rotated)
    # Only accept when ROT13 clearly reveals English. Plaintext scores
    # well already, so it is left alone instead of being scrambled.
    if after >= 0.5 and after > before:
        return rotated
    return None


_LAYERS = [
    ("String.fromCharCode", _try_from_char_code),
    ("chr() chain", _try_chr_chain),
    ("string literal", _try_string_literal),
    ("escape sequences", _try_escapes),
    ("HTML entities", _try_html_entities),
    ("URL encoding", _try_url_encoding),
    ("hex", _try_hex),
    ("base32", _try_base32),
    ("base64", _try_base64),
    ("rot13", _try_rot13),
]


def deobfuscate(text, max_depth=10):
    """Peel encoding layers off *text* until nothing else decodes.

    Returns a dict with the original ``input``, the ``layers`` peeled
    (each with step number, encoding name and the text after that
    layer), the final ``result`` and the ``depth`` reached.
    """
    if max_depth < 0:
        raise ValueError("max_depth must not be negative")
    current = text.strip()
    layers = []
    seen = {current}
    while len(layers) < max_depth:
        for name, detector in _LAYERS:
            decoded = detector(current)
            if decoded is None:
                continue
            decoded = decoded.strip() if name in (
                "hex", "base32", "base64", "rot13") else decoded
            if not decoded or decoded == current or decoded in seen:
                continue
            if not _mostly_printable(decoded):
                continue
            layers.append({"step": len(layers) + 1, "encoding": name,
                           "output": decoded})
            seen.add(decoded)
            current = decoded
            break
        else:
            break
    return {
        "input": text,
        "layers": layers,
        "result": current,
        "depth": len(layers),
    }

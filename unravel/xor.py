"""Single-byte XOR brute force, ranked by English-like scoring.

Single-byte XOR is the oldest trick in the obfuscation book: every
byte of the payload XORed with one key byte. There are only 256 keys,
so try them all and score each result on how much it looks like
English text - common letters, spaces in the right places, and a
heavy penalty for non-printable bytes.
"""

# Rough English letter frequencies (percent), for scoring.
_FREQUENCY = {
    " ": 18.0, "e": 10.2, "t": 7.5, "a": 6.5, "o": 6.1, "i": 5.7,
    "n": 5.7, "s": 5.3, "r": 4.9, "h": 4.9, "l": 3.3, "d": 3.3,
    "u": 2.3, "c": 2.2, "m": 2.0, "f": 1.8, "w": 1.7, "y": 1.6,
    "g": 1.6, "p": 1.5, "b": 1.3, "v": 0.8, "k": 0.6, "x": 0.2,
    "j": 0.1, "q": 0.1, "z": 0.1,
}


def xor_bytes(data, key):
    """Return *data* with every byte XORed with the single byte *key*."""
    if not 0 <= key <= 255:
        raise ValueError("key must be a single byte (0-255)")
    return bytes(byte ^ key for byte in data)


def score_english(data):
    """Score how English-like *data* is. Higher is more plausible."""
    if not data:
        return 0.0
    score = 0.0
    for byte in data:
        char = chr(byte).lower()
        if char in _FREQUENCY:
            score += _FREQUENCY[char]
        elif 0x20 <= byte < 0x7F:
            score += 0.5  # other printable ASCII: plausible, unremarkable
        elif byte in (0x09, 0x0A, 0x0D):
            score += 1.0
        else:
            score -= 10.0  # non-printable: strong evidence against
    return score / len(data)


def _preview(data, limit=80):
    text = "".join(chr(byte) if 0x20 <= byte < 0x7F else "."
                   for byte in data[:limit])
    return text


def brute_force(data, top=5):
    """Try all 256 single-byte XOR keys, best candidates first.

    Returns up to *top* dicts with ``key``, ``key_hex``, ``score``,
    ``printable_ratio`` and a sanitised ``preview`` of the decoded
    bytes. Key 0 (no XOR at all) is included: sometimes the "encoded"
    blob is just plaintext.
    """
    if not data:
        raise ValueError("nothing to decode: input is empty")
    if not 1 <= top <= 256:
        raise ValueError("top must be between 1 and 256")
    candidates = []
    for key in range(256):
        decoded = xor_bytes(data, key)
        printable = sum(1 for byte in decoded
                        if 0x20 <= byte < 0x7F
                        or byte in (0x09, 0x0A, 0x0D))
        candidates.append({
            "key": key,
            "key_hex": "0x%02x" % key,
            "score": round(score_english(decoded), 4),
            "printable_ratio": round(printable / len(decoded), 4),
            "preview": _preview(decoded),
        })
    candidates.sort(key=lambda entry: entry["score"], reverse=True)
    return candidates[:top]

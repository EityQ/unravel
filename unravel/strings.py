"""Extract printable strings from binary data, with file offsets.

Two encodings are scanned: plain ASCII and UTF-16LE (the encoding
Windows binaries use for wide strings). A string is a run of printable
characters at least ``min_length`` long. This is the classic first pass
of static analysis: URLs, file paths, error messages and embedded
commands usually show up here.
"""

# Printable ASCII: space through tilde, plus tab.
_PRINTABLE = frozenset(range(0x20, 0x7F)) | {0x09}

ENCODINGS = ("ascii", "utf16le", "both")


def _ascii_strings(data, min_length):
    found = []
    start = None
    for index, byte in enumerate(data):
        if byte in _PRINTABLE:
            if start is None:
                start = index
        else:
            if start is not None and index - start >= min_length:
                found.append((start, data[start:index].decode("ascii")))
            start = None
    if start is not None and len(data) - start >= min_length:
        found.append((start, data[start:].decode("ascii")))
    return found


def _utf16le_strings(data, min_length):
    found = []
    index = 0
    limit = len(data) - 1
    while index < limit:
        if data[index] in _PRINTABLE and data[index + 1] == 0:
            start = index
            chars = []
            while (index < limit and data[index] in _PRINTABLE
                   and data[index + 1] == 0):
                chars.append(chr(data[index]))
                index += 2
            if len(chars) >= min_length:
                found.append((start, "".join(chars)))
        else:
            index += 1
    return found


def extract_strings(data, min_length=4, encoding="both"):
    """Return printable strings in *data* as a list of dicts.

    Each entry has ``offset`` (byte offset in the file), ``encoding``
    ("ascii" or "utf16le"), ``text`` and ``length`` (in characters).
    Entries are sorted by offset.
    """
    if min_length < 1:
        raise ValueError("min_length must be at least 1")
    if encoding not in ENCODINGS:
        raise ValueError("encoding must be one of: %s"
                         % ", ".join(ENCODINGS))
    results = []
    if encoding in ("ascii", "both"):
        for offset, text in _ascii_strings(data, min_length):
            results.append({"offset": offset, "encoding": "ascii",
                            "text": text, "length": len(text)})
    if encoding in ("utf16le", "both"):
        for offset, text in _utf16le_strings(data, min_length):
            results.append({"offset": offset, "encoding": "utf16le",
                            "text": text, "length": len(text)})
    results.sort(key=lambda entry: (entry["offset"], entry["encoding"]))
    return results

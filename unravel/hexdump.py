"""Classic hex + ASCII dump of binary data.

Format per line: offset, hex bytes in groups (a wider gap halfway),
then the printable rendering between bars, with "." for bytes that
are not printable. The same layout xxd and hexdump -C produce, so it
reads familiarly next to other tools' output.
"""


def hexdump_lines(data, offset=0, length=None, width=16):
    """Return dump lines for data[offset:offset+length] as strings.

    Offsets in the output are absolute file offsets, so a slice taken
    from the middle of a file still shows where it came from.
    """
    if offset < 0:
        raise ValueError("offset must not be negative")
    if length is not None and length < 0:
        raise ValueError("length must not be negative")
    if width < 1:
        raise ValueError("width must be at least 1")
    if offset >= len(data):
        return []
    end = len(data) if length is None else min(len(data), offset + length)
    lines = []
    for start in range(offset, end, width):
        piece = data[start:min(end, start + width)]
        hex_part = " ".join("%02x" % byte for byte in piece)
        # Wider gap halfway through the row, like xxd/hexdump -C.
        half = width // 2
        if len(piece) > half and half:
            groups = ["%02x" % byte for byte in piece]
            hex_part = " ".join(groups[:half]) + "  " + " ".join(groups[half:])
        hex_width = width * 3 - 1 + (1 if half else 0)
        ascii_part = "".join(
            chr(byte) if 0x20 <= byte < 0x7F else "." for byte in piece)
        lines.append("%08x  %-*s  |%s|" % (start, hex_width, hex_part,
                                           ascii_part))
    return lines


def hexdump(data, offset=0, length=None, width=16):
    """Return the dump as one string, lines joined by newlines."""
    return "\n".join(hexdump_lines(data, offset=offset, length=length,
                                   width=width))

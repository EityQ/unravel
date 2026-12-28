"""Heuristic shellcode pattern scanning, read-only.

Looks for byte patterns that position-independent code uses to find
itself and to search memory, plus long NOP sleds:

GetPC (get program counter) techniques:
- ``call $+5 / pop reg``: E8 00 00 00 00 followed by a pop (58-5F).
- jmp/call/pop: a short jump forward to a call whose target is a
  pop a few bytes earlier (EB 03 5x .. .. E8 F8 FF FF FF and the
  same shape at other spacings).
- FPU GetPC: fnstenv/fldenv storing the FPU environment (which
  contains the last FPU instruction pointer), typically
  D9 74 24 F4 (fnstenv [esp-12]) followed by a pop.

Egghunter signatures:
- The NtAccessCheckAndAuditAlarm egghunter core
  66 81 CA FF 0F 42 52 6A 02 58 CD 2E 3C 05 (page-align, probe via
  int 2e, check for the access-violation status), and its
  page-alignment prefix alone at lower confidence.
- SEH egghunter / SEH-chain setup: accesses to fs:[0], the head of
  the structured exception handler chain
  (push dword ptr fs:[0], mov fs:[0], reg, mov eax, fs:[0]).

NOP sleds: runs of 0x90 and of common multi-byte NOP equivalents
(66 90, 0F 1F 00 and longer 0F 1F forms, xchg/mov reg,reg, and
single-byte inc/dec reg on 32-bit x86), at least a configurable
minimum length.

Every hit is a heuristic. Compilers emit some of these bytes, data
can contain them by chance, and position-independent code can avoid
all of them. Treat a hit as a place to look in a disassembler, not
as a verdict. Nothing is executed.
"""

DEFAULT_MIN_NOP_LENGTH = 16

# (category, name, pattern, mask) - mask bytes of 0x00 are wildcards.
_PATTERNS = [
    ("getpc", "call/pop (call $+5, pop reg)",
     bytes([0xE8, 0, 0, 0, 0, 0x58]),
     bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF8])),
    ("getpc", "fnstenv [esp-12] / pop reg (FPU GetPC)",
     bytes([0xD9, 0x74, 0x24, 0xF4, 0x58]),
     bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xF8])),
    ("egghunter", "NtAccessCheck egghunter core (int 2e probe)",
     bytes([0x66, 0x81, 0xCA, 0xFF, 0x0F, 0x42, 0x52, 0x6A,
            0x02, 0x58, 0xCD, 0x2E, 0x3C, 0x05]),
     bytes([0xFF] * 14)),
    ("egghunter", "egghunter page-align prefix (or dx, 0x0fff)",
     bytes([0x66, 0x81, 0xCA, 0xFF, 0x0F]),
     bytes([0xFF] * 5)),
    ("egghunter", "SEH chain setup (push dword ptr fs:[0])",
     bytes([0x64, 0xFF, 0x35, 0, 0, 0, 0]),
     bytes([0xFF] * 7)),
    ("egghunter", "SEH chain setup (mov fs:[0], reg)",
     bytes([0x64, 0x89, 0x05, 0, 0, 0, 0]),
     bytes([0xFF, 0xFF, 0xC7, 0xFF, 0xFF, 0xFF, 0xFF])),
    ("egghunter", "SEH chain read (mov eax, fs:[0])",
     bytes([0x64, 0xA1, 0, 0, 0, 0]),
     bytes([0xFF] * 6)),
]

# Multi-byte NOP equivalents, longest first so a sled is consumed in
# the largest pieces available.
_NOP_SEQUENCES = [
    bytes([0x0F, 0x1F, 0x84, 0x00, 0, 0, 0, 0]),  # nop [eax+eax+0]
    bytes([0x0F, 0x1F, 0x44, 0x00, 0x00]),        # nop [eax+eax]
    bytes([0x0F, 0x1F, 0x40, 0x00]),              # nop [eax]
    bytes([0x0F, 0x1F, 0x00]),                    # nop [eax]
    bytes([0x66, 0x90]),                          # xchg ax, ax
    bytes([0x87, 0xC0]),                          # xchg eax, eax
    bytes([0x89, 0xC0]),                          # mov eax, eax
    bytes([0x8B, 0xC0]),                          # mov eax, eax
    bytes([0x90]),                                # nop
]
# xchg/mov reg,reg for any register: 87 C0+r*9, 89 C0+r*9, 8B C0+r*9.
_NOP_REG_REG = {base + reg * 9 for base in (0x87C0, 0x89C0, 0x8BC0)
                for reg in range(8)}


def _context(data, offset, length, radius=8):
    start = max(0, offset - radius)
    end = min(len(data), offset + length + radius)
    return start, " ".join("%02x" % byte for byte in data[start:end])


def _finding(data, category, name, offset, length):
    context_offset, context = _context(data, offset, length)
    return {
        "category": category,
        "pattern": name,
        "offset": offset,
        "length": length,
        "bytes": " ".join("%02x" % byte
                           for byte in data[offset:offset + length]),
        "context_offset": context_offset,
        "context": context,
    }


def _find_masked(data, pattern, mask):
    hits = []
    width = len(pattern)
    for offset in range(len(data) - width + 1):
        if all(data[offset + i] & mask[i] == pattern[i] & mask[i]
               for i in range(width)):
            hits.append(offset)
    return hits


def _find_jmp_call_pop(data):
    """EB xx ... pop reg ... E8 <back to the pop>.

    The short jump lands on the call; the call pushes the address
    of the pop (its own target), which the pop then recovers.
    """
    hits = []
    for offset in range(len(data) - 6):
        if data[offset] != 0xEB:
            continue
        call_at = offset + 2 + data[offset + 1]
        if call_at + 5 > len(data) or data[call_at] != 0xE8:
            continue
        displacement = int.from_bytes(
            data[call_at + 1:call_at + 5], "little", signed=True)
        target = call_at + 5 + displacement
        if offset + 2 <= target < call_at \
                and 0x58 <= data[target] <= 0x5F:
            hits.append((offset, call_at + 5 - offset))
    return hits


def _find_fpu_getpc(data):
    """fnstenv/fldenv memory forms (D9 /6 and D9 /4, mod != 11)."""
    hits = []
    for offset in range(len(data) - 1):
        if data[offset] != 0xD9:
            continue
        modrm = data[offset + 1]
        if modrm & 0xC0 == 0xC0:
            continue  # register form, stores nothing to memory
        reg = modrm & 0x38
        if reg == 0x30:
            name = "fnstenv (FPU GetPC candidate)"
        elif reg == 0x20:
            name = "fldenv (FPU GetPC candidate)"
        else:
            continue
        # Length is not decoded fully; report the two opcode bytes
        # and let the context show the addressing bytes after them.
        hits.append((offset, name))
    return hits


def _nop_instruction_length(data, offset):
    for sequence in _NOP_SEQUENCES:
        if data.startswith(sequence, offset):
            return len(sequence)
    if offset + 2 <= len(data) and \
            (data[offset] << 8 | data[offset + 1]) in _NOP_REG_REG:
        return 2
    if 0x40 <= data[offset] <= 0x4F:
        # inc/dec reg: a one-byte NOP substitute on 32-bit x86
        # (on x86-64 these are REX prefixes, hence heuristic).
        return 1
    return 0


def _find_nop_sleds(data, min_length):
    hits = []
    offset = 0
    while offset < len(data):
        length = _nop_instruction_length(data, offset)
        if not length:
            offset += 1
            continue
        start = offset
        while offset < len(data):
            step = _nop_instruction_length(data, offset)
            if not step:
                break
            offset += step
        if offset - start >= min_length:
            pure = set(data[start:offset]) == {0x90}
            name = ("NOP sled (0x90 run)" if pure
                    else "NOP sled (multi-byte NOP equivalents)")
            hits.append((start, offset - start, name))
    return hits


def scan_shellcode(data, min_nop_length=DEFAULT_MIN_NOP_LENGTH):
    """Scan *data* for shellcode patterns; return a findings dict."""
    if min_nop_length < 4:
        raise ValueError("min_nop_length must be at least 4")
    findings = []
    covered = []  # (start, end) of specific hits, to drop weaker dupes
    for category, name, pattern, mask in _PATTERNS:
        for offset in _find_masked(data, pattern, mask):
            findings.append(_finding(data, category, name,
                                     offset, len(pattern)))
            covered.append((offset, offset + len(pattern)))
    for offset, length in _find_jmp_call_pop(data):
        findings.append(_finding(data, "getpc", "jmp/call/pop",
                                 offset, length))
        covered.append((offset, offset + length))
    for offset, name in _find_fpu_getpc(data):
        # The specific fnstenv [esp-12]/pop pattern already covers
        # the classic form; do not report it twice.
        if any(start <= offset < end for start, end in covered):
            continue
        findings.append(_finding(data, "getpc", name, offset, 2))
    for offset, length, name in _find_nop_sleds(data, min_nop_length):
        findings.append(_finding(data, "nop_sled", name,
                                 offset, length))
    # The egghunter prefix is a prefix of the full core signature;
    # keep only the stronger (longer) report at a given offset.
    strongest = {}
    for finding in findings:
        key = (finding["offset"], finding["category"])
        if key not in strongest \
                or finding["length"] > strongest[key]["length"]:
            strongest[key] = finding
    findings = sorted(strongest.values(),
                      key=lambda item: (item["offset"], item["category"],
                                        item["pattern"]))
    counts = {}
    for finding in findings:
        counts[finding["category"]] = counts.get(
            finding["category"], 0) + 1
    return {
        "size": len(data),
        "min_nop_length": min_nop_length,
        "count": len(findings),
        "counts": counts,
        "findings": findings,
        "note": "heuristic pattern matches only; compilers and data "
                "can produce these bytes, and shellcode can avoid "
                "them - confirm in a disassembler",
    }

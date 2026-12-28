"""Parse a Windows PE (Portable Executable) header, read-only.

Extracts the facts triage actually needs: machine type, link
timestamp, characteristics, the section table with per-section
entropy (a high-entropy section is the classic packed-binary
indicator), and the names of imported DLLs from the import directory.
Parsing is defensive: malformed or truncated structures degrade to
partial results with a note instead of crashing. Nothing is executed.
"""

import datetime
import struct

from .entropy import shannon_entropy

_MACHINES = {
    0x014C: "Intel 386 (x86)",
    0x8664: "AMD64 (x86-64)",
    0x01C0: "ARM",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
    0x0200: "Intel Itanium",
    0x0166: "MIPS",
    0x01F0: "PowerPC",
    0x5032: "RISC-V 32",
    0x5064: "RISC-V 64",
    0x0000: "unknown",
}

_CHARACTERISTICS = [
    (0x0001, "RELOCS_STRIPPED"),
    (0x0002, "EXECUTABLE_IMAGE"),
    (0x0004, "LINE_NUMS_STRIPPED"),
    (0x0008, "LOCAL_SYMS_STRIPPED"),
    (0x0010, "AGGRESSIVE_WS_TRIM"),
    (0x0020, "LARGE_ADDRESS_AWARE"),
    (0x0080, "BYTES_REVERSED_LO"),
    (0x0100, "32BIT_MACHINE"),
    (0x0200, "DEBUG_STRIPPED"),
    (0x0400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x0800, "NET_RUN_FROM_SWAP"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"),
    (0x8000, "BYTES_REVERSED_HI"),
]

_SECTION_CHARACTERISTICS = [
    (0x00000020, "CODE"),
    (0x00000040, "INITIALIZED_DATA"),
    (0x00000080, "UNINITIALIZED_DATA"),
    (0x02000000, "DISCARDABLE"),
    (0x10000000, "SHARED"),
    (0x20000000, "EXECUTE"),
    (0x40000000, "READ"),
    (0x80000000, "WRITE"),
]

_SUBSYSTEMS = {
    1: "native", 2: "Windows GUI", 3: "Windows console",
    5: "OS/2 console", 7: "POSIX console", 9: "Windows CE GUI",
    10: "EFI application", 14: "Xbox", 16: "Windows boot application",
}

_OPTIONAL_MAGICS = {0x10B: "PE32", 0x20B: "PE32+", 0x107: "ROM image"}


def _flag_names(value, table):
    return [name for bit, name in table if value & bit]


def _read_cstring(data, offset, limit=256):
    if offset is None or offset < 0 or offset >= len(data):
        return None
    end = data.find(b"\x00", offset, offset + limit)
    if end == -1:
        end = min(len(data), offset + limit)
    try:
        return data[offset:end].decode("ascii")
    except UnicodeDecodeError:
        return data[offset:end].decode("ascii", "replace")


def _rva_to_offset(rva, sections):
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            return section["raw_offset"] + (rva - start)
    # RVA inside the headers maps to itself.
    return rva


def _parse_imports(data, import_rva, sections):
    """Walk the import directory; return (dll_names, note_or_None)."""
    if not import_rva:
        return [], "no import directory (packed, or imports resolved " \
                   "at runtime)"
    offset = _rva_to_offset(import_rva, sections)
    names = []
    # Each descriptor is 20 bytes; the table ends with an all-zero one.
    for index in range(1024):
        entry = offset + index * 20
        if entry + 20 > len(data):
            return names, "import table runs past end of file"
        fields = struct.unpack_from("<IIIII", data, entry)
        if fields == (0, 0, 0, 0, 0):
            break
        name = _read_cstring(data, _rva_to_offset(fields[3], sections))
        if name:
            names.append(name)
    else:
        return names, "import table did not terminate within 1024 entries"
    return names, None


def parse_pe(data):
    """Parse PE headers from *data* and return a dict of findings.

    Raises ValueError with a one-line message if the data is not a PE
    or is too truncated to hold the basic headers.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE file: missing MZ DOS header")
    (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
    if pe_offset + 24 > len(data) \
            or data[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        raise ValueError("not a PE file: no PE signature at the offset "
                         "the DOS header points to")
    coff = pe_offset + 4
    (machine, num_sections, timestamp, _symtab, _num_symbols,
     optional_size, characteristics) = struct.unpack_from(
        "<HHIIIHH", data, coff)
    optional = coff + 20
    if optional + optional_size > len(data):
        raise ValueError("truncated PE: optional header runs past "
                         "end of file")

    result = {
        "format": "PE",
        "machine": _MACHINES.get(machine, "unknown (0x%04x)" % machine),
        "machine_code": "0x%04x" % machine,
        "num_sections": num_sections,
        "timestamp": timestamp,
        "timestamp_iso": None,
        "characteristics": _flag_names(characteristics,
                                       _CHARACTERISTICS),
        "characteristics_code": "0x%04x" % characteristics,
        "is_dll": bool(characteristics & 0x2000),
        "entry_point_rva": None,
        "image_base": None,
        "subsystem": None,
        "sections": [],
        "imports": [],
        "notes": [],
    }
    if timestamp:
        try:
            moment = datetime.datetime.fromtimestamp(
                timestamp, datetime.timezone.utc)
            result["timestamp_iso"] = moment.strftime(
                "%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            result["notes"].append("link timestamp is out of range")
    else:
        result["notes"].append("link timestamp is zero (often zeroed "
                               "deliberately, or a reproducible build)")

    import_rva = 0
    if optional_size >= 2:
        (magic,) = struct.unpack_from("<H", data, optional)
        result["format"] = _OPTIONAL_MAGICS.get(
            magic, "PE (unknown optional-header magic 0x%x)" % magic)
        is64 = magic == 0x20B
        # Fields shared by PE32 and PE32+ at fixed offsets.
        if optional_size >= 20:
            (entry,) = struct.unpack_from("<I", data, optional + 16)
            result["entry_point_rva"] = "0x%x" % entry
        if is64 and optional_size >= 32:
            (image_base,) = struct.unpack_from("<Q", data, optional + 24)
            result["image_base"] = "0x%x" % image_base
        elif not is64 and optional_size >= 32:
            (image_base,) = struct.unpack_from("<I", data, optional + 28)
            result["image_base"] = "0x%x" % image_base
        subsystem_offset = optional + 68
        if optional_size >= 70:
            (subsystem,) = struct.unpack_from("<H", data,
                                              subsystem_offset)
            result["subsystem"] = _SUBSYSTEMS.get(
                subsystem, "unknown (%d)" % subsystem)
        # Data directories: import table is directory index 1.
        dirs_offset = optional + (112 if is64 else 96)
        num_dirs_offset = optional + (108 if is64 else 92)
        if optional + optional_size >= num_dirs_offset + 4:
            (num_dirs,) = struct.unpack_from("<I", data, num_dirs_offset)
            import_entry = dirs_offset + 8
            if num_dirs > 1 and import_entry + 8 <= optional + optional_size:
                (import_rva, _import_size) = struct.unpack_from(
                    "<II", data, import_entry)

    section_table = optional + optional_size
    for index in range(num_sections):
        entry = section_table + index * 40
        if entry + 40 > len(data):
            result["notes"].append(
                "section table truncated at section %d of %d"
                % (index, num_sections))
            break
        raw_name = data[entry:entry + 8].split(b"\x00")[0]
        name = raw_name.decode("ascii", "replace")
        (virtual_size, virtual_address, raw_size,
         raw_offset) = struct.unpack_from("<IIII", data, entry + 8)
        (section_chars,) = struct.unpack_from("<I", data, entry + 36)
        raw = data[raw_offset:raw_offset + raw_size] if raw_size else b""
        result["sections"].append({
            "name": name,
            "virtual_address": virtual_address,
            "virtual_size": virtual_size,
            "raw_offset": raw_offset,
            "raw_size": raw_size,
            "entropy": round(shannon_entropy(raw), 4),
            "characteristics": _flag_names(section_chars,
                                           _SECTION_CHARACTERISTICS),
        })

    imports, note = _parse_imports(data, import_rva, result["sections"])
    result["imports"] = imports
    if note:
        result["notes"].append(note)
    return result

"""Parse a Windows PE (Portable Executable) header, read-only.

Extracts the facts triage actually needs: machine type, link
timestamp, characteristics, the section table with per-section
entropy (a high-entropy section is the classic packed-binary
indicator), imported DLLs and functions with an imphash-style import
hash, the resource directory, and any overlay data appended past
the last section. Parsing is defensive: malformed or truncated
structures degrade to partial results with a note instead of
crashing. Nothing is executed.
"""

import datetime
import hashlib
import struct

from .entropy import shannon_entropy
from .magic import identify as _identify_magic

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


_RESOURCE_TYPES = {
    1: "RT_CURSOR", 2: "RT_BITMAP", 3: "RT_ICON", 4: "RT_MENU",
    5: "RT_DIALOG", 6: "RT_STRING", 7: "RT_FONTDIR", 8: "RT_FONT",
    9: "RT_ACCELERATOR", 10: "RT_RCDATA", 11: "RT_MESSAGETABLE",
    12: "RT_GROUP_CURSOR", 14: "RT_GROUP_ICON", 16: "RT_VERSION",
    17: "RT_DLGINCLUDE", 19: "RT_PLUGPLAY", 20: "RT_VXD",
    21: "RT_ANICURSOR", 22: "RT_ANIICON", 23: "RT_HTML",
    24: "RT_MANIFEST",
}


def _parse_import_functions(data, lookup_rva, sections, is64):
    """Walk one import lookup table; return (functions, note_or_None).

    Each entry is a thunk: the high bit set means an ordinal import
    (low 16 bits), otherwise the value is the RVA of a hint/name
    entry (a u16 hint followed by a NUL-terminated ASCII name).
    """
    functions = []
    if not lookup_rva:
        return functions, None
    offset = _rva_to_offset(lookup_rva, sections)
    width = 8 if is64 else 4
    ordinal_flag = 1 << (63 if is64 else 31)
    fmt = "<Q" if is64 else "<I"
    for index in range(4096):
        entry = offset + index * width
        if entry + width > len(data):
            return functions, "import lookup table runs past end of file"
        (thunk,) = struct.unpack_from(fmt, data, entry)
        if thunk == 0:
            return functions, None
        if thunk & ordinal_flag:
            functions.append({"name": None,
                              "ordinal": thunk & 0xFFFF,
                              "hint": None})
        else:
            name_offset = _rva_to_offset(thunk & 0x7FFFFFFF, sections)
            hint = None
            if 0 <= name_offset <= len(data) - 2:
                (hint,) = struct.unpack_from("<H", data, name_offset)
            name = _read_cstring(data, name_offset + 2)
            functions.append({"name": name, "ordinal": None,
                              "hint": hint})
    return functions, "import lookup table did not terminate " \
                      "within 4096 entries"


def _parse_imports(data, import_rva, sections, is64=False):
    """Walk the import directory.

    Returns (dll_names, details, notes) where details holds one
    {"dll", "functions"} dict per descriptor, in table order.
    """
    if not import_rva:
        return [], [], ["no import directory (packed, or imports "
                        "resolved at runtime)"]
    offset = _rva_to_offset(import_rva, sections)
    names, details, notes = [], [], []
    # Each descriptor is 20 bytes; the table ends with an all-zero one.
    for index in range(1024):
        entry = offset + index * 20
        if entry + 20 > len(data):
            notes.append("import table runs past end of file")
            break
        original_first_thunk, _stamp, _forwarder, name_rva, \
            first_thunk = struct.unpack_from("<IIIII", data, entry)
        if (original_first_thunk, _stamp, _forwarder, name_rva,
                first_thunk) == (0, 0, 0, 0, 0):
            break
        name = _read_cstring(data, _rva_to_offset(name_rva, sections))
        if not name:
            continue
        names.append(name)
        # OriginalFirstThunk is the lookup table; some linkers leave
        # it zero, in which case FirstThunk holds the same RVAs
        # (until the loader overwrites them, which a file on disk
        # has not had happen to it).
        functions, note = _parse_import_functions(
            data, original_first_thunk or first_thunk, sections, is64)
        if note and note not in notes:
            notes.append(note)
        details.append({"dll": name, "functions": functions})
    else:
        notes.append("import table did not terminate within "
                     "1024 entries")
    if names and not any(detail["functions"] for detail in details):
        notes.append("no imported functions could be enumerated "
                     "(lookup tables empty or malformed)")
    return names, details, notes


def compute_imphash(details):
    """Imphash-style MD5 of the imported function list, or None.

    Normalisation, following the imphash convention: DLL names are
    lowercased, any path is stripped, and a trailing .dll/.ocx/.sys
    extension is removed; function names are lowercased; ordinal
    imports become ``ord<N>``. Entries are ``dll.function`` joined
    with commas in import-table order, hashed with MD5. Returns
    None when no functions were enumerated, rather than hashing an
    empty list into a value every import-less file would share.

    This is imphash-style, not a guarantee of byte-identical output
    to pefile for edge cases: delay-load and bound imports are not
    walked, and unusual DLL extensions are kept.
    """
    parts = []
    for detail in details:
        dll = detail["dll"].lower().replace("\\", "/").split("/")[-1]
        if "." in dll:
            stem, extension = dll.rsplit(".", 1)
            if extension in ("dll", "ocx", "sys"):
                dll = stem
        for function in detail["functions"]:
            if function["ordinal"] is not None:
                name = "ord%d" % function["ordinal"]
            elif function["name"]:
                name = function["name"].lower()
            else:
                continue
            parts.append("%s.%s" % (dll, name))
    if not parts:
        return None
    return hashlib.md5(",".join(parts).encode("ascii", "replace")
                       ).hexdigest()


def _resource_name(data, base_offset, name_field):
    """Resolve a resource entry name/id field to (id_or_None, label)."""
    if not name_field & 0x80000000:
        return name_field, None
    offset = base_offset + (name_field & 0x7FFFFFFF)
    if offset + 2 > len(data):
        return None, "(truncated name)"
    (length,) = struct.unpack_from("<H", data, offset)
    raw = data[offset + 2:offset + 2 + length * 2]
    return None, raw.decode("utf-16le", "replace")


def _parse_resources(data, resource_rva, sections):
    """Enumerate resource leaves; return (resources, notes).

    The directory is a three-level tree (type, id/name, language)
    whose leaves point at data entries. The walk is generic over
    depth, capped, and cycle-guarded, so malformed trees degrade to
    a note instead of looping.
    """
    if not resource_rva:
        return [], []
    base_offset = _rva_to_offset(resource_rva, sections)
    resources, notes = [], []
    visited = set()

    def walk(dir_offset, path, depth):
        if len(resources) >= 1024:
            if "resource list truncated at 1024 entries" not in notes:
                notes.append("resource list truncated at 1024 entries")
            return
        if dir_offset in visited or depth > 4:
            notes.append("resource directory loops or nests too deep")
            return
        visited.add(dir_offset)
        if dir_offset + 16 > len(data):
            notes.append("resource directory runs past end of file")
            return
        (_chars, _stamp, _major, _minor, named,
         ids) = struct.unpack_from("<IIHHHH", data, dir_offset)
        for index in range(named + ids):
            entry = dir_offset + 16 + index * 8
            if entry + 8 > len(data):
                notes.append("resource entries run past end of file")
                return
            name_field, target = struct.unpack_from("<II", data, entry)
            ident, label = _resource_name(data, base_offset, name_field)
            component = label if label is not None else ident
            if target & 0x80000000:
                walk(base_offset + (target & 0x7FFFFFFF),
                     path + [component], depth + 1)
            else:
                data_entry = base_offset + target
                if data_entry + 16 > len(data):
                    notes.append("resource data entry runs past "
                                 "end of file")
                    continue
                data_rva, size, codepage, _reserved = \
                    struct.unpack_from("<IIII", data, data_entry)
                start = _rva_to_offset(data_rva, sections)
                payload = data[start:start + size] \
                    if 0 <= start < len(data) else b""
                full_path = path + [component]
                type_id = full_path[0] if isinstance(
                    full_path[0], int) else None
                resources.append({
                    "type": _RESOURCE_TYPES.get(type_id, full_path[0]),
                    "type_id": type_id,
                    "id": full_path[1] if len(full_path) > 1 else None,
                    "language": full_path[2]
                    if len(full_path) > 2 else None,
                    "data_rva": data_rva,
                    "size": size,
                    "codepage": codepage,
                    "entropy": round(shannon_entropy(payload), 4),
                })

    walk(base_offset, [], 0)
    # De-duplicate notes while keeping order.
    notes = list(dict.fromkeys(notes))
    return resources, notes


def _parse_overlay(data, sections, certificate=None):
    """Data past the last section's raw bytes, or None.

    Overlay data is not mapped by the loader, so appended payloads,
    archives and installers' embedded files show up here. The
    Authenticode certificate table also lives in this region; when
    present it is reported in the note instead of being mistaken
    for a payload.
    """
    ends = [section["raw_offset"] + section["raw_size"]
            for section in sections if section["raw_size"]]
    if not ends:
        return None, []
    offset = max(ends)
    if offset >= len(data):
        return None, []
    overlay = data[offset:]
    identified = _identify_magic(overlay)
    magic = identified["type"] \
        if identified["type"] not in ("unknown", "empty") else None
    notes = []
    if certificate:
        cert_offset, cert_size = certificate
        if cert_offset == offset and cert_size >= len(overlay):
            notes.append("overlay is the Authenticode certificate "
                         "table (%d bytes)" % cert_size)
        elif cert_size:
            notes.append("file carries an Authenticode certificate "
                         "table at offset 0x%x (%d bytes), inside "
                         "the overlay region"
                         % (cert_offset, cert_size))
    return {
        "offset": offset,
        "size": len(overlay),
        "entropy": round(shannon_entropy(overlay), 4),
        "magic": magic,
        "description": identified["description"] if magic else None,
    }, notes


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
        "import_details": [],
        "imphash": None,
        "resources": [],
        "overlay": None,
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

    import_rva = resource_rva = 0
    certificate = None
    is64 = False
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
        # Data directories: import table is index 1, resources
        # index 2, the certificate table index 4 (whose "RVA" field
        # is really a file offset).
        dirs_offset = optional + (112 if is64 else 96)
        num_dirs_offset = optional + (108 if is64 else 92)
        if optional + optional_size >= num_dirs_offset + 4:
            (num_dirs,) = struct.unpack_from("<I", data, num_dirs_offset)

            def directory(index):
                entry = dirs_offset + index * 8
                if num_dirs > index \
                        and entry + 8 <= optional + optional_size:
                    return struct.unpack_from("<II", data, entry)
                return 0, 0

            import_rva, _import_size = directory(1)
            resource_rva, _resource_size = directory(2)
            cert_offset, cert_size = directory(4)
            if cert_offset and cert_size:
                certificate = (cert_offset, cert_size)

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

    imports, details, notes = _parse_imports(
        data, import_rva, result["sections"], is64)
    result["imports"] = imports
    result["import_details"] = details
    result["imphash"] = compute_imphash(details)
    result["notes"].extend(notes)
    resources, notes = _parse_resources(
        data, resource_rva, result["sections"])
    result["resources"] = resources
    result["notes"].extend(notes)
    overlay, notes = _parse_overlay(
        data, result["sections"], certificate)
    result["overlay"] = overlay
    result["notes"].extend(notes)
    return result

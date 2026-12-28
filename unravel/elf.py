"""Parse an ELF (Executable and Linkable Format) header, read-only.

Covers 32- and 64-bit, little- and big-endian files: class, type,
machine, entry point, the program header summary (segments the loader
maps) and the section header summary with names resolved through the
section-name string table. Malformed tables degrade to partial
results with a note. Nothing is executed.
"""

import struct
from collections import Counter

_TYPES = {
    0: "none", 1: "relocatable (object file)",
    2: "executable", 3: "shared object / PIE executable",
    4: "core dump",
}

_MACHINES = {
    0: "none", 2: "SPARC", 3: "Intel 386 (x86)", 8: "MIPS",
    20: "PowerPC", 21: "PowerPC64", 40: "ARM", 50: "IA-64",
    62: "AMD64 (x86-64)", 75: "VAX", 88: "Renesas H8/300",
    164: "Qualcomm Hexagon", 165: "Xtensa", 183: "ARM64 (AArch64)",
    188: "Tilera TILEPro", 191: "ARC", 195: "ARCv2",
    243: "RISC-V", 247: "BPF", 252: "CSKY",
}

_OSABIS = {
    0: "System V", 1: "HP-UX", 2: "NetBSD", 3: "Linux",
    6: "Solaris", 7: "AIX", 8: "IRIX", 9: "FreeBSD", 10: "Tru64",
    12: "OpenBSD", 64: "ARM EABI", 97: "ARM", 255: "standalone",
}

_SEGMENT_TYPES = {
    0: "PT_NULL", 1: "PT_LOAD", 2: "PT_DYNAMIC", 3: "PT_INTERP",
    4: "PT_NOTE", 5: "PT_SHLIB", 6: "PT_PHDR", 7: "PT_TLS",
    0x6474E550: "PT_GNU_EH_FRAME", 0x6474E551: "PT_GNU_STACK",
    0x6474E552: "PT_GNU_RELRO", 0x6474E553: "PT_GNU_PROPERTY",
}

_SECTION_TYPES = {
    0: "SHT_NULL", 1: "SHT_PROGBITS", 2: "SHT_SYMTAB",
    3: "SHT_STRTAB", 4: "SHT_RELA", 5: "SHT_HASH",
    6: "SHT_DYNAMIC", 7: "SHT_NOTE", 8: "SHT_NOBITS",
    9: "SHT_REL", 10: "SHT_SHLIB", 11: "SHT_DYNSYM",
    14: "SHT_INIT_ARRAY", 15: "SHT_FINI_ARRAY",
    0x6FFFFFF6: "SHT_GNU_HASH", 0x6FFFFFFD: "SHT_GNU_VERDEF",
    0x6FFFFFFE: "SHT_GNU_VERNEED", 0x6FFFFFFF: "SHT_GNU_VERSYM",
}

_SECTION_FLAGS = [
    (0x1, "WRITE"), (0x2, "ALLOC"), (0x4, "EXECINSTR"),
    (0x10, "MERGE"), (0x20, "STRINGS"), (0x40, "INFO_LINK"),
    (0x80, "LINK_ORDER"), (0x200, "GROUP"), (0x400, "TLS"),
]

_SEGMENT_FLAGS = [(0x4, "R"), (0x2, "W"), (0x1, "X")]


def _flag_names(value, table):
    return [name for bit, name in table if value & bit]


def parse_elf(data):
    """Parse ELF headers from *data* and return a dict of findings.

    Raises ValueError with a one-line message if the data is not ELF
    or is too truncated to hold the ELF header itself.
    """
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValueError("not an ELF file: missing ELF magic")
    elf_class = data[4]
    encoding = data[5]
    if elf_class not in (1, 2):
        raise ValueError("not a valid ELF file: unknown class %d"
                         % elf_class)
    if encoding not in (1, 2):
        raise ValueError("not a valid ELF file: unknown data encoding %d"
                         % encoding)
    is64 = elf_class == 2
    endian = "<" if encoding == 1 else ">"
    header_size = 64 if is64 else 52
    if len(data) < header_size:
        raise ValueError("truncated ELF: header needs %d bytes, "
                         "file has %d" % (header_size, len(data)))

    if is64:
        (elf_type, machine, _version, entry, phoff, shoff, flags,
         _ehsize, phentsize, phnum, shentsize, shnum,
         shstrndx) = struct.unpack_from(endian + "HHIQQQIHHHHHH",
                                        data, 16)
    else:
        (elf_type, machine, _version, entry, phoff, shoff, flags,
         _ehsize, phentsize, phnum, shentsize, shnum,
         shstrndx) = struct.unpack_from(endian + "HHIIIIIHHHHHH",
                                        data, 16)

    result = {
        "format": "ELF%d" % (64 if is64 else 32),
        "class": 64 if is64 else 32,
        "endianness": "little" if encoding == 1 else "big",
        "osabi": _OSABIS.get(data[7], "unknown (%d)" % data[7]),
        "type": _TYPES.get(elf_type, "unknown (%d)" % elf_type),
        "type_code": elf_type,
        "machine": _MACHINES.get(machine, "unknown (%d)" % machine),
        "machine_code": machine,
        "entry_point": "0x%x" % entry,
        "flags": "0x%x" % flags,
        "program_header_count": phnum,
        "section_header_count": shnum,
        "segments": [],
        "segment_summary": {},
        "sections": [],
        "notes": [],
    }
    if phnum == 0xFFFF or shnum == 0 and shoff:
        result["notes"].append(
            "extended header numbering in use; counts shown are the "
            "raw header values")

    # Program headers (segments).
    expected_phentsize = 56 if is64 else 32
    if phoff and phnum and phnum != 0xFFFF:
        if phentsize < expected_phentsize:
            result["notes"].append(
                "program header entry size %d is smaller than "
                "expected; segments skipped" % phentsize)
        else:
            for index in range(phnum):
                entry_offset = phoff + index * phentsize
                if entry_offset + expected_phentsize > len(data):
                    result["notes"].append(
                        "program header table truncated at entry %d "
                        "of %d" % (index, phnum))
                    break
                if is64:
                    (p_type, p_flags, p_offset, p_vaddr, _paddr,
                     p_filesz, p_memsz,
                     _align) = struct.unpack_from(
                        endian + "IIQQQQQQ", data, entry_offset)
                else:
                    (p_type, p_offset, p_vaddr, _paddr, p_filesz,
                     p_memsz, p_flags,
                     _align) = struct.unpack_from(
                        endian + "IIIIIIII", data, entry_offset)
                result["segments"].append({
                    "type": _SEGMENT_TYPES.get(
                        p_type, "unknown (0x%x)" % p_type),
                    "type_code": p_type,
                    "offset": p_offset,
                    "virtual_address": "0x%x" % p_vaddr,
                    "file_size": p_filesz,
                    "memory_size": p_memsz,
                    "flags": "".join(_flag_names(p_flags,
                                                 _SEGMENT_FLAGS)),
                })
    result["segment_summary"] = dict(Counter(
        segment["type"] for segment in result["segments"]))

    # Section headers, with names via the shstrtab section.
    expected_shentsize = 64 if is64 else 40
    raw_sections = []
    if shoff and shnum:
        if shentsize < expected_shentsize:
            result["notes"].append(
                "section header entry size %d is smaller than "
                "expected; sections skipped" % shentsize)
        else:
            for index in range(shnum):
                entry_offset = shoff + index * shentsize
                if entry_offset + expected_shentsize > len(data):
                    result["notes"].append(
                        "section header table truncated at entry %d "
                        "of %d" % (index, shnum))
                    break
                if is64:
                    fields = struct.unpack_from(
                        endian + "IIQQQQIIQQ", data, entry_offset)
                else:
                    fields = struct.unpack_from(
                        endian + "IIIIIIIIII", data, entry_offset)
                raw_sections.append(fields)
    shstrtab = b""
    if 0 <= shstrndx < len(raw_sections):
        # sh_offset / sh_size sit at the same field positions in both
        # classes: index 4 and 5 of the unpacked tuple.
        str_offset, str_size = raw_sections[shstrndx][4], \
            raw_sections[shstrndx][5]
        shstrtab = data[str_offset:str_offset + str_size]

    def section_name(name_offset):
        if not shstrtab or name_offset >= len(shstrtab):
            return ""
        end = shstrtab.find(b"\x00", name_offset)
        if end == -1:
            end = len(shstrtab)
        return shstrtab[name_offset:end].decode("ascii", "replace")

    for fields in raw_sections:
        (name_offset, sh_type, sh_flags, sh_addr, sh_offset,
         sh_size) = fields[:6]
        result["sections"].append({
            "name": section_name(name_offset),
            "type": _SECTION_TYPES.get(sh_type,
                                       "unknown (0x%x)" % sh_type),
            "type_code": sh_type,
            "address": "0x%x" % sh_addr,
            "offset": sh_offset,
            "size": sh_size,
            "flags": _flag_names(sh_flags, _SECTION_FLAGS),
        })
    return result

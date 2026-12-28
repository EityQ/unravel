"""Identify a file type from its magic bytes (leading signature).

The extension of a sample means nothing; the first bytes usually tell
the truth. This covers the formats that come up in triage: Windows PE
and ELF executables, Mach-O, archives, documents, images, scripts by
shebang, and a plain-text / unknown fallback. It reads a signature,
it does not parse the file - see pe.py and elf.py for that.
"""

import struct

# (signature, type name, description). Checked in order; more specific
# signatures come before ones they could be confused with.
_SIGNATURES = [
    (b"\x7fELF", "ELF", "ELF executable or shared object (Linux/Unix)"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit",
     "Mach-O 32-bit executable (big-endian header)"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit",
     "Mach-O 32-bit executable (little-endian header)"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit",
     "Mach-O 64-bit executable (big-endian header)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit",
     "Mach-O 64-bit executable (little-endian header)"),
    (b"\xca\xfe\xba\xbf", "Mach-O fat 64-bit",
     "Mach-O universal (fat) binary, 64-bit variant"),
    (b"\xca\xfe\xba\xbe", "Mach-O fat / Java class",
     "Mach-O universal (fat) binary, or a Java .class file - "
     "the two share this signature"),
    (b"PK\x03\x04", "ZIP",
     "ZIP archive (also the container for JAR, APK and Office "
     "documents such as .docx/.xlsx)"),
    (b"PK\x05\x06", "ZIP (empty)", "ZIP archive with no entries"),
    (b"PK\x07\x08", "ZIP (spanned)", "Spanned/split ZIP archive"),
    (b"%PDF-", "PDF", "PDF document"),
    (b"\x89PNG\r\n\x1a\n", "PNG", "PNG image"),
    (b"\xff\xd8\xff", "JPEG", "JPEG image"),
    (b"GIF87a", "GIF", "GIF image (87a)"),
    (b"GIF89a", "GIF", "GIF image (89a)"),
    (b"BM", "BMP", "BMP image (or a short file starting with 'BM')"),
    (b"\x1f\x8b", "gzip", "gzip-compressed data"),
    (b"BZh", "bzip2", "bzip2-compressed data"),
    (b"\xfd7zXZ\x00", "xz", "xz-compressed data"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR", "RAR archive"),
    (b"\x28\xb5\x2f\xfd", "zstd", "Zstandard-compressed data"),
    (b"SQLite format 3\x00", "SQLite", "SQLite database"),
    (b"\x00asm", "WebAssembly", "WebAssembly module"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE / Compound File",
     "OLE Compound File (legacy Office .doc/.xls, MSI installers)"),
    (b"!<arch>\n", "ar archive",
     "Unix ar archive (static libraries, .deb packages)"),
    (b"ID3", "MP3", "MP3 audio with ID3 tags"),
    (b"RIFF", "RIFF", "RIFF container (WAV audio or AVI video)"),
    (b"\x4d\x5a", None, None),  # MZ handled specially below
]

_SHEBANG_INTERPRETERS = (
    ("python", "Python script"),
    ("perl", "Perl script"),
    ("ruby", "Ruby script"),
    ("node", "Node.js script"),
    ("php", "PHP script"),
    ("bash", "Bash shell script"),
    ("sh", "POSIX shell script"),
    ("zsh", "Zsh shell script"),
    ("powershell", "PowerShell script"),
    ("pwsh", "PowerShell script"),
)


def _identify_pe(data):
    """MZ files: a real PE, or just a DOS executable/stub."""
    if len(data) >= 0x40:
        (pe_offset,) = struct.unpack_from("<I", data, 0x3C)
        if 0 <= pe_offset <= len(data) - 4 \
                and data[pe_offset:pe_offset + 4] == b"PE\x00\x00":
            return ("PE", "Windows PE executable or DLL "
                          "(MZ header with a PE signature)")
    return ("DOS executable",
            "MZ header but no PE signature - a DOS executable, or a "
            "truncated/relocated PE")


def _identify_shebang(data):
    first_line = data.split(b"\n", 1)[0][:128].decode("ascii", "replace")
    interpreter = first_line[2:].strip()
    for needle, name in _SHEBANG_INTERPRETERS:
        if needle in interpreter:
            return (name, "Script with shebang: %s" % first_line.strip())
    return ("Script", "Script with shebang: %s" % first_line.strip())


def identify(data):
    """Identify *data* from its leading bytes.

    Returns a dict with ``type`` and ``description``. Unknown binary
    data and plain text get honest fallback answers rather than a
    guess dressed up as a match.
    """
    if not data:
        return {"type": "empty", "description": "Empty file (0 bytes)"}
    if data.startswith(b"#!"):
        type_name, description = _identify_shebang(data)
        return {"type": type_name, "description": description}
    for signature, type_name, description in _SIGNATURES:
        if data.startswith(signature):
            if type_name is None:  # MZ
                type_name, description = _identify_pe(data)
            return {"type": type_name, "description": description}
    if len(data) > 262 and data[257:262] == b"ustar":
        return {"type": "tar", "description": "tar archive (ustar)"}
    sample = data[:4096]
    printable = sum(1 for byte in sample
                    if 0x20 <= byte < 0x7F or byte in (0x09, 0x0A, 0x0D))
    if printable / len(sample) >= 0.95:
        return {"type": "plain text",
                "description": "No known signature; content looks like "
                               "plain text"}
    return {"type": "unknown",
            "description": "No known signature; binary data"}

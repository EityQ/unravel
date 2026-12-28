"""PE and ELF header parsing against fixtures crafted byte by byte."""

import hashlib
import struct
import unittest

from unravel import elf, pe


def build_pe():
    """A minimal but structurally honest PE32+ with two sections and
    an import directory naming KERNEL32.dll and USER32.dll."""
    data = bytearray(1024)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 64)          # e_lfanew
    data[64:68] = b"PE\x00\x00"
    # COFF header: AMD64, 2 sections, fixed timestamp, 240-byte
    # optional header, EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE.
    struct.pack_into("<HHIIIHH", data, 68,
                     0x8664, 2, 1700000000, 0, 0, 240, 0x0022)
    optional = 88
    struct.pack_into("<H", data, optional, 0x20B)   # PE32+ magic
    struct.pack_into("<I", data, optional + 16, 0x1000)       # entry RVA
    struct.pack_into("<Q", data, optional + 24, 0x140000000)  # image base
    struct.pack_into("<H", data, optional + 68, 3)  # console subsystem
    struct.pack_into("<I", data, optional + 108, 16)          # num dirs
    # Import directory (index 1) lives at the start of .rdata.
    struct.pack_into("<II", data, optional + 112 + 8, 0x2000, 60)
    sections = optional + 240
    data[sections:sections + 5] = b".text"
    struct.pack_into("<IIII", data, sections + 8,
                     0x100, 0x1000, 256, 512)
    struct.pack_into("<I", data, sections + 36, 0x60000020)
    data[sections + 40:sections + 46] = b".rdata"
    struct.pack_into("<IIII", data, sections + 48,
                     0x100, 0x2000, 256, 768)
    struct.pack_into("<I", data, sections + 76, 0x40000040)
    # .text raw bytes: mostly NOPs, low entropy.
    data[512:768] = b"\x90" * 256
    # .rdata: two import descriptors, a null descriptor, then names.
    rdata = 768
    struct.pack_into("<IIIII", data, rdata, 0, 0, 0, 0x2000 + 60, 0)
    struct.pack_into("<IIIII", data, rdata + 20, 0, 0, 0, 0x2000 + 73, 0)
    data[rdata + 60:rdata + 73] = b"KERNEL32.dll\x00"
    data[rdata + 73:rdata + 84] = b"USER32.dll\x00"
    return bytes(data)


def build_pe_detailed():
    """build_pe() extended: import lookup tables with named and
    ordinal imports, a resource directory, and a ZIP overlay.

    .rdata grows to 512 raw bytes (file offsets 768-1279); the
    overlay is appended after it.
    """
    data = bytearray(build_pe())
    data.extend(b"\x00" * 256)
    sections = 88 + 240
    # .rdata raw size 256 -> 512 (section header field at +48+8).
    struct.pack_into("<I", data, sections + 56, 512)
    # .text payload with known entropy for the resource data check.
    data[512:768] = bytes(range(256))
    rdata = 768

    def rva(offset_in_rdata):
        return 0x2000 + offset_in_rdata

    # Hint/name entries: u16 hint + NUL-terminated name.
    names = {}
    cursor = 160
    for function in ("CreateFileA", "CloseHandle", "MessageBoxA"):
        struct.pack_into("<H", data, rdata + cursor, 7)
        encoded = function.encode() + b"\x00"
        data[rdata + cursor + 2:rdata + cursor + 2 + len(encoded)] \
            = encoded
        names[function] = rva(cursor)
        cursor += 2 + len(encoded)
    # Lookup tables (8-byte thunks, PE32+): KERNEL32 imports two
    # named functions and ordinal 42; USER32 imports one name.
    kernel_thunks = 84
    struct.pack_into("<QQQQ", data, rdata + kernel_thunks,
                     names["CreateFileA"], names["CloseHandle"],
                     (1 << 63) | 42, 0)
    user_thunks = kernel_thunks + 32
    struct.pack_into("<QQ", data, rdata + user_thunks,
                     names["MessageBoxA"], 0)
    struct.pack_into("<IIIII", data, rdata,
                     rva(kernel_thunks), 0, 0, rva(60), rva(kernel_thunks))
    struct.pack_into("<IIIII", data, rdata + 20,
                     rva(user_thunks), 0, 0, rva(73), rva(user_thunks))
    # Resource directory at .rdata+220: type RT_RCDATA (10), id 1,
    # language 0x0409, data = first 16 bytes of .text.
    resource = 220
    optional = 88
    struct.pack_into("<II", data, optional + 112 + 16,
                     rva(resource), 88)
    base = rdata + resource
    # Root: one id entry -> subdirectory at +24.
    struct.pack_into("<IIHHHH", data, base, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", data, base + 16, 10, 0x80000000 | 24)
    # Level 2: id 1 -> subdirectory at +48.
    struct.pack_into("<IIHHHH", data, base + 24, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", data, base + 40, 1, 0x80000000 | 48)
    # Level 3: language 0x0409 -> data entry at +72.
    struct.pack_into("<IIHHHH", data, base + 48, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", data, base + 64, 0x0409, 72)
    struct.pack_into("<IIII", data, base + 72, 0x1000, 16, 0, 0)
    # Overlay: a ZIP signature plus padding, past the last section.
    overlay = b"PK\x03\x04" + b"\x00" * 60
    return bytes(data) + overlay


def build_elf64():
    """A minimal ELF64 little-endian executable: one PT_LOAD segment,
    .text and .shstrtab sections."""
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    text_offset, shstrtab_offset, shoff = 120, 136, 160
    total = shoff + 3 * 64
    data = bytearray(total)
    data[0:4] = b"\x7fELF"
    data[4] = 2   # 64-bit
    data[5] = 1   # little-endian
    data[6] = 1   # version
    data[7] = 3   # Linux
    struct.pack_into("<HHIQQQIHHHHHH", data, 16,
                     2, 62, 1, 0x401000, 64, shoff, 0,
                     64, 56, 1, 64, 3, 2)
    # Program header: PT_LOAD, R+X, covering the whole file.
    struct.pack_into("<IIQQQQQQ", data, 64,
                     1, 5, 0, 0x400000, 0x400000, total, total, 0x1000)
    data[text_offset:text_offset + 16] = b"\x90" * 16
    data[shstrtab_offset:shstrtab_offset + len(shstrtab)] = shstrtab
    # Section 1: .text; section 2: .shstrtab. Section 0 stays null.
    struct.pack_into("<IIQQQQIIQQ", data, shoff + 64,
                     1, 1, 0x6, 0x401000, text_offset, 16, 0, 0, 16, 0)
    struct.pack_into("<IIQQQQIIQQ", data, shoff + 128,
                     7, 3, 0, 0, shstrtab_offset, len(shstrtab),
                     0, 0, 1, 0)
    return bytes(data)


class TestPE(unittest.TestCase):
    def setUp(self):
        self.result = pe.parse_pe(build_pe())

    def test_header_fields(self):
        self.assertEqual(self.result["format"], "PE32+")
        self.assertEqual(self.result["machine"], "AMD64 (x86-64)")
        self.assertEqual(self.result["num_sections"], 2)
        self.assertEqual(self.result["timestamp"], 1700000000)
        self.assertIn("2023-11-14", self.result["timestamp_iso"])
        self.assertFalse(self.result["is_dll"])
        self.assertEqual(self.result["entry_point_rva"], "0x1000")
        self.assertEqual(self.result["image_base"], "0x140000000")
        self.assertEqual(self.result["subsystem"], "Windows console")

    def test_characteristics_named(self):
        self.assertIn("EXECUTABLE_IMAGE",
                      self.result["characteristics"])
        self.assertIn("LARGE_ADDRESS_AWARE",
                      self.result["characteristics"])

    def test_sections_with_entropy(self):
        text, rdata = self.result["sections"]
        self.assertEqual(text["name"], ".text")
        self.assertEqual(text["virtual_address"], 0x1000)
        self.assertEqual(text["raw_size"], 256)
        self.assertEqual(text["entropy"], 0.0)  # all NOPs
        self.assertIn("EXECUTE", text["characteristics"])
        self.assertEqual(rdata["name"], ".rdata")
        self.assertIn("READ", rdata["characteristics"])
        self.assertNotIn("WRITE", rdata["characteristics"])

    def test_imported_dlls(self):
        self.assertEqual(self.result["imports"],
                         ["KERNEL32.dll", "USER32.dll"])

    def test_no_overlay_resources_or_imphash_in_plain_fixture(self):
        self.assertIsNone(self.result["overlay"])
        self.assertEqual(self.result["resources"], [])
        self.assertIsNone(self.result["imphash"])
        self.assertEqual(
            [detail["functions"]
             for detail in self.result["import_details"]], [[], []])

    def test_imported_functions_and_ordinals(self):
        result = pe.parse_pe(build_pe_detailed())
        kernel, user = result["import_details"]
        self.assertEqual(kernel["dll"], "KERNEL32.dll")
        self.assertEqual(
            [(f["name"], f["ordinal"]) for f in kernel["functions"]],
            [("CreateFileA", None), ("CloseHandle", None),
             (None, 42)])
        self.assertEqual(kernel["functions"][0]["hint"], 7)
        self.assertEqual([f["name"] for f in user["functions"]],
                         ["MessageBoxA"])

    def test_imphash_normalisation(self):
        result = pe.parse_pe(build_pe_detailed())
        expected = hashlib.md5(
            b"kernel32.createfilea,kernel32.closehandle,"
            b"kernel32.ord42,user32.messageboxa").hexdigest()
        self.assertEqual(result["imphash"], expected)
        # Extension stripping and case folding, directly.
        details = [{"dll": r"C:\Windows\WS2_32.DLL", "functions": [
            {"name": "WSAStartup", "ordinal": None, "hint": None},
            {"name": None, "ordinal": 3, "hint": None}]}]
        self.assertEqual(
            pe.compute_imphash(details),
            hashlib.md5(b"ws2_32.wsastartup,ws2_32.ord3").hexdigest())
        self.assertIsNone(pe.compute_imphash([]))

    def test_resources_enumerated(self):
        result = pe.parse_pe(build_pe_detailed())
        self.assertEqual(len(result["resources"]), 1)
        resource = result["resources"][0]
        self.assertEqual(resource["type"], "RT_RCDATA")
        self.assertEqual(resource["type_id"], 10)
        self.assertEqual(resource["id"], 1)
        self.assertEqual(resource["language"], 0x0409)
        self.assertEqual(resource["data_rva"], 0x1000)
        self.assertEqual(resource["size"], 16)
        self.assertEqual(resource["entropy"], 4.0)  # bytes 0..15

    def test_overlay_detected_with_magic(self):
        result = pe.parse_pe(build_pe_detailed())
        overlay = result["overlay"]
        self.assertEqual(overlay["offset"], 1280)
        self.assertEqual(overlay["size"], 64)
        self.assertEqual(overlay["magic"], "ZIP")
        self.assertGreater(overlay["entropy"], 0.0)

    def test_malformed_resource_tree_degrades_to_note(self):
        data = bytearray(build_pe_detailed())
        # Point the root resource entry back at the root: a loop.
        base = 768 + 220
        struct.pack_into("<I", data, base + 20, 0x80000000)
        result = pe.parse_pe(bytes(data))
        self.assertEqual(result["resources"], [])
        self.assertTrue(any("resource" in note
                            for note in result["notes"]))

    def test_non_pe_is_clean_error(self):
        with self.assertRaisesRegex(ValueError, "not a PE"):
            pe.parse_pe(b"hello world, definitely not a PE file....")
        with self.assertRaisesRegex(ValueError, "not a PE"):
            pe.parse_pe(b"MZ" + b"\x00" * 100)

    def test_truncated_pe_is_clean_error(self):
        with self.assertRaisesRegex(ValueError, "truncated"):
            pe.parse_pe(build_pe()[:100])


class TestELF(unittest.TestCase):
    def setUp(self):
        self.result = elf.parse_elf(build_elf64())

    def test_header_fields(self):
        self.assertEqual(self.result["format"], "ELF64")
        self.assertEqual(self.result["endianness"], "little")
        self.assertEqual(self.result["type"], "executable")
        self.assertEqual(self.result["machine"], "AMD64 (x86-64)")
        self.assertEqual(self.result["osabi"], "Linux")
        self.assertEqual(self.result["entry_point"], "0x401000")

    def test_segments(self):
        self.assertEqual(self.result["program_header_count"], 1)
        self.assertEqual(self.result["segment_summary"], {"PT_LOAD": 1})
        segment = self.result["segments"][0]
        self.assertEqual(segment["flags"], "RX")
        self.assertEqual(segment["virtual_address"], "0x400000")

    def test_sections_with_names(self):
        names = [section["name"] for section in self.result["sections"]]
        self.assertEqual(names, ["", ".text", ".shstrtab"])
        text = self.result["sections"][1]
        self.assertEqual(text["type"], "SHT_PROGBITS")
        self.assertEqual(text["size"], 16)
        self.assertIn("EXECINSTR", text["flags"])

    def test_32bit_big_endian(self):
        data = bytearray(52)
        data[0:4] = b"\x7fELF"
        data[4] = 1   # 32-bit
        data[5] = 2   # big-endian
        struct.pack_into(">HHIIIIIHHHHHH", data, 16,
                         3, 40, 1, 0x8000, 0, 0, 0,
                         52, 32, 0, 40, 0, 0)
        result = elf.parse_elf(bytes(data))
        self.assertEqual(result["format"], "ELF32")
        self.assertEqual(result["endianness"], "big")
        self.assertEqual(result["machine"], "ARM")
        self.assertEqual(result["entry_point"], "0x8000")
        self.assertIn("shared object", result["type"])

    def test_non_elf_is_clean_error(self):
        with self.assertRaisesRegex(ValueError, "not an ELF"):
            elf.parse_elf(b"MZ" + b"\x00" * 100)
        with self.assertRaisesRegex(ValueError, "not an ELF"):
            elf.parse_elf(b"")

    def test_truncated_elf_is_clean_error(self):
        with self.assertRaisesRegex(ValueError, "truncated"):
            elf.parse_elf(b"\x7fELF\x02\x01\x01" + b"\x00" * 20)


if __name__ == "__main__":
    unittest.main()

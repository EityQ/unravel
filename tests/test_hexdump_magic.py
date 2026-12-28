"""Hexdump formatting and magic-byte identification."""

import struct
import unittest

from unravel import hexdump, magic


class TestHexdump(unittest.TestCase):
    def test_basic_line_format(self):
        lines = hexdump.hexdump_lines(b"Hello, world!\x00\x01\x02")
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("00000000  48 65 6c 6c"))
        self.assertIn("|Hello, world!...|", lines[0])

    def test_halfway_gap_and_alignment(self):
        lines = hexdump.hexdump_lines(bytes(range(32)))
        self.assertEqual(len(lines), 2)
        self.assertIn("07  08", lines[0])  # wider gap after 8 bytes
        self.assertTrue(lines[1].startswith("00000010  "))
        # Both rows' ASCII columns start at the same position.
        self.assertEqual(lines[0].index("|"), lines[1].index("|"))

    def test_short_last_line_padded(self):
        lines = hexdump.hexdump_lines(b"A" * 20)
        self.assertEqual(lines[0].index("|"), lines[1].index("|"))
        self.assertIn("|AAAA|", lines[1])

    def test_offset_and_length(self):
        data = bytes(range(256))
        lines = hexdump.hexdump_lines(data, offset=0x10, length=16)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("00000010  10 11"))
        self.assertIn("1f", lines[0])

    def test_offset_past_end_is_empty(self):
        self.assertEqual(hexdump.hexdump_lines(b"abc", offset=10), [])
        self.assertEqual(hexdump.hexdump(b""), "")

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            hexdump.hexdump_lines(b"abc", offset=-1)
        with self.assertRaises(ValueError):
            hexdump.hexdump_lines(b"abc", length=-5)


def minimal_pe_bytes():
    data = bytearray(0x80)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x40)
    data[0x40:0x44] = b"PE\x00\x00"
    return bytes(data)


class TestMagic(unittest.TestCase):
    def test_executables(self):
        self.assertEqual(magic.identify(minimal_pe_bytes())["type"], "PE")
        self.assertEqual(magic.identify(b"MZ" + b"\x00" * 100)["type"],
                         "DOS executable")
        self.assertEqual(magic.identify(b"\x7fELF\x02\x01\x01")["type"],
                         "ELF")

    def test_mach_o_variants(self):
        self.assertEqual(
            magic.identify(b"\xcf\xfa\xed\xfe" + b"\x00" * 28)["type"],
            "Mach-O 64-bit")
        self.assertEqual(
            magic.identify(b"\xce\xfa\xed\xfe" + b"\x00" * 24)["type"],
            "Mach-O 32-bit")
        fat = magic.identify(b"\xca\xfe\xba\xbe" + b"\x00" * 24)
        self.assertIn("fat", fat["type"])

    def test_archives_and_documents(self):
        zip_result = magic.identify(b"PK\x03\x04" + b"\x00" * 26)
        self.assertEqual(zip_result["type"], "ZIP")
        self.assertIn("APK", zip_result["description"])
        self.assertEqual(magic.identify(b"%PDF-1.7\n")["type"], "PDF")
        self.assertEqual(
            magic.identify(b"\x1f\x8b\x08\x00" + b"\x00" * 10)["type"],
            "gzip")
        tar = bytearray(512)
        tar[257:262] = b"ustar"
        self.assertEqual(magic.identify(bytes(tar))["type"], "tar")

    def test_images(self):
        self.assertEqual(
            magic.identify(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8)["type"],
            "PNG")
        self.assertEqual(
            magic.identify(b"\xff\xd8\xff\xe0" + b"\x00" * 8)["type"],
            "JPEG")
        self.assertEqual(magic.identify(b"GIF89a")["type"], "GIF")

    def test_scripts_by_shebang(self):
        self.assertEqual(
            magic.identify(b"#!/usr/bin/env python3\nprint(1)\n")["type"],
            "Python script")
        self.assertEqual(
            magic.identify(b"#!/bin/bash\necho hi\n")["type"],
            "Bash shell script")
        self.assertEqual(
            magic.identify(b"#!/usr/bin/env node\n")["type"],
            "Node.js script")

    def test_fallbacks(self):
        self.assertEqual(magic.identify(b"")["type"], "empty")
        self.assertEqual(
            magic.identify(b"just some plain text\n")["type"],
            "plain text")
        self.assertEqual(
            magic.identify(bytes(range(256)))["type"], "unknown")


if __name__ == "__main__":
    unittest.main()

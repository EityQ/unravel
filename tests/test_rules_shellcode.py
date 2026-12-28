"""YARA-lite rules and shellcode pattern scanning on crafted bytes."""

import unittest

from unravel import rules, shellcode

SAMPLE = (b"MZ\x00\x90" + b"\x00" * 12
          + b"http://198.51.100.23/payload.bin\x00"
          + "CurrentVersion\\Run".encode("utf-16le") + b"\x00\x00")


class TestRules(unittest.TestCase):
    def test_ascii_wide_hex_and_condition(self):
        result = rules.scan(
            """
            rule downloader {
              strings:
                $url = "payload.bin" ascii
                $run = "CurrentVersion\\\\Run" wide
                $mz  = { 4D 5A ?? 90 }
              condition:
                $mz and ($url or $run)
            }
            """, SAMPLE)
        self.assertEqual(result["matched_rules"], ["downloader"])
        strings = {entry["id"]: entry
                   for entry in result["rules"][0]["strings"]}
        self.assertEqual(strings["$mz"]["offsets"], [0])
        self.assertEqual(strings["$url"]["offsets"],
                         [SAMPLE.index(b"payload.bin")])
        self.assertEqual(
            strings["$run"]["offsets"],
            [SAMPLE.index("CurrentVersion".encode("utf-16le"))])
        self.assertEqual(strings["$run"]["matches"][0]["encoding"],
                         "wide")

    def test_any_all_not_and_parentheses(self):
        text = """
            rule any_rule {
              strings:
                $a = "MZ"
                $b = "not present"
              condition:
                any of them
            }
            rule all_rule {
              strings:
                $a = "MZ"
                $b = "not present"
              condition:
                all of them
            }
            rule negated {
              strings:
                $a = "MZ"
                $b = "not present"
              condition:
                $a and not $b
            }
            rule subset {
              strings:
                $a = "MZ"
                $b = "not present"
                $c = "also absent"
              condition:
                any of ($b, $c)
            }
        """
        result = rules.scan(text, SAMPLE)
        self.assertEqual(result["count"], 4)
        self.assertEqual(result["matched_rules"],
                         ["any_rule", "negated"])

    def test_ascii_and_wide_together_and_nocase(self):
        data = b"PAYLOAD" + "payload".encode("utf-16le")
        result = rules.scan(
            'rule r { strings: $a = "Payload" ascii wide nocase '
            'condition: $a }', data)
        entry = result["rules"][0]["strings"][0]
        self.assertTrue(result["rules"][0]["matched"])
        self.assertEqual(entry["offsets"], [0, 7])
        self.assertEqual([m["encoding"] for m in entry["matches"]],
                         ["ascii", "wide"])

    def test_hex_nibble_wildcards_and_overlap(self):
        result = rules.scan(
            "rule r { strings: $a = { 4? ?A } $b = { AA AA } "
            "condition: $a and $b }",
            bytes([0x4D, 0x5A, 0xAA, 0xAA, 0xAA]))
        strings = result["rules"][0]["strings"]
        self.assertEqual(strings[0]["offsets"], [0])
        self.assertEqual(strings[1]["offsets"], [2, 3])  # overlapping

    def test_comments_and_escapes(self):
        result = rules.scan(
            '// leading comment\n'
            'rule r { /* inline */ strings: $a = "a\\x00b\\n" '
            'condition: $a }',
            b"xxa\x00b\nyy")
        self.assertEqual(result["matched_rules"], ["r"])
        self.assertEqual(
            result["rules"][0]["strings"][0]["offsets"], [2])

    def test_no_match_reports_offsets_as_empty(self):
        result = rules.scan(
            'rule r { strings: $a = "absent" condition: $a }', SAMPLE)
        self.assertEqual(result["matched_count"], 0)
        entry = result["rules"][0]["strings"][0]
        self.assertFalse(entry["matched"])
        self.assertEqual(entry["offsets"], [])

    def test_parse_errors_carry_line_numbers(self):
        cases = [
            ('rule r {\n strings:\n $a = "unterminated\n}',
             "line 3"),
            ('rule r { strings: $a = "x" condition: $missing }',
             "undefined string"),
            ('rule r { strings: $a = "x" $a = "y" condition: $a }',
             "duplicate string identifier"),
            ('rule r { strings: $a = { 4D ZZ } condition: $a }',
             "hex byte"),
            ('rule r { strings: $a = "x" }',
             "condition"),
            ('rule r { strings: condition: any of them }',
             "defines no strings"),
            ('', "no rules"),
            ('rule r { strings: $a = "x" bogus condition: $a }',
             "condition"),
            ('rule r { strings: $a = "" condition: $a }',
             "empty string"),
        ]
        for text, fragment in cases:
            with self.assertRaisesRegex(ValueError, fragment):
                rules.parse_rules(text)

    def test_duplicate_rule_names_rejected(self):
        text = ('rule r { strings: $a = "x" condition: $a }'
                'rule r { strings: $a = "y" condition: $a }')
        with self.assertRaisesRegex(ValueError, "duplicate rule"):
            rules.parse_rules(text)


class TestShellcode(unittest.TestCase):
    def test_getpc_patterns(self):
        blob = (b"\x00" * 4
                + b"\xe8\x00\x00\x00\x00\x5e"          # call/pop at 4
                + b"\xeb\x03\x58\x90\x90\xe8\xf8\xff\xff\xff"
                + b"\xd9\xee\xd9\x74\x24\xf4\x5b")     # fnstenv/pop
        result = shellcode.scan_shellcode(blob)
        patterns = [(f["offset"], f["pattern"])
                    for f in result["findings"]
                    if f["category"] == "getpc"]
        self.assertEqual([offset for offset, _ in patterns],
                         [4, 10, 22])
        self.assertIn("call/pop", patterns[0][1])
        self.assertIn("jmp/call/pop", patterns[1][1])
        self.assertIn("fnstenv", patterns[2][1])
        # The specific fnstenv form is not double-reported.
        self.assertEqual(result["counts"]["getpc"], 3)

    def test_generic_fnstenv_and_fldenv(self):
        blob = b"\xd9\x30" + b"\x00" * 6 + b"\xd9\x20"
        result = shellcode.scan_shellcode(blob)
        names = [f["pattern"] for f in result["findings"]]
        self.assertTrue(any("fnstenv" in name for name in names))
        self.assertTrue(any("fldenv" in name for name in names))

    def test_egghunter_signatures(self):
        core = bytes.fromhex("6681caff0f42526a0258cd2e3c05")
        seh = (b"\x64\xff\x35\x00\x00\x00\x00"
               b"\x64\x89\x25\x00\x00\x00\x00"
               b"\x64\xa1\x00\x00\x00\x00")
        result = shellcode.scan_shellcode(core + seh)
        egg = [f for f in result["findings"]
               if f["category"] == "egghunter"]
        self.assertEqual(len(egg), 4)
        self.assertIn("NtAccessCheck", egg[0]["pattern"])
        self.assertEqual(egg[0]["offset"], 0)
        self.assertEqual(egg[0]["length"], len(core))
        self.assertTrue(all("SEH" in f["pattern"] for f in egg[1:]))
        # Prefix signature alone still reports, at its own offset.
        prefix = shellcode.scan_shellcode(
            b"\x00\x00" + bytes.fromhex("6681caff0f") + b"\x00")
        self.assertEqual(prefix["count"], 1)
        self.assertIn("prefix", prefix["findings"][0]["pattern"])

    def test_nop_sleds_and_min_length(self):
        blob = b"\x90" * 20 + b"\xcc" + b"\x66\x90" * 10 \
            + b"\xcc" + b"\x90" * 8
        result = shellcode.scan_shellcode(blob)
        sleds = [f for f in result["findings"]
                 if f["category"] == "nop_sled"]
        self.assertEqual([(f["offset"], f["length"]) for f in sleds],
                         [(0, 20), (21, 20)])
        self.assertIn("0x90", sleds[0]["pattern"])
        self.assertIn("multi-byte", sleds[1]["pattern"])
        lowered = shellcode.scan_shellcode(blob, min_nop_length=8)
        self.assertEqual(lowered["counts"]["nop_sled"], 3)
        with self.assertRaisesRegex(ValueError, "at least 4"):
            shellcode.scan_shellcode(blob, min_nop_length=2)

    def test_context_bytes_reported(self):
        blob = b"\x01\x02\x03" + b"\xe8\x00\x00\x00\x00\x58" + b"\x04"
        finding = shellcode.scan_shellcode(blob)["findings"][0]
        self.assertEqual(finding["offset"], 3)
        self.assertEqual(finding["bytes"], "e8 00 00 00 00 58")
        self.assertEqual(finding["context_offset"], 0)
        self.assertIn("01 02 03 e8", finding["context"])

    def test_plain_data_has_no_findings(self):
        result = shellcode.scan_shellcode(
            b"hello world, this is ordinary text with no patterns")
        self.assertEqual(result["count"], 0)
        self.assertIn("heuristic", result["note"])


if __name__ == "__main__":
    unittest.main()

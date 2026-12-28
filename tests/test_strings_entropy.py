"""Strings extraction and entropy measurement."""

import math
import unittest

from unravel import entropy, strings


class TestStrings(unittest.TestCase):
    def test_ascii_strings_with_offsets(self):
        data = b"\x00\x01hello world\x00\xffhttp://example.com\x00"
        found = strings.extract_strings(data, min_length=4,
                                        encoding="ascii")
        self.assertEqual([entry["text"] for entry in found],
                         ["hello world", "http://example.com"])
        self.assertEqual(found[0]["offset"], 2)
        self.assertEqual(found[1]["offset"], 15)
        self.assertEqual(found[0]["encoding"], "ascii")

    def test_utf16le_strings(self):
        data = b"\x00\x00" + "KERNEL32.dll".encode("utf-16le") + b"\x00"
        found = strings.extract_strings(data, min_length=4,
                                        encoding="utf16le")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["text"], "KERNEL32.dll")
        self.assertEqual(found[0]["offset"], 2)
        self.assertEqual(found[0]["length"], 12)

    def test_both_encodings_sorted_by_offset(self):
        data = ("wide string here".encode("utf-16le")
                + b"\x00\x00plain ascii here\x00")
        found = strings.extract_strings(data, min_length=4)
        self.assertEqual([entry["encoding"] for entry in found],
                         ["utf16le", "ascii"])
        self.assertLess(found[0]["offset"], found[1]["offset"])

    def test_min_length_filters_short_runs(self):
        data = b"ab\x00abcd\x00abcdef"
        found = strings.extract_strings(data, min_length=5,
                                        encoding="ascii")
        self.assertEqual([entry["text"] for entry in found], ["abcdef"])

    def test_string_at_end_of_file(self):
        found = strings.extract_strings(b"\x00tail", min_length=4,
                                        encoding="ascii")
        self.assertEqual(found[0]["text"], "tail")

    def test_empty_and_binary_only(self):
        self.assertEqual(strings.extract_strings(b""), [])
        self.assertEqual(strings.extract_strings(bytes(range(32))), [])

    def test_invalid_arguments(self):
        with self.assertRaises(ValueError):
            strings.extract_strings(b"data", min_length=0)
        with self.assertRaises(ValueError):
            strings.extract_strings(b"data", encoding="utf8")


class TestEntropy(unittest.TestCase):
    def test_all_zero_bytes_is_zero(self):
        self.assertEqual(entropy.shannon_entropy(b"\x00" * 4096), 0.0)

    def test_empty_is_zero(self):
        self.assertEqual(entropy.shannon_entropy(b""), 0.0)

    def test_uniform_bytes_is_eight(self):
        data = bytes(range(256)) * 16
        self.assertAlmostEqual(entropy.shannon_entropy(data), 8.0,
                               places=9)

    def test_two_symbols_is_one_bit(self):
        self.assertAlmostEqual(
            entropy.shannon_entropy(b"\x00\xff" * 500), 1.0, places=9)

    def test_english_text_is_low(self):
        text = (b"the quick brown fox jumps over the lazy dog. " * 20)
        value = entropy.shannon_entropy(text)
        self.assertGreater(value, 3.0)
        self.assertLess(value, 5.0)

    def test_analyze_chunks_and_verdict(self):
        data = b"\x00" * 100 + bytes(range(256)) * 4
        result = entropy.analyze(data, chunk_size=100)
        self.assertEqual(result["size"], len(data))
        self.assertEqual(len(result["chunks"]),
                         math.ceil(len(data) / 100))
        self.assertEqual(result["chunks"][0]["entropy"], 0.0)
        self.assertEqual(result["chunks"][0]["offset"], 0)
        self.assertIn("packed_likelihood", result)
        self.assertTrue(result["verdict"])

    def test_verdict_bands(self):
        self.assertEqual(entropy.verdict_for(0.5)[1], "low")
        self.assertEqual(entropy.verdict_for(5.5)[1], "low")
        self.assertEqual(entropy.verdict_for(6.9)[1], "moderate")
        verdict, likelihood = entropy.verdict_for(7.9)
        self.assertEqual(likelihood, "high")
        self.assertIn("packed", verdict)

    def test_invalid_chunk_size(self):
        with self.assertRaises(ValueError):
            entropy.analyze(b"data", chunk_size=0)


if __name__ == "__main__":
    unittest.main()

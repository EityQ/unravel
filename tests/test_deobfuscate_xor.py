"""Layered deobfuscation round-trips and XOR key recovery."""

import base64
import codecs
import unittest

from unravel import deobfuscate, xor

PLAINTEXT = "hello world, this is a test"


def encodings(result):
    return [layer["encoding"] for layer in result["layers"]]


class TestDeobfuscate(unittest.TestCase):
    def test_single_base64(self):
        encoded = base64.b64encode(PLAINTEXT.encode()).decode()
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"], PLAINTEXT)
        self.assertEqual(encodings(result), ["base64"])

    def test_base64_of_hex(self):
        hexed = PLAINTEXT.encode().hex()
        encoded = base64.b64encode(hexed.encode()).decode()
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"], PLAINTEXT)
        self.assertEqual(encodings(result), ["base64", "hex"])
        self.assertEqual(result["depth"], 2)

    def test_base32(self):
        encoded = base64.b32encode(PLAINTEXT.encode()).decode()
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"], PLAINTEXT)
        self.assertEqual(encodings(result), ["base32"])

    def test_hex_alone(self):
        result = deobfuscate.deobfuscate(PLAINTEXT.encode().hex())
        self.assertEqual(result["result"], PLAINTEXT)
        self.assertEqual(encodings(result), ["hex"])

    def test_url_encoding(self):
        result = deobfuscate.deobfuscate(
            "http%3A%2F%2Fexample.com%2Fpayload%20here")
        self.assertEqual(result["result"],
                         "http://example.com/payload here")
        self.assertEqual(encodings(result), ["URL encoding"])

    def test_html_entities(self):
        result = deobfuscate.deobfuscate(
            "&#104;&#101;&#108;&#108;&#111; &amp; welcome")
        self.assertEqual(result["result"], "hello & welcome")
        self.assertEqual(encodings(result), ["HTML entities"])

    def test_rot13_of_english(self):
        encoded = codecs.encode("hello world this is the payload",
                                "rot_13")
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"],
                         "hello world this is the payload")
        self.assertEqual(encodings(result), ["rot13"])

    def test_hex_escapes(self):
        encoded = "".join("\\x%02x" % byte
                          for byte in b"hello world")
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"], "hello world")
        self.assertEqual(encodings(result), ["escape sequences"])

    def test_unicode_escapes(self):
        encoded = "".join("\\u%04x" % ord(char)
                          for char in "hello world")
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"], "hello world")

    def test_from_char_code(self):
        codes = ",".join(str(ord(char)) for char in "hello world")
        result = deobfuscate.deobfuscate(
            "String.fromCharCode(%s)" % codes)
        self.assertEqual(result["result"], "hello world")
        self.assertEqual(encodings(result), ["String.fromCharCode"])

    def test_from_char_code_chain(self):
        result = deobfuscate.deobfuscate(
            "String.fromCharCode(104,101)+String.fromCharCode(108,108,111)")
        self.assertEqual(result["result"], "hello")

    def test_chr_chain(self):
        encoded = "+".join("chr(%d)" % ord(char)
                           for char in "hello world")
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"], "hello world")
        self.assertEqual(encodings(result), ["chr() chain"])

    def test_string_literal(self):
        result = deobfuscate.deobfuscate(r'"\x68\x65\x6c\x6c\x6f"')
        self.assertEqual(result["result"], "hello")
        self.assertEqual(encodings(result), ["string literal"])

    def test_triple_layer(self):
        # base64(hex(rot13(plaintext))) - three layers deep.
        inner = codecs.encode("the payload is here", "rot_13")
        encoded = base64.b64encode(
            inner.encode().hex().encode()).decode()
        result = deobfuscate.deobfuscate(encoded)
        self.assertEqual(result["result"], "the payload is here")
        self.assertEqual(encodings(result), ["base64", "hex", "rot13"])

    def test_plaintext_left_alone(self):
        result = deobfuscate.deobfuscate(PLAINTEXT)
        self.assertEqual(result["result"], PLAINTEXT)
        self.assertEqual(result["layers"], [])

    def test_garbage_not_decoded_into_noise(self):
        # Decodes to binary under base64/hex readings; must be rejected
        # by the mostly-printable rule rather than turned into noise.
        result = deobfuscate.deobfuscate("deadbeefcafe")
        self.assertEqual(result["result"], "deadbeefcafe")
        self.assertEqual(result["layers"], [])

    def test_depth_limit(self):
        encoded = PLAINTEXT
        for _ in range(4):
            encoded = base64.b64encode(encoded.encode()).decode()
        result = deobfuscate.deobfuscate(encoded, max_depth=2)
        self.assertEqual(result["depth"], 2)
        self.assertNotEqual(result["result"], PLAINTEXT)
        full = deobfuscate.deobfuscate(encoded)
        self.assertEqual(full["result"], PLAINTEXT)
        self.assertEqual(full["depth"], 4)

    def test_negative_depth_rejected(self):
        with self.assertRaises(ValueError):
            deobfuscate.deobfuscate("x", max_depth=-1)


class TestXOR(unittest.TestCase):
    def test_known_key_recovered(self):
        plaintext = (b"the quick brown fox jumps over the lazy dog "
                     b"and then runs away into the forest")
        encoded = xor.xor_bytes(plaintext, 0x42)
        candidates = xor.brute_force(encoded, top=5)
        self.assertEqual(candidates[0]["key"], 0x42)
        self.assertEqual(candidates[0]["key_hex"], "0x42")
        self.assertTrue(candidates[0]["preview"].startswith(
            "the quick brown fox"))
        self.assertEqual(candidates[0]["printable_ratio"], 1.0)

    def test_plaintext_key_zero_wins(self):
        candidates = xor.brute_force(
            b"this is plain english text with spaces and common words")
        self.assertEqual(candidates[0]["key"], 0)

    def test_ranked_best_first_and_top_respected(self):
        encoded = xor.xor_bytes(b"attack at dawn, bring the files", 0x13)
        candidates = xor.brute_force(encoded, top=3)
        self.assertEqual(len(candidates), 3)
        scores = [candidate["score"] for candidate in candidates]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_xor_round_trip(self):
        data = bytes(range(256))
        self.assertEqual(xor.xor_bytes(xor.xor_bytes(data, 0xA5), 0xA5),
                         data)

    def test_invalid_inputs(self):
        with self.assertRaises(ValueError):
            xor.brute_force(b"")
        with self.assertRaises(ValueError):
            xor.brute_force(b"data", top=0)
        with self.assertRaises(ValueError):
            xor.xor_bytes(b"data", 256)


if __name__ == "__main__":
    unittest.main()

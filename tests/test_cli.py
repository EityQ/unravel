"""CLI-level tests: help, formatting, --json, exit codes, errors."""

import base64
import contextlib
import io
import json
import os
import tempfile
import unittest

from unravel import cli, xor


def run(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), \
            contextlib.redirect_stderr(stderr):
        code = cli.main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TempFileMixin:
    def make_file(self, data):
        handle, path = tempfile.mkstemp()
        with os.fdopen(handle, "wb") as file:
            file.write(data)
        self.addCleanup(os.unlink, path)
        return path


class TestHelpAndVersion(unittest.TestCase):
    def test_no_args_prints_help_and_exits_zero(self):
        code, out, _err = run([])
        self.assertEqual(code, 0)
        self.assertIn("strings", out)
        self.assertIn("deobfuscate", out)
        self.assertIn("--json", out)
        self.assertIn("never", out)
        self.assertIn("executes them", out)

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                cli.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn("unravel 0.1.0", out.getvalue())

    def test_subcommand_help_has_examples(self):
        for command in ("strings", "entropy", "hexdump", "magic", "pe",
                        "elf", "deobfuscate", "xor"):
            with self.assertRaises(SystemExit) as ctx:
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    cli.main([command, "--help"])
            self.assertEqual(ctx.exception.code, 0)
            self.assertIn("examples:", out.getvalue())
            self.assertIn("--json", out.getvalue())

    def test_unknown_command_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                cli.main(["nope"])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn("unravel: error:", err.getvalue())


class TestFileCommands(TempFileMixin, unittest.TestCase):
    def setUp(self):
        self.path = self.make_file(
            b"\x00\x01hello world\x00" + "wide string".encode("utf-16le")
            + b"\x00")

    def test_strings_output_and_json(self):
        code, out, _err = run(["strings", self.path])
        self.assertEqual(code, 0)
        self.assertIn("hello world", out)
        self.assertIn("wide string", out)
        self.assertIn("0x00000002", out)
        code, out, _err = run(["strings", self.path, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        texts = [entry["text"] for entry in data["strings"]]
        self.assertIn("hello world", texts)
        self.assertEqual(data["count"], len(data["strings"]))

    def test_strings_validation(self):
        code, _out, err = run(["strings", self.path, "--min-length", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--min-length", err)

    def test_entropy_output_and_json(self):
        code, out, _err = run(["entropy", self.path])
        self.assertEqual(code, 0)
        self.assertIn("entropy", out)
        self.assertIn("verdict", out)
        self.assertIn("per-chunk", out)
        code, out, _err = run(["entropy", self.path, "--json"])
        data = json.loads(out)
        self.assertEqual(data["size"], os.path.getsize(self.path))
        self.assertIn("chunks", data)

    def test_hexdump_offset_length_and_json(self):
        code, out, _err = run(
            ["hexdump", self.path, "--offset", "0x2", "--length", "11"])
        self.assertEqual(code, 0)
        self.assertIn("|hello world|", out)
        code, out, _err = run(["hexdump", self.path, "--json"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["lines"])

    def test_hexdump_bad_offset_is_usage_error(self):
        code, _out, err = run(["hexdump", self.path, "--offset", "-4"])
        self.assertEqual(code, 2)
        self.assertIn("--offset", err)

    def test_magic_output_and_json(self):
        code, out, _err = run(["magic", self.path])
        self.assertEqual(code, 0)
        self.assertIn("type", out)
        code, out, _err = run(["magic", self.path, "--json"])
        self.assertIn("type", json.loads(out))

    def test_missing_file_is_friendly_error(self):
        code, _out, err = run(["strings", "/definitely/not/here.bin"])
        self.assertEqual(code, 1)
        self.assertIn("no such file", err)
        self.assertNotIn("Traceback", err)

    def test_pe_on_non_pe_is_clean_error(self):
        code, _out, err = run(["pe", self.path])
        self.assertEqual(code, 1)
        self.assertIn("not a PE", err)
        self.assertNotIn("Traceback", err)

    def test_elf_on_non_elf_is_clean_error(self):
        code, _out, err = run(["elf", self.path])
        self.assertEqual(code, 1)
        self.assertIn("not an ELF", err)
        self.assertNotIn("Traceback", err)


class TestDeobfuscateCommand(TempFileMixin, unittest.TestCase):
    def test_argument_input(self):
        encoded = base64.b64encode(b"hello world").decode()
        code, out, _err = run(["deobfuscate", encoded])
        self.assertEqual(code, 0)
        self.assertIn("layer 1 (base64)", out)
        self.assertIn("hello world", out)

    def test_file_input_and_json(self):
        encoded = base64.b64encode(
            b"hello world".hex().encode()).decode()
        path = self.make_file(encoded.encode())
        code, out, _err = run(["deobfuscate", "--file", path, "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["result"], "hello world")
        self.assertEqual(data["depth"], 2)

    def test_no_input_is_usage_error(self):
        code, _out, err = run(["deobfuscate"])
        self.assertEqual(code, 2)
        self.assertIn("nothing to decode", err)

    def test_text_and_file_together_is_usage_error(self):
        path = self.make_file(b"aGVsbG8=")
        code, _out, err = run(["deobfuscate", "aGVsbG8=", "--file", path])
        self.assertEqual(code, 2)
        self.assertIn("not both", err)

    def test_plaintext_reports_no_layers(self):
        code, out, _err = run(["deobfuscate", "hello world this is plain"])
        self.assertEqual(code, 0)
        self.assertIn("no encoding layers detected", out)


class TestXORCommand(TempFileMixin, unittest.TestCase):
    def test_recovers_key(self):
        plaintext = b"the secret message is hidden in plain sight here"
        path = self.make_file(xor.xor_bytes(plaintext, 0x37))
        code, out, _err = run(["xor", path])
        self.assertEqual(code, 0)
        self.assertIn("0x37", out)
        self.assertIn("the secret message", out)
        code, out, _err = run(["xor", path, "--json", "--top", "3"])
        data = json.loads(out)
        self.assertEqual(data["candidates"][0]["key"], 0x37)
        self.assertEqual(len(data["candidates"]), 3)

    def test_top_validation(self):
        path = self.make_file(b"whatever")
        code, _out, err = run(["xor", path, "--top", "0"])
        self.assertEqual(code, 2)
        self.assertIn("--top", err)


if __name__ == "__main__":
    unittest.main()

"""Command line interface tying the unravel tools together.

Design rules: plain text that reads well in a terminal and pipes
cleanly, aligned labels, no colour codes, and --json on every
subcommand for structured output. User errors get one clear line on
stderr, never a traceback. Files are only read, never executed.
"""

import argparse
import json
import sys

from . import __version__
from . import deobfuscate as deobfuscate_module
from . import elf, entropy, hexdump, magic, pe, rules, shellcode
from . import strings, xor

PROG = "unravel"


class Parser(argparse.ArgumentParser):
    """ArgumentParser with a shorter, friendlier error footer."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "%s: error: %s\nTry '%s --help' for usage.\n"
                  % (self.prog, message, self.prog))


def _fields(pairs):
    """Print (label, value) pairs with aligned labels."""
    width = max(len(label) for label, _ in pairs)
    for label, value in pairs:
        print("%-*s  %s" % (width, label, value))


def _table(headers, rows, right_align=()):
    """Print a simple aligned table. right_align holds column indexes."""
    rows = [[str(cell) for cell in row] for row in rows]
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def render(cells):
        parts = []
        for index, cell in enumerate(cells):
            if index in right_align:
                parts.append(cell.rjust(widths[index]))
            else:
                parts.append(cell.ljust(widths[index]))
        return "  ".join(parts).rstrip()

    print(render(headers))
    print(render(["-" * width for width in widths]))
    for row in rows:
        print(render(row))


def _bullets(items, empty="(none)"):
    if not items:
        print("  " + empty)
    for item in items:
        print("  - " + str(item))


def _emit_json(data):
    print(json.dumps(data, indent=2, default=str))


def _read_bytes(path):
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as handle:
        return handle.read()


def _usage_error(message):
    print("%s: error: %s" % (PROG, message), file=sys.stderr)
    return 2


def _int_with_base(value):
    """argparse type: accept decimal and 0x-prefixed integers."""
    try:
        return int(value, 0)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "expected a number (decimal or 0x...), got: %s" % value)


def _subcommand(sub, name, help_text, description, examples):
    parser = sub.add_parser(
        name, help=help_text, description=description,
        epilog="examples:\n" + "\n".join("  " + line for line in examples),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--json", action="store_true",
                        help="print structured JSON instead of text")
    return parser


def build_parser():
    parser = Parser(
        prog=PROG,
        description="unravel - static analysis and deobfuscation "
                    "toolkit. Reads files, never executes them. "
                    "Stdlib only, works offline.",
        epilog="Run '%s <command> --help' for per-command examples. "
               "Every command accepts --json." % PROG)
    parser.add_argument("--version", action="version",
                        version="%s %s" % (PROG, __version__))
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = _subcommand(
        sub, "strings", "extract printable strings with offsets",
        "Extract printable ASCII and UTF-16LE strings from a file, "
        "with the byte offset of each. Use - to read from stdin.",
        ["unravel strings sample.bin",
         "unravel strings sample.bin --min-length 8",
         "unravel strings sample.bin --encoding utf16le --json"])
    p.add_argument("path", help="file to inspect, or - for stdin")
    p.add_argument("-n", "--min-length", type=int, default=4, metavar="N",
                   help="minimum string length (default: 4)")
    p.add_argument("--encoding", default="both",
                   choices=strings.ENCODINGS,
                   help="ascii, utf16le, or both (default: both)")
    p.add_argument("--limit", type=int, metavar="N",
                   help="show at most N strings")

    p = _subcommand(
        sub, "entropy", "Shannon entropy, overall and per chunk",
        "Measure Shannon entropy (0-8 bits per byte) for the whole "
        "file and per chunk. Very high entropy is the classic "
        "indicator of packing, encryption or compression.",
        ["unravel entropy sample.bin",
         "unravel entropy sample.bin --chunk-size 1024 --json"])
    p.add_argument("path", help="file to inspect, or - for stdin")
    p.add_argument("--chunk-size", type=int,
                   default=entropy.DEFAULT_CHUNK_SIZE, metavar="N",
                   help="chunk size in bytes (default: %d)"
                        % entropy.DEFAULT_CHUNK_SIZE)

    p = _subcommand(
        sub, "hexdump", "classic hex + ASCII dump",
        "Dump bytes as hex with the printable rendering alongside. "
        "--offset and --length accept decimal or 0x values.",
        ["unravel hexdump sample.bin",
         "unravel hexdump sample.bin --offset 0x100 --length 64"])
    p.add_argument("path", help="file to inspect, or - for stdin")
    p.add_argument("--offset", type=_int_with_base, default=0,
                   metavar="N", help="start offset (default: 0)")
    p.add_argument("--length", type=_int_with_base, metavar="N",
                   help="bytes to dump (default: to end of file)")

    p = _subcommand(
        sub, "magic", "identify a file type from its magic bytes",
        "Identify a file from its leading signature, ignoring its "
        "name: PE, ELF, Mach-O, ZIP/JAR/APK containers, PDF, images, "
        "archives, scripts by shebang, and more.",
        ["unravel magic suspicious.jpg", "unravel magic sample --json"])
    p.add_argument("path", help="file to inspect, or - for stdin")

    p = _subcommand(
        sub, "pe", "parse a Windows PE header",
        "Parse PE headers: machine, timestamp, characteristics, "
        "section table with per-section entropy, imported DLLs and "
        "functions with an imphash-style import hash, resources, "
        "and overlay data past the last section. The file is read, "
        "never executed.",
        ["unravel pe sample.exe", "unravel pe sample.dll --json"])
    p.add_argument("path", help="PE file to inspect, or - for stdin")

    p = _subcommand(
        sub, "elf", "parse an ELF header",
        "Parse ELF headers (32/64-bit, either endianness): type, "
        "machine, entry point, program headers and section headers "
        "with names. The file is read, never executed.",
        ["unravel elf ./a.out", "unravel elf libfoo.so --json"])
    p.add_argument("path", help="ELF file to inspect, or - for stdin")

    p = _subcommand(
        sub, "deobfuscate", "peel layered encodings off text",
        "Recursively decode layered obfuscation: base64, base32, "
        "hex, URL-encoding, HTML entities, ROT13, \\xNN and \\uNNNN "
        "escapes, String.fromCharCode(...) and chr(...) chains. A "
        "layer is only accepted if the result is mostly printable. "
        "Give the text as an argument, with --file, or as - for stdin.",
        ['unravel deobfuscate "aGVsbG8gd29ybGQ="',
         "unravel deobfuscate --file payload.txt",
         "unravel deobfuscate - < payload.txt --json"])
    p.add_argument("text", nargs="?",
                   help="text to decode, or - for stdin")
    p.add_argument("--file", metavar="PATH",
                   help="read the text from this file instead")
    p.add_argument("--max-depth", type=int, default=10, metavar="N",
                   help="maximum layers to peel (default: 10)")

    p = _subcommand(
        sub, "xor", "single-byte XOR brute force",
        "Try all 256 single-byte XOR keys against a file and rank "
        "the results by how English-like the decoded bytes look.",
        ["unravel xor blob.bin", "unravel xor blob.bin --top 10 --json"])
    p.add_argument("path", help="file to inspect, or - for stdin")
    p.add_argument("--top", type=int, default=5, metavar="N",
                   help="candidates to show (default: 5)")

    p = _subcommand(
        sub, "rules", "match YARA-lite rules against a file",
        "Match a small documented subset of YARA against a sample: "
        "ascii/wide/nocase text strings, hex strings with ?? "
        "wildcards, and boolean conditions (and/or/not, any/all of "
        "them). Not a full YARA implementation: no regexes or "
        "modules. Exit code is 0 whether or not a rule matches; "
        "check the output or --json.",
        ["unravel rules rules.txt sample.exe",
         "unravel rules rules.txt sample.exe --json"])
    p.add_argument("rule_file", help="file containing YARA-lite rules")
    p.add_argument("path", help="sample file to inspect, or - for stdin")

    p = _subcommand(
        sub, "shellcode", "scan for shellcode byte patterns",
        "Heuristic scan for shellcode patterns: GetPC sequences "
        "(call/pop, jmp/call/pop, fnstenv/fldenv), egghunter "
        "signatures (NtAccessCheck int 2e core, SEH fs:[0] setup), "
        "and long NOP sleds including multi-byte NOP equivalents. "
        "Hits are places to look in a disassembler, not verdicts: "
        "compilers and data can produce these bytes.",
        ["unravel shellcode blob.bin",
         "unravel shellcode blob.bin --min-nop-length 8 --json"])
    p.add_argument("path", help="file to inspect, or - for stdin")
    p.add_argument("--min-nop-length", type=int,
                   default=shellcode.DEFAULT_MIN_NOP_LENGTH, metavar="N",
                   help="minimum NOP sled length in bytes "
                        "(default: %d)"
                        % shellcode.DEFAULT_MIN_NOP_LENGTH)
    return parser


# --- per-command handlers; each returns an exit code -----------------------

def _cmd_strings(args):
    if args.min_length < 1:
        return _usage_error("--min-length must be at least 1")
    if args.limit is not None and args.limit < 1:
        return _usage_error("--limit must be at least 1")
    data = _read_bytes(args.path)
    found = strings.extract_strings(data, args.min_length, args.encoding)
    total = len(found)
    if args.limit is not None:
        found = found[:args.limit]
    if args.json:
        _emit_json({"path": args.path, "size": len(data),
                    "min_length": args.min_length,
                    "encoding": args.encoding, "count": total,
                    "strings": found})
        return 0
    if not found:
        print("no strings of length >= %d found" % args.min_length)
        return 0
    _table(["offset", "encoding", "string"],
           [("0x%08x" % entry["offset"], entry["encoding"],
             entry["text"]) for entry in found])
    if total > len(found):
        print("... %d more (raise --limit to see them)"
              % (total - len(found)))
    return 0


def _cmd_entropy(args):
    if args.chunk_size < 1:
        return _usage_error("--chunk-size must be at least 1")
    data = _read_bytes(args.path)
    result = entropy.analyze(data, args.chunk_size)
    if args.json:
        _emit_json(dict({"path": args.path}, **result))
        return 0
    _fields([
        ("file", args.path),
        ("size", "%d bytes" % result["size"]),
        ("entropy", "%.4f bits/byte" % result["entropy"]),
        ("verdict", result["verdict"]),
        ("packed/encrypted likelihood", result["packed_likelihood"]),
    ])
    if result["chunks"]:
        print("\nper-chunk entropy (chunk size %d):" % args.chunk_size)
        _table(["offset", "size", "entropy"],
               [("0x%08x" % chunk["offset"], chunk["size"],
                 "%.4f" % chunk["entropy"])
                for chunk in result["chunks"]],
               right_align=(1, 2))
    return 0


def _cmd_hexdump(args):
    if args.offset < 0:
        return _usage_error("--offset must not be negative")
    if args.length is not None and args.length < 0:
        return _usage_error("--length must not be negative")
    data = _read_bytes(args.path)
    lines = hexdump.hexdump_lines(data, offset=args.offset,
                                  length=args.length)
    if args.json:
        _emit_json({"path": args.path, "size": len(data),
                    "offset": args.offset, "length": args.length,
                    "lines": lines})
        return 0
    if not lines:
        print("nothing to dump (offset %d is at or past end of file)"
              % args.offset)
        return 0
    for line in lines:
        print(line)
    return 0


def _cmd_magic(args):
    data = _read_bytes(args.path)
    result = magic.identify(data)
    if args.json:
        _emit_json(dict({"path": args.path, "size": len(data)}, **result))
        return 0
    _fields([("file", args.path),
             ("size", "%d bytes" % len(data)),
             ("type", result["type"]),
             ("description", result["description"])])
    return 0


def _cmd_pe(args):
    data = _read_bytes(args.path)
    result = pe.parse_pe(data)
    if args.json:
        _emit_json(dict({"path": args.path, "size": len(data)}, **result))
        return 0
    _fields([
        ("file", args.path),
        ("format", result["format"]),
        ("machine", "%s (%s)" % (result["machine"],
                                 result["machine_code"])),
        ("timestamp", result["timestamp_iso"] or "0 (unset)"),
        ("characteristics", "%s (%s)" % (
            ", ".join(result["characteristics"]) or "(none)",
            result["characteristics_code"])),
        ("entry point RVA", result["entry_point_rva"] or "(unknown)"),
        ("image base", result["image_base"] or "(unknown)"),
        ("subsystem", result["subsystem"] or "(unknown)"),
        ("sections", result["num_sections"]),
        ("imphash", result["imphash"] or "(no imported functions)"),
    ])
    if result["sections"]:
        print("\nsections:")
        _table(
            ["name", "virt addr", "virt size", "raw size", "entropy",
             "flags"],
            [(section["name"], "0x%x" % section["virtual_address"],
              section["virtual_size"], section["raw_size"],
              "%.4f" % section["entropy"],
              ",".join(section["characteristics"]))
             for section in result["sections"]],
            right_align=(2, 3, 4))
    overlay = result["overlay"]
    if overlay:
        print("\noverlay: %d bytes at offset 0x%x, entropy %.4f%s"
              % (overlay["size"], overlay["offset"],
                 overlay["entropy"],
                 ", starts with %s" % overlay["magic"]
                 if overlay["magic"] else ""))
    else:
        print("\noverlay: none")
    if result["resources"]:
        print("\nresources (%d):" % len(result["resources"]))
        _table(
            ["type", "id", "language", "data RVA", "size", "entropy"],
            [(resource["type"], resource["id"],
              "0x%04x" % resource["language"]
              if isinstance(resource["language"], int)
              else resource["language"],
              "0x%x" % resource["data_rva"], resource["size"],
              "%.4f" % resource["entropy"])
             for resource in result["resources"]],
            right_align=(4, 5))
    print("\nimported DLLs (%d):" % len(result["imports"]))
    if not result["import_details"]:
        _bullets(result["imports"])
    for detail in result["import_details"]:
        functions = detail["functions"]
        print("  - %s (%d function%s)"
              % (detail["dll"], len(functions),
                 "" if len(functions) == 1 else "s"))
        for function in functions:
            if function["ordinal"] is not None:
                print("      - ord%d" % function["ordinal"])
            else:
                print("      - %s" % (function["name"] or "(unnamed)"))
    if result["notes"]:
        print("notes:")
        _bullets(result["notes"])
    return 0


def _cmd_elf(args):
    data = _read_bytes(args.path)
    result = elf.parse_elf(data)
    if args.json:
        _emit_json(dict({"path": args.path, "size": len(data)}, **result))
        return 0
    _fields([
        ("file", args.path),
        ("format", "%s, %s-endian" % (result["format"],
                                      result["endianness"])),
        ("type", result["type"]),
        ("machine", result["machine"]),
        ("osabi", result["osabi"]),
        ("entry point", result["entry_point"]),
        ("program headers", result["program_header_count"]),
        ("section headers", result["section_header_count"]),
    ])
    if result["segment_summary"]:
        print("\nsegments:")
        _table(["type", "count"],
               sorted(result["segment_summary"].items()),
               right_align=(1,))
    named = [section for section in result["sections"]
             if section["name"] or section["type"] != "SHT_NULL"]
    if named:
        print("\nsections:")
        _table(
            ["name", "type", "address", "offset", "size", "flags"],
            [(section["name"] or "(unnamed)", section["type"],
              section["address"], section["offset"], section["size"],
              ",".join(section["flags"])) for section in named],
            right_align=(3, 4))
    if result["notes"]:
        print("\nnotes:")
        _bullets(result["notes"])
    return 0


def _cmd_deobfuscate(args):
    if args.max_depth < 0:
        return _usage_error("--max-depth must not be negative")
    if args.file and args.text is not None:
        return _usage_error("give either text or --file, not both")
    if args.file:
        text = _read_bytes(args.file).decode("utf-8", "replace")
    elif args.text == "-":
        text = sys.stdin.read()
    elif args.text is not None:
        text = args.text
    else:
        return _usage_error(
            "nothing to decode: give text, --file PATH, or - for stdin")
    result = deobfuscate_module.deobfuscate(text, args.max_depth)
    if args.json:
        _emit_json(result)
        return 0
    if not result["layers"]:
        print("no encoding layers detected")
        print("result: %s" % result["result"])
        return 0
    for layer in result["layers"]:
        print("layer %d (%s):" % (layer["step"], layer["encoding"]))
        print("  %s" % layer["output"])
    print("\nresult after %d layer(s):" % result["depth"])
    print(result["result"])
    return 0


def _cmd_xor(args):
    if not 1 <= args.top <= 256:
        return _usage_error("--top must be between 1 and 256")
    data = _read_bytes(args.path)
    candidates = xor.brute_force(data, args.top)
    if args.json:
        _emit_json({"path": args.path, "size": len(data),
                    "candidates": candidates})
        return 0
    _fields([("file", args.path), ("size", "%d bytes" % len(data))])
    print("\ntop %d single-byte XOR keys (most English-like first):"
          % len(candidates))
    _table(["key", "score", "printable", "preview"],
           [(candidate["key_hex"], "%.2f" % candidate["score"],
             "%.0f%%" % (candidate["printable_ratio"] * 100),
             candidate["preview"]) for candidate in candidates],
           right_align=(1, 2))
    return 0


def _cmd_rules(args):
    try:
        rule_text = _read_bytes(args.rule_file).decode("utf-8")
    except UnicodeDecodeError:
        print("%s: error: rule file is not valid UTF-8 text: %s"
              % (PROG, args.rule_file), file=sys.stderr)
        return 1
    data = _read_bytes(args.path)
    result = rules.scan(rule_text, data)
    if args.json:
        _emit_json(dict({"path": args.path, "size": len(data),
                         "rule_file": args.rule_file}, **result))
        return 0
    _fields([("file", args.path),
             ("size", "%d bytes" % len(data)),
             ("rule file", args.rule_file),
             ("matched", "%d of %d rule(s)"
              % (result["matched_count"], result["count"]))])
    for rule in result["rules"]:
        print("\nrule %s: %s"
              % (rule["name"], "MATCH" if rule["matched"] else "no match"))
        print("  condition: %s" % rule["condition"])
        _table(
            ["id", "kind", "pattern", "offsets"],
            [(entry["id"], entry["kind"]
              + (",nocase" if entry["nocase"] else ""),
              entry["pattern"],
              ", ".join("0x%x" % offset for offset in entry["offsets"])
              or "(none)")
             for entry in rule["strings"]])
    return 0


def _cmd_shellcode(args):
    if args.min_nop_length < 4:
        return _usage_error("--min-nop-length must be at least 4")
    data = _read_bytes(args.path)
    result = shellcode.scan_shellcode(data, args.min_nop_length)
    if args.json:
        _emit_json(dict({"path": args.path}, **result))
        return 0
    _fields([("file", args.path),
             ("size", "%d bytes" % len(data)),
             ("findings", result["count"])])
    if not result["findings"]:
        print("\nno shellcode patterns found "
              "(heuristic scan; absence proves nothing)")
        return 0
    print()
    for finding in result["findings"]:
        print("0x%08x  %-9s  %s (%d bytes)"
              % (finding["offset"], finding["category"],
                 finding["pattern"], finding["length"]))
        print("  context @0x%x: %s"
              % (finding["context_offset"], finding["context"]))
    print("\nnote: %s" % result["note"])
    return 0


_HANDLERS = {
    "strings": _cmd_strings,
    "entropy": _cmd_entropy,
    "hexdump": _cmd_hexdump,
    "magic": _cmd_magic,
    "pe": _cmd_pe,
    "elf": _cmd_elf,
    "deobfuscate": _cmd_deobfuscate,
    "xor": _cmd_xor,
    "rules": _cmd_rules,
    "shellcode": _cmd_shellcode,
}


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    try:
        return _HANDLERS[args.command](args)
    except FileNotFoundError as exc:
        print("%s: error: no such file: %s" % (PROG, exc.filename),
              file=sys.stderr)
        return 1
    except IsADirectoryError as exc:
        print("%s: error: %s is a directory" % (PROG, exc.filename),
              file=sys.stderr)
        return 1
    except PermissionError as exc:
        print("%s: error: permission denied: %s" % (PROG, exc.filename),
              file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 1
    except (ValueError, OSError) as exc:
        print("%s: error: %s" % (PROG, exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

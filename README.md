<div align="center">

# unravel

**Static analysis and deobfuscation for the terminal. No dependencies, works offline, never executes the files it inspects.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-82%2F82%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

The first-pass triage tools I reach for when a suspicious file or an
obfuscated string lands in front of me, in one place. Pure Python
standard library, nothing to install. One clean terminal interface:
aligned plain-text output by default, `--json` on every command when
you want to pipe it somewhere.

Unravel is static analysis only. It reads bytes and parses headers;
it never executes, loads or emulates the file under inspection, so
pointing it at a sample does not run the sample.

## Quick start

```bash
git clone https://github.com/EityQ/unravel
cd unravel
python -m unravel --help
```

## Tools

| Command | What it does |
| --- | --- |
| `strings` | Extract printable ASCII and UTF-16LE strings with file offsets |
| `entropy` | Shannon entropy for the whole file and per chunk, with a packed/encrypted likelihood reading |
| `hexdump` | Classic hex + ASCII dump, with `--offset` / `--length` slicing |
| `magic` | Identify a file type from its magic bytes, ignoring its name (PE, ELF, Mach-O, ZIP/JAR/APK, PDF, images, archives, scripts by shebang) |
| `pe` | Parse a Windows PE header: machine, timestamp, characteristics, section table with per-section entropy, imported DLL names |
| `elf` | Parse an ELF header (32/64-bit, either endianness): type, machine, entry point, program and section headers with names |
| `deobfuscate` | Peel layered encodings off text recursively: base64, base32, hex, URL-encoding, HTML entities, ROT13, `\xNN` / `\uNNNN` escapes, `String.fromCharCode(...)` and `chr(...)` chains |
| `xor` | Single-byte XOR brute force over all 256 keys, ranked by English-like scoring |

## Usage

```console
$ python -m unravel magic sample.exe
file         sample.exe
size         1536 bytes
type         PE
description  Windows PE executable or DLL (MZ header with a PE signature)

$ python -m unravel pe sample.exe
file             sample.exe
format           PE32+
machine          AMD64 (x86-64) (0x8664)
timestamp        2023-11-14 22:13:20 UTC
characteristics  EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE (0x0022)
entry point RVA  0x1000
image base       0x140000000
subsystem        Windows console
sections         2

sections:
name    virt addr  virt size  raw size  entropy  flags
------  ---------  ---------  --------  -------  ---------------------
.text   0x1000           512       512   7.6599  CODE,EXECUTE,READ
.rdata  0x2000           512       512   1.7603  INITIALIZED_DATA,READ

imported DLLs (2):
  - KERNEL32.dll
  - USER32.dll

$ python -m unravel strings sample.exe --min-length 8
offset      encoding  string
----------  --------  ---------------------------------------------
0x0000043c  ascii     KERNEL32.dll
0x00000449  ascii     USER32.dll
0x00000464  ascii     http://198.51.100.23/payload.bin
0x000004a0  utf16le   Software\Microsoft\Windows\CurrentVersion\Run

$ python -m unravel entropy sample.exe --chunk-size 512
file                         sample.exe
size                         1536 bytes
entropy                      4.2586 bits/byte
verdict                      low - structured data or plain text
packed/encrypted likelihood  low

per-chunk entropy (chunk size 512):
offset      size  entropy
----------  ----  -------
0x00000000   512   0.8146
0x00000200   512   7.6599
0x00000400   512   1.7603
```

The `.text` section above is the tell: section entropy of 7.66 in a
code section is the classic indicator of packed or encrypted content,
even though the whole-file number looks unremarkable. That is why the
per-chunk and per-section views exist.

```console
$ python -m unravel deobfuscate "NzQ2ODY1MjA3MDYxNzk2YzZmNjE2NDIwNjQ2Zjc3NmU2YzZmNjE2NDczMjA2NjcyNmY2ZDIwNzQ2ODY1MjA3MzY1NzI3NjY1NzI="
layer 1 (base64):
  746865207061796c6f616420646f776e6c6f6164732066726f6d2074686520736572766572
layer 2 (hex):
  the payload downloads from the server

result after 2 layer(s):
the payload downloads from the server

$ python -m unravel xor blob.bin --top 3
file  blob.bin
size  68 bytes

top 3 single-byte XOR keys (most English-like first):
key   score  printable  preview
----  -----  ---------  --------------------------------------------------------------------
0x37   7.69       100%  the secret message is hidden in plain sight, bring the files at dawn
0x72   4.35       100%  1- e6 &7 1e( 66$" e,6e-,!! +e,+e5)$,+e6,"-1ie'7,+"e1- e#,) 6e$1e!$2+
0x7e   3.36       100%  =!,i:,*;,=i$,::(.,i :i! --,'i 'i9%( 'i: .!=ei+; '.i=!,i/ %,:i(=i-(>'
```

More commands:

```bash
python -m unravel elf ./a.out
python -m unravel hexdump sample.exe --offset 0x100 --length 64
python -m unravel deobfuscate --file payload.txt
cat sample.exe | python -m unravel strings -
```

Every command accepts `--json` for structured output:

```console
$ python -m unravel magic sample.exe --json
{
  "path": "sample.exe",
  "size": 1536,
  "type": "PE",
  "description": "Windows PE executable or DLL (MZ header with a PE signature)"
}
```

Run `python -m unravel <command> --help` for per-command examples.
Exit codes: `0` success, `1` runtime error (missing file, wrong
format for `pe`/`elf`), `2` usage error. Errors are one line on
stderr, never a traceback.

## Tests

82/82 tests passing.

```bash
python -m unittest discover -s tests
```

The fixtures are crafted in code: minimal PE and ELF headers built
byte by byte with `struct`, embedded ASCII/UTF-16LE strings, known
entropy values, layered-encoding round-trips and XOR key recovery.
No sample binaries are stored in the repo.

## Notes

- Static analysis only: unravel reads files, it never executes them.
  That does not make a sample safe to handle carelessly - it makes
  this one tool safe to point at it.
- Entropy and XOR ranking are heuristics. High entropy also means
  installers, media and compressed resources; treat it as an
  indicator to investigate, not a verdict.
- `deobfuscate` only accepts a layer when the result is mostly
  printable, and only applies ROT13 when it clearly reveals English,
  so plaintext is left alone instead of being "decoded" into noise.
  Base64/base32/hex layers must be the whole input token; escapes,
  entities, URL-encoding and `fromCharCode`/`chr` chains are also
  decoded in place inside larger text.
- `pe` lists imported DLL names, not individual imported functions.

## Project layout

```
unravel/
  strings.py     entropy.py   hexdump.py   magic.py
  pe.py          elf.py       deobfuscate.py   xor.py
  cli.py         __main__.py
tests/           one test file per tool group, plus CLI tests
```

## Roadmap

Planned work lives in the [issues](https://github.com/EityQ/unravel/issues):
imported function names for `pe`, a Mach-O header parser, multi-byte
XOR key-length estimation, PE overlay detection.

Found a bug? DM 80qo on Discord.

---

Built by [EityQ](https://github.com/EityQ). Discord: 80qo

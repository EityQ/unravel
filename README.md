<div align="center">

# unravel

**Static analysis and deobfuscation for the terminal. No dependencies, works offline, never executes the files it inspects.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-108%2F108%20passing-2EA44F?style=flat-square)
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
| `pe` | Parse a Windows PE header: machine, timestamp, characteristics, section table with per-section entropy, imported DLLs and functions with an imphash-style import hash, resources, overlay detection |
| `elf` | Parse an ELF header (32/64-bit, either endianness): type, machine, entry point, program and section headers with names |
| `deobfuscate` | Peel layered encodings off text recursively: base64, base32, hex, URL-encoding, HTML entities, ROT13, `\xNN` / `\uNNNN` escapes, `String.fromCharCode(...)` and `chr(...)` chains |
| `xor` | Single-byte XOR brute force over all 256 keys, ranked by English-like scoring |
| `rules` | Match YARA-lite rules (ascii/wide/nocase text, hex with `??` wildcards, boolean conditions) against a file, with per-string offsets |
| `shellcode` | Heuristic shellcode pattern scan: GetPC sequences, egghunter signatures, long NOP sleds, with hex context |

## Usage

```console
$ python -m unravel magic sample.exe
file         sample.exe
size         1600 bytes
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
imphash          3eef6d126c6e325b9e8931dc6743b221

sections:
name    virt addr  virt size  raw size  entropy  flags
------  ---------  ---------  --------  -------  ---------------------
.text   0x1000           512       512   7.5535  CODE,EXECUTE,READ
.rdata  0x2000           512       512   3.1568  INITIALIZED_DATA,READ

overlay: 64 bytes at offset 0x600, entropy 0.4623, starts with ZIP

resources (1):
type         id  language  data RVA  size  entropy
-----------  --  --------  --------  ----  -------
RT_MANIFEST  1   0x0409    0x212d      34   3.9957

imported DLLs (2):
  - KERNEL32.dll (3 functions)
      - CreateFileA
      - VirtualAlloc
      - ord42
  - USER32.dll (1 function)
      - MessageBoxA

$ python -m unravel strings sample.exe --min-length 8
offset      encoding  string
----------  --------  ---------------------------------------------
0x0000043c  ascii     KERNEL32.dll
0x00000449  ascii     USER32.dll
0x00000456  ascii     CreateFileA
0x00000464  ascii     VirtualAlloc
0x00000473  ascii     MessageBoxA
0x0000047f  ascii     http://198.51.100.23/payload.bin
0x000004a1  utf16le   Software\Microsoft\Windows\CurrentVersion\Run
0x0000052d  ascii     <assembly><trustInfo/></assembly>

$ python -m unravel entropy sample.exe --chunk-size 512
file                         sample.exe
size                         1600 bytes
entropy                      4.5521 bits/byte
verdict                      moderate - typical of code and mixed data
packed/encrypted likelihood  low

per-chunk entropy (chunk size 512):
offset      size  entropy
----------  ----  -------
0x00000000   512   0.8750
0x00000200   512   7.5535
0x00000400   512   3.1568
0x00000600    64   0.4623
```

The `.text` section above is the tell: section entropy of 7.55 in a
code section is the classic indicator of packed or encrypted content,
even though the whole-file number looks unremarkable. That is why the
per-chunk and per-section views exist. The overlay is the other tell:
64 bytes past the last section that start with a ZIP signature -
appended data the loader never maps.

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

```console
$ cat rules.txt
rule suspicious_downloader {
  strings:
    $url = "http://198.51.100.23/payload.bin" ascii
    $run = "CurrentVersion\\Run" wide
    $mz  = { 4D 5A ?? ?? }
  condition:
    $mz and ($url or $run)
}

$ python -m unravel rules rules.txt sample.exe
file       sample.exe
size       1600 bytes
rule file  rules.txt
matched    1 of 1 rule(s)

rule suspicious_downloader: MATCH
  condition: ($mz and ($url or $run))
id    kind   pattern                           offsets
----  -----  --------------------------------  -------
$url  ascii  http://198.51.100.23/payload.bin  0x47f
$run  wide   CurrentVersion\Run                0x4d7
$mz   hex    { 4D 5A ?? ?? }                   0x0

$ python -m unravel shellcode blob.bin
file      blob.bin
size      53 bytes
findings  4

0x00000000  nop_sled   NOP sled (0x90 run) (20 bytes)
  context @0x0: 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 e8 00 00 00 00 5e cc cc
0x00000014  getpc      call/pop (call $+5, pop reg) (6 bytes)
  context @0xc: 90 90 90 90 90 90 90 90 e8 00 00 00 00 5e cc cc cc cc 66 81 ca ff
0x0000001e  egghunter  NtAccessCheck egghunter core (int 2e probe) (14 bytes)
  context @0x16: 00 00 00 5e cc cc cc cc 66 81 ca ff 0f 42 52 6a 02 58 cd 2e 3c 05 cc cc cc cc d9 74 24 f4
0x00000030  getpc      fnstenv [esp-12] / pop reg (FPU GetPC) (5 bytes)
  context @0x28: cd 2e 3c 05 cc cc cc cc d9 74 24 f4 5b

note: heuristic pattern matches only; compilers and data can produce these bytes, and shellcode can avoid them - confirm in a disassembler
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
  "size": 1600,
  "type": "PE",
  "description": "Windows PE executable or DLL (MZ header with a PE signature)"
}
```

Run `python -m unravel <command> --help` for per-command examples.
Exit codes: `0` success, `1` runtime error (missing file, wrong
format for `pe`/`elf`), `2` usage error. Errors are one line on
stderr, never a traceback.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

108/108 tests passing.

```bash
python -m unittest discover -s tests
```

The fixtures are crafted in code: minimal PE and ELF headers built
byte by byte with `struct` (including import lookup tables, a
resource directory and an overlay), embedded ASCII/UTF-16LE strings,
known entropy values, layered-encoding round-trips, XOR key
recovery, YARA-lite rules and shellcode byte patterns at known
offsets. No sample binaries are stored in the repo.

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
- The imphash is imphash-style, not guaranteed byte-identical to
  pefile for edge cases: DLL names are lowercased with the
  `.dll`/`.ocx`/`.sys` extension stripped, function names are
  lowercased, ordinal imports become `ord<N>`, and delay-load and
  bound imports are not walked. It is `null` when no imported
  functions could be enumerated.
- `rules` is YARA-lite, not YARA: ascii/wide/nocase text strings,
  hex strings with `??` (and single-nibble) wildcards, and boolean
  conditions with `any`/`all of them`. No regexes, modules,
  metadata or external variables, and a non-matching rule still
  exits 0 - read the output or `--json`.
- `shellcode` is a heuristic byte-pattern scan (GetPC sequences,
  NtAccessCheck and SEH egghunter signatures, NOP sleds). Compilers
  and ordinary data produce some of these bytes; shellcode can avoid
  all of them. Confirm hits in a disassembler.
- Overlay detection measures from the end of the last section's raw
  data. The Authenticode certificate table lives in that region too;
  when present it is called out in the notes instead of being
  reported as an appended payload.

## Project layout

```
unravel/
  strings.py     entropy.py   hexdump.py   magic.py
  pe.py          elf.py       deobfuscate.py   xor.py
  rules.py       shellcode.py
  cli.py         __main__.py
tests/           one test file per tool group, plus CLI tests
```

## Roadmap

Planned work lives in the [issues](https://github.com/EityQ/unravel/issues):
a Mach-O header parser, multi-byte XOR key-length estimation.

Found a bug? DM 80qo on Discord.

---

Built by [EityQ](https://github.com/EityQ). Discord: 80qo

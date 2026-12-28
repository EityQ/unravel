"""YARA-lite rule matching: a small, documented subset of YARA.

This is not a YARA implementation. It covers the part of the format
that covers most triage rules - named text and hex strings plus a
boolean condition - with no regexes, modules, metadata, or external
variables. A rule file looks like::

    rule suspicious_downloader {
      strings:
        $url  = "http://198.51.100.23/payload.bin" ascii
        $run  = "CurrentVersion\\Run" wide
        $mz   = { 4D 5A ?? 90 }
      condition:
        $mz and ($url or $run)
    }

String forms:

- ``"text"`` with modifiers ``ascii`` and/or ``wide`` (UTF-16LE);
  no modifier means ``ascii``. ``nocase`` may be added to either.
  Escapes inside the quotes: ``\\\\``, ``\\"``, ``\\n``, ``\\r``,
  ``\\t`` and ``\\xNN``.
- ``{ 4D 5A ?? 90 }`` hex bytes; ``??`` matches any byte and a
  single ``?`` wildcards one nibble (``4?``, ``?A``).

Conditions combine string identifiers with ``and``, ``or``, ``not``
and parentheses, plus ``any of them`` / ``all of them`` (and the
explicit form ``any of ($a, $b)``). Several rules may share one file.
``//`` and ``/* ... */`` comments are allowed. Matching is a plain
scan of the sample bytes; nothing is executed.
"""

import re

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_HEXBYTE = re.compile(r"[0-9A-Fa-f?]{2}")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"'}


class RuleError(ValueError):
    """A rule-file parse error, carrying the line it happened on."""


def _error(line, message):
    return RuleError("rules: line %d: %s" % (line, message))


class _Token:
    __slots__ = ("kind", "value", "line")

    def __init__(self, kind, value, line):
        self.kind = kind      # "word", "string_id", "text", "symbol"
        self.value = value
        self.line = line

    def describe(self):
        if self.kind == "text":
            return "a quoted string"
        return repr(self.value)


def _tokenize(text):
    tokens = []
    index, line, size = 0, 1, len(text)
    while index < size:
        char = text[index]
        if char == "\n":
            line += 1
            index += 1
        elif char in " \t\r":
            index += 1
        elif text.startswith("//", index):
            end = text.find("\n", index)
            index = size if end == -1 else end
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end == -1:
                raise _error(line, "unterminated /* comment")
            line += text.count("\n", index, end)
            index = end + 2
        elif char in "{}()=,:":
            tokens.append(_Token("symbol", char, line))
            index += 1
        elif char == "$":
            match = _IDENT.match(text, index + 1)
            if not match:
                raise _error(line, "expected a name after $")
            tokens.append(_Token("string_id", "$" + match.group(), line))
            index = match.end()
        elif char == '"':
            value, index = _read_quoted(text, index, line)
            tokens.append(_Token("text", value, line))
        elif char.isalnum() or char in "_?":
            # A bare word: keyword, rule name, modifier, or a hex
            # byte inside { ... }. The parser decides which; this
            # keeps rule names like "be" from tokenising as bytes.
            end = index
            while end < size and (text[end].isalnum()
                                  or text[end] in "_?"):
                end += 1
            tokens.append(_Token("word", text[index:end], line))
            index = end
        else:
            raise _error(line, "unexpected character %r" % char)
    tokens.append(_Token("eof", None, line))
    return tokens


def _read_quoted(text, start, line):
    chars = []
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == '"':
            return "".join(chars), index + 1
        if char == "\n":
            raise _error(line, "unterminated string (newline in quotes)")
        if char == "\\":
            if index + 1 >= len(text):
                break
            nxt = text[index + 1]
            if nxt in _ESCAPES:
                chars.append(_ESCAPES[nxt])
                index += 2
            elif nxt == "x":
                digits = text[index + 2:index + 4]
                if len(digits) != 2 or not all(
                        c in "0123456789abcdefABCDEF" for c in digits):
                    raise _error(line, "\\x must be followed by two "
                                       "hex digits")
                chars.append(chr(int(digits, 16)))
                index += 4
            else:
                raise _error(line, "unknown escape \\%s in string" % nxt)
        else:
            chars.append(char)
            index += 1
    raise _error(line, "unterminated string")


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos]

    def advance(self):
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def expect_symbol(self, symbol):
        token = self.advance()
        if token.kind != "symbol" or token.value != symbol:
            raise _error(token.line, "expected %r, got %s"
                         % (symbol, token.describe()))

    def expect_ident(self, word=None):
        token = self.advance()
        if token.kind != "word" or not _IDENT.fullmatch(token.value) \
                or (word and token.value != word):
            wanted = repr(word) if word else "a name"
            raise _error(token.line, "expected %s, got %s"
                         % (wanted, token.describe()))
        return token

    def at_symbol(self, symbol):
        token = self.peek()
        return token.kind == "symbol" and token.value == symbol

    def at_ident(self, word):
        token = self.peek()
        return token.kind == "word" and token.value == word


def _parse_string_definition(parser, seen):
    ident = parser.advance()  # string_id, checked by caller
    if ident.value in seen:
        raise _error(ident.line, "duplicate string identifier %s"
                     % ident.value)
    seen.add(ident.value)
    parser.expect_symbol("=")
    token = parser.peek()
    if token.kind == "text":
        parser.advance()
        if not token.value:
            raise _error(token.line, "empty string for %s" % ident.value)
        modifiers = []
        while parser.peek().kind == "word" and parser.peek().value in (
                "ascii", "wide", "nocase"):
            modifier = parser.advance()
            if modifier.value in modifiers:
                raise _error(modifier.line, "duplicate modifier %r"
                             % modifier.value)
            modifiers.append(modifier.value)
        encodings = [name for name in ("ascii", "wide")
                     if name in modifiers] or ["ascii"]
        return {"id": ident.value, "kind": "+".join(encodings),
                "text": token.value, "encodings": encodings,
                "nocase": "nocase" in modifiers}
    if parser.at_symbol("{"):
        parser.advance()
        pattern = []
        display = []
        while not parser.at_symbol("}"):
            byte = parser.advance()
            if byte.kind == "eof":
                raise _error(byte.line, "unterminated hex string for %s"
                             % ident.value)
            if byte.kind != "word" or not _HEXBYTE.fullmatch(byte.value):
                raise _error(byte.line, "expected a hex byte or ?? in "
                             "hex string, got %s" % byte.describe())
            display.append(byte.value.upper())
            value = mask = 0
            for shift, digit in ((4, byte.value[0]), (0, byte.value[1])):
                if digit != "?":
                    value |= int(digit, 16) << shift
                    mask |= 0xF << shift
            pattern.append((value, mask))
        parser.expect_symbol("}")
        if not pattern:
            raise _error(token.line, "empty hex string for %s"
                         % ident.value)
        return {"id": ident.value, "kind": "hex",
                "text": "{ %s }" % " ".join(display),
                "pattern": pattern, "nocase": False}
    raise _error(token.line, "expected a quoted string or { hex } "
                 "after %s =, got %s" % (ident.value, token.describe()))


# Condition AST nodes are tuples: ("and"/"or", left, right),
# ("not", node), ("string", "$a"), ("any"/"all", [ids] or None=all).

def _parse_condition(parser, known_ids):
    node = _parse_or(parser, known_ids)
    return node


def _parse_or(parser, known_ids):
    node = _parse_and(parser, known_ids)
    while parser.at_ident("or"):
        parser.advance()
        node = ("or", node, _parse_and(parser, known_ids))
    return node


def _parse_and(parser, known_ids):
    node = _parse_unary(parser, known_ids)
    while parser.at_ident("and"):
        parser.advance()
        node = ("and", node, _parse_unary(parser, known_ids))
    return node


def _parse_unary(parser, known_ids):
    if parser.at_ident("not"):
        parser.advance()
        return ("not", _parse_unary(parser, known_ids))
    return _parse_primary(parser, known_ids)


def _parse_primary(parser, known_ids):
    token = parser.peek()
    if parser.at_symbol("("):
        parser.advance()
        node = _parse_or(parser, known_ids)
        parser.expect_symbol(")")
        return node
    if token.kind == "string_id":
        parser.advance()
        if token.value not in known_ids:
            raise _error(token.line, "condition uses undefined string %s"
                         % token.value)
        return ("string", token.value)
    if token.kind == "word" and token.value in ("any", "all"):
        parser.advance()
        parser.expect_ident("of")
        if parser.at_ident("them"):
            parser.advance()
            return (token.value, None)
        if parser.at_symbol("("):
            parser.advance()
            ids = []
            while True:
                member = parser.advance()
                if member.kind != "string_id":
                    raise _error(member.line, "expected a string "
                                 "identifier in %s of (...), got %s"
                                 % (token.value, member.describe()))
                if member.value not in known_ids:
                    raise _error(member.line, "condition uses undefined "
                                 "string %s" % member.value)
                ids.append(member.value)
                if parser.at_symbol(","):
                    parser.advance()
                    continue
                break
            parser.expect_symbol(")")
            return (token.value, ids)
        raise _error(parser.peek().line, "expected 'them' or "
                     "($a, $b) after %r of" % token.value)
    raise _error(token.line, "expected a string identifier, 'any of "
                 "them', 'all of them', 'not' or '(', got %s"
                 % token.describe())


def _condition_text(node):
    kind = node[0]
    if kind == "string":
        return node[1]
    if kind in ("any", "all"):
        if node[1] is None:
            return "%s of them" % kind
        return "%s of (%s)" % (kind, ", ".join(node[1]))
    if kind == "not":
        return "not " + _condition_text(node[1])
    return "(%s %s %s)" % (_condition_text(node[1]), kind,
                           _condition_text(node[2]))


def parse_rules(text):
    """Parse rule-file *text* into a list of rule dicts.

    Raises RuleError (a ValueError) with the offending line number on
    any syntax problem.
    """
    parser = _Parser(_tokenize(text))
    rules = []
    names = set()
    while parser.peek().kind != "eof":
        parser.expect_ident("rule")
        name = parser.expect_ident()
        if name.value in names:
            raise _error(name.line, "duplicate rule name %r" % name.value)
        names.add(name.value)
        parser.expect_symbol("{")
        parser.expect_ident("strings")
        if parser.at_symbol(":"):
            parser.advance()
        definitions, seen = [], set()
        while parser.peek().kind == "string_id":
            definitions.append(_parse_string_definition(parser, seen))
        if not definitions:
            raise _error(parser.peek().line, "rule %r defines no strings"
                         % name.value)
        parser.expect_ident("condition")
        if parser.at_symbol(":"):
            parser.advance()
        condition = _parse_condition(parser, seen)
        parser.expect_symbol("}")
        rules.append({"name": name.value, "strings": definitions,
                      "condition": condition,
                      "condition_text": _condition_text(condition)})
    if not rules:
        raise _error(1, "no rules found in rule file")
    return rules


def _find_text(data, definition):
    """All (offset, encoding) hits for a text string definition."""
    hits = []
    haystack = data.lower() if definition["nocase"] else data
    for encoding in definition["encodings"]:
        if encoding == "ascii":
            needle = definition["text"].encode("utf-8", "replace")
        else:
            needle = definition["text"].encode("utf-16le", "replace")
        if definition["nocase"]:
            needle = needle.lower()
        start = haystack.find(needle)
        while start != -1:
            hits.append((start, encoding))
            start = haystack.find(needle, start + 1)
    return sorted(hits)


def _find_hex(data, pattern):
    hits = []
    width = len(pattern)
    for offset in range(len(data) - width + 1):
        if all(data[offset + i] & mask == value
               for i, (value, mask) in enumerate(pattern)):
            hits.append((offset, "hex"))
    return hits


def _evaluate(node, matched, all_ids):
    kind = node[0]
    if kind == "string":
        return matched[node[1]]
    if kind == "not":
        return not _evaluate(node[1], matched, all_ids)
    if kind == "and":
        return (_evaluate(node[1], matched, all_ids)
                and _evaluate(node[2], matched, all_ids))
    if kind == "or":
        return (_evaluate(node[1], matched, all_ids)
                or _evaluate(node[2], matched, all_ids))
    ids = all_ids if node[1] is None else node[1]
    if kind == "any":
        return any(matched[ident] for ident in ids)
    return all(matched[ident] for ident in ids)


def match_rules(rules, data):
    """Match parsed *rules* against sample *data* (bytes)."""
    results = []
    for rule in rules:
        string_results = []
        matched = {}
        for definition in rule["strings"]:
            if definition["kind"] == "hex":
                hits = _find_hex(data, definition["pattern"])
            else:
                hits = _find_text(data, definition)
            matched[definition["id"]] = bool(hits)
            string_results.append({
                "id": definition["id"],
                "kind": definition["kind"],
                "pattern": definition["text"],
                "nocase": definition["nocase"],
                "matched": bool(hits),
                "offsets": sorted({offset for offset, _ in hits}),
                "matches": [{"offset": offset, "encoding": encoding}
                            for offset, encoding in hits],
            })
        all_ids = [definition["id"] for definition in rule["strings"]]
        results.append({
            "name": rule["name"],
            "matched": _evaluate(rule["condition"], matched, all_ids),
            "condition": rule["condition_text"],
            "strings": string_results,
        })
    matched_names = [rule["name"] for rule in results if rule["matched"]]
    return {"rules": results, "count": len(results),
            "matched_count": len(matched_names),
            "matched_rules": matched_names}


def scan(rule_text, data):
    """Parse *rule_text* and match it against *data* in one call."""
    return match_rules(parse_rules(rule_text), data)

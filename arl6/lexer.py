"""ARL 0.6-r3 source tokenizer (no host access or execution).

All positions are original UTF-8 byte offsets. Full input is decoded and
tokenized before parser diagnostics. This module never normalizes text.
"""
from dataclasses import dataclass

from .errors import ArlError
from . import frontend_guard as _wg

KEYWORDS = frozenset(
    "arl import as export fn return let var for in limit sample first "
    "rule applies when result otherwise uncertain reason evidence "
    "true false unknown normal abnormal and or not "
    "bool verdict int i32 i64 u32 u64 fixed string bytes list set map hex "
    "env std".split()
)
WS = " \t\r\n"
SINGLE = frozenset("+-*/%=<>(){}[];:,.")
DOUBLE = frozenset(("->", "==", "!=", "<=", ">="))
MAX_SOURCE = 262144
MAX_TOKEN = 16384
MAX_TOKENS = 65536
MAX_NUMBER = 40
MAX_NAME = 48


def forbidden(ch: str) -> bool:
    n = ord(ch)
    return (
        n <= 0x1F or 0x7F <= n <= 0x9F or n == 0x061C
        or 0x200B <= n <= 0x200F or 0x2028 <= n <= 0x202E
        or 0x2066 <= n <= 0x2069 or n == 0xFEFF
    )


def is_digit(c: str) -> bool:
    return "0" <= c <= "9"


def word_start(c: str) -> bool:
    return "a" <= c <= "z" or "A" <= c <= "Z" or c == "_"


def word_continue(c: str) -> bool:
    return word_start(c) or is_digit(c)


@dataclass(frozen=True, slots=True)
class Token:
    kind: str
    raw: str
    value: object
    byte: int
    end: int


def line_column(source: bytes, byte: int) -> tuple[int, int]:
    """Original position for display (1-based scalar count; CRLF one line)."""
    if not isinstance(byte, int) or not 0 <= byte <= len(source):
        raise ValueError("byte offset outside source")
    prefix = source[:byte].decode("utf-8", "strict")
    line = col = 1
    prev_cr = False
    for c in prefix:
        if c == "\r":
            line += 1
            col = 1
        elif c == "\n":
            if not prev_cr:
                line += 1
                col = 1
        else:
            col += 1
        prev_cr = c == "\r"
    return line, col


def lex(source: bytes, *, module: int = 0, guard=None) -> list[Token]:
    with _wg.measuring(guard,"lex",f"source/{module}"):
        return _lex(source,module)


def _lex(source,module):
    _wg.tick()
    if not isinstance(source, bytes):
        raise TypeError("source must be bytes")
    path = f"source/{module}"
    if not 1 <= len(source) <= MAX_SOURCE:
        raise ArlError("S_LIMIT", "input", path)
    _wg.tick(len(source))
    if source.startswith(b"\xef\xbb\xbf"):
        raise ArlError("L_UTF8", "lex", path, 0)
    try:
        s = source.decode("utf-8", "strict")
    except UnicodeDecodeError as e:
        raise ArlError("L_UTF8", "lex", path, e.start) from None
    # Each non-surrogate scalar contributes exactly its original UTF-8 length.
    offsets = [0]
    for c in _wg.items(s):
        offsets.append(offsets[-1] + len(c.encode("utf-8")))
    n = len(s)
    i = 0
    out: list[Token] = []

    def fail(code: str, j: int) -> None:
        _wg.tick()
        raise ArlError(code, "lex", path, offsets[j])

    def emit(kind: str, a: int, b: int, value: object = None) -> None:
        _wg.tick(1+offsets[b]-offsets[a])
        if offsets[b] - offsets[a] > MAX_TOKEN or len(out) >= MAX_TOKENS:
            fail("S_LIMIT", a)
        raw = s[a:b]
        out.append(Token(kind, raw, raw if value is None else value,
                         offsets[a], offsets[b]))

    # The lexical length guard is checked while extending invalid tokens too.
    def cap(a: int, b: int, maximum: int = MAX_TOKEN) -> None:
        _wg.tick()
        if offsets[b] - offsets[a] > maximum:
            fail("S_LIMIT", a)

    while i < n:
        _wg.tick()
        c = s[i]
        if c in WS:
            i += 1
            continue
        if forbidden(c):
            fail("L_TOKEN", i)
        if s.startswith("//", i):
            i += 2
            while i < n and s[i] not in "\r\n":
                _wg.tick()
                if forbidden(s[i]) and s[i] not in WS:
                    fail("L_TOKEN", i)
                i += 1
            continue
        if s.startswith("/*", i):
            a = i
            i += 2
            while i < n:
                _wg.tick()
                if s.startswith("*/", i):
                    i += 2
                    break
                if s.startswith("/*", i):
                    fail("L_COMMENT", i)
                if forbidden(s[i]) and s[i] not in WS:
                    fail("L_TOKEN", i)
                i += 1
            else:
                fail("L_COMMENT", a)
            continue
        a = i
        if len(out) >= MAX_TOKENS:
            fail("S_LIMIT", a)
        if s.startswith('hex"', i):
            i += 4
            first_bad = None
            bad_code = None
            value_start = i
            while i < n and s[i] != '"':
                _wg.tick()
                if first_bad is None and s[i] not in "0123456789abcdefABCDEF":
                    first_bad = i
                    # Binary literal content is not source trivia. HT/CR/LF
                    # are non-hex digits here (L_BYTES); other forbidden
                    # scalars retain L_TOKEN. Preserve the first bad token.
                    bad_code = "L_TOKEN" if forbidden(s[i]) and s[i] not in WS else "L_BYTES"
                i += 1
                cap(a, i)
            if i == n:
                fail(bad_code or "L_BYTES", a)
            value = s[value_start:i]
            i += 1
            cap(a, i)
            if first_bad is not None:
                fail(bad_code, a)
            if len(value) % 2:
                fail("L_BYTES", a)
            emit("bytes_lit", a, i, value.lower())
        elif c == '"':
            i += 1
            chars: list[str] = []
            bad: tuple[str, int] | None = None
            ended = False
            while i < n:
                _wg.tick()
                ch = s[i]
                if ch == '"':
                    i += 1
                    ended = True
                    cap(a, i)
                    break
                if ch == "\\":
                    i += 1
                    cap(a, i)
                    if i == n:
                        break
                    ch = s[i]
                    if ch not in ('"', "\\") and bad is None:
                        bad = ("L_TOKEN", a) if forbidden(ch) else ("L_STRING", a)
                    chars.append(ch)
                else:
                    if forbidden(ch) and bad is None:
                        bad = ("L_TOKEN", a)
                    chars.append(ch)
                i += 1
                cap(a, i)
            if bad is not None:
                fail(*bad)
            if not ended:
                fail("L_STRING", a)
            emit("str_lit", a, i, "".join(chars))
        elif word_start(c):
            i += 1
            while i < n and word_continue(s[i]):
                _wg.tick()
                i += 1
                cap(a, i, MAX_NAME)
            raw = s[a:i]
            emit(raw if raw in KEYWORDS else "word", a, i)
        elif is_digit(c):
            i += 1
            while i < n and is_digit(s[i]):
                _wg.tick()
                i += 1
                cap(a, i, MAX_NUMBER)
            integer_end = i
            has_dot = i < n and s[i] == "."
            bad = c == "0" and integer_end - a > 1
            if has_dot:
                i += 1
                tail_start = i
                while i < n and is_digit(s[i]):
                    _wg.tick()
                    i += 1
                    cap(a, i, MAX_NUMBER)
                bad |= i == tail_start
            if i < n and word_start(s[i]):
                bad = True
                while i < n and word_continue(s[i]):
                    _wg.tick()
                    i += 1
                    cap(a, i, MAX_NUMBER)
            cap(a, i, MAX_NUMBER)
            if bad:
                fail("L_NUMBER", a)
            emit("decimal" if has_dot else "nat", a, i)
        elif s[i:i+2] in DOUBLE:
            i += 2
            emit(s[a:i], a, i)
        elif c in SINGLE:
            i += 1
            emit(c, a, i)
        else:
            fail("L_TOKEN", a)
    _wg.tick()
    out.append(Token("EOF", "", None, len(source), len(source)))
    return out


"""Hide the literals written as the value of a credential name.

OP-76. The passes hide a literal that follows the name directly. An operator, a
bracket, a call or a line break in between left it readable. This reads the text one
statement at a time and hides every literal the passes left untouched inside such a
value. It only removes characters from their output, so it cannot reveal anything.

It reads tokens, not a syntax tree, so it also works on a fragment or a diff.
"""

import ast
import re
import warnings
from collections.abc import Callable

from omnipatch.codebase.second_reading import TOKEN, Trace

_CODE = re.compile(
    r"\\(?:\r\n|\r|\n)|[^\W\d]\w*|\*\*=|//=|>>=|<<=|:=|==|!=|<=|>=|->"
    r"|[-+*/%&|^@]=|\S|\n|\r(?!\n)"
)
_ASSIGNS = frozenset(
    ("=", ":=", "+=", "-=", "*=", "/=", "//=", "%=", "**=")
    + (">>=", "<<=", "&=", "|=", "^=", "@=")
)
_HEADERS = frozenset(
    [
        "if",
        "elif",
        "else",
        "for",
        "while",
        "with",
        "try",
        "except",
        "finally",
        "def",
        "class",
        "async",
        "match",
        "case",
    ]
)
# A `[` after one of these starts a list; after any other word it is a subscript.
_BEFORE_A_LIST = frozenset(
    ["or", "and", "not", "in", "if", "else", "return", "yield", "from", "is", "await"]
)
# These start a compound statement only when a name or a value follows them.
_SOFT_HEADERS = frozenset(("match", "case"))
# Calls whose first argument names what to look up and is not itself the value.
_LOOKUPS = frozenset(("getenv", "get", "pop", "setdefault"))
_NAME_LIKE = re.compile(r"[\w.\-]{1,64}")
_ESCAPED = re.compile(r"\\.", re.DOTALL)
_SCHEME = re.compile(r"(?i)\s*(?:(?:bearer|basic|token)\s*)?")
_KEY_LIMIT = 200
_PREFIX = re.compile(r"(?i)(?<![\w])(?:br|rb|fr|rf|[rbuf])\Z")
# What may stand between a literal and the code that follows it.
_GAP = re.compile(r"(?:\s|#[^\r\n]*|\\(?:\r\n|\r|\n))*")
_LINE_END = re.compile(r"[\r\n]")
_BREAK = re.compile(r"\\?(?:\r\n|\r|\n)")
# Where one file or hunk of a unified diff ends and the next begins.
_DIFF_HEADER = re.compile(
    r"@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@|diff --git "
    r"|--- (?:a/|/dev/null)|\+\+\+ (?:b/|/dev/null)"
)
_DIFF = re.compile(r"(?m)^@@ -\d|^-[^\n]*\n\+")
_NESTING_LIMIT = 16


class _Frame:
    """What is known at one bracket depth."""

    def __init__(self, opener: str, inside: bool, callee: str = "") -> None:
        self.opener = opener
        # True when an outer depth is already reading a credential's value.
        self.inside = inside
        self.callee = callee
        self.named = False
        self.value = False
        self.key = False
        self.first = True
        self.start = ""
        # A sensitive string used as a subscript key, as in `cfg["password"]`.
        self.keyed = False
        # Between `lambda` and its colon a comma separates parameters.
        self.parameters = False

    def reset(self) -> None:
        self.named = self.value = self.key = self.parameters = False
        self.start = ""


class _Scan:
    """Find where an f-string that may nest its own quote ends (Python 3.12).

    The budget bounds the total work, so unclosed input cannot make it quadratic.
    """

    def __init__(self, text: str) -> None:
        self.text = text
        self.budget = 2 * len(text)
        # A field held a comment. That is Python 3.12, and in other text skipping
        # it leads to the wrong end.
        self.unconfirmed = False

    def end(self, at: int, quote: str, formatted: bool, level: int = 0) -> int | None:
        """Return where the closing quote of the literal starting at `at` begins.

        `None` means it could not be found, never that the literal has no end.
        """
        text = self.text
        # One entry per open replacement field: its open brackets, and whether the
        # format spec has started, where a quote is an ordinary character.
        fields: list[list[int]] = []
        while at < len(text) and self.budget > 0:
            self.budget -= 1
            character = text[at]
            if len(quote) == 1 and character in "\r\n":
                return None
            if character == "\\":
                # A backslash does not stop a brace from opening or closing a field.
                brace = not fields and text[at + 1 : at + 2] in ("{", "}")
                at += 1 if brace else 2
                continue
            if not fields:
                if text.startswith(quote, at):
                    return at
                if formatted and text.startswith(("{{", "}}"), at):
                    at += 2
                    continue
                if formatted and character == "{":
                    fields.append([0, False])
            elif fields[-1][1]:
                if text.startswith(quote, at):
                    return None
                if character == "{":
                    fields.append([0, False])
                elif character == "}":
                    fields.pop()
            elif character == "#":
                # A comment inside a field: its brackets and quotes are not code.
                self.unconfirmed = True
                stop = _LINE_END.search(text, at)
                skipped = (len(text) if stop is None else stop.start()) - at
                self.budget -= skipped
                at += skipped
                continue
            elif character in "'\"":
                inner = (
                    character * 3 if text.startswith(character * 3, at) else character
                )
                prefix = _PREFIX.search(text, max(0, at - 3), at)
                nested = prefix is not None and "f" in prefix.group().lower()
                if level == _NESTING_LIMIT:
                    return None
                close = self.end(at + len(inner), inner, nested, level + 1)
                if close is None:
                    return None
                at = close + len(inner)
                continue
            elif character in "([{":
                fields[-1][0] += 1
            elif character in ")]}":
                if fields[-1][0]:
                    fields[-1][0] -= 1
                elif character == "}":
                    fields.pop()
            elif character == ":" and not fields[-1][0]:
                fields[-1][1] = True
            at += 1
        return None


def _parses(text: str) -> bool:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            ast.parse(text)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
    return True


def _is_fstring(literal: str) -> bool:
    """Report whether the text is one f-string as this Python reads it."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            tree = ast.parse(literal, mode="eval")
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return False
    return isinstance(tree.body, ast.JoinedStr)


def _value_literals(
    text: str, names: Callable[[str], bool], diff: bool, side: bool = False
) -> list[tuple[int, int]]:
    """Return the body span of every literal that is part of a credential's value.

    `diff` restarts the reading at each file and hunk. `side` marks a one-sided view
    of a diff, where a literal left open by the blanked lines is not one.
    """
    found: list[tuple[int, int]] = []
    frames = [_Frame("", False)]
    previous = ""
    position = 0

    def code(end: int) -> None:
        nonlocal previous
        for match in _CODE.finditer(text, position, end):
            word = match.group()
            frame = frames[-1]
            if word.startswith("\\") and len(word) > 1:
                continue
            if word in ("\n", "\r"):
                if diff and _DIFF_HEADER.match(text, match.end()):
                    frames[:] = [_Frame("", False)]
                    previous = ""
                elif len(frames) == 1:
                    frame.reset()
                    previous = ""
                continue
            soft = previous == frame.start and previous in _SOFT_HEADERS
            if not frame.start or (soft and word in (".", ":")):
                frame.start = word
            if word[0].isalpha() or word[0] == "_":
                frame.named = frame.named or names(word)
                frame.parameters = frame.parameters or word == "lambda"
                frame.key = False
            elif word in _ASSIGNS:
                frame.value = frame.value or frame.named
                frame.key = False
            elif word == ":":
                if len(frames) == 1 and frame.start in _HEADERS:
                    frame.reset()
                elif frame.key:
                    frame.value = True
                frame.key = frame.parameters = False
            elif word in "([{":
                # A bracket after a name or a closing bracket calls or subscripts it.
                applied = previous not in _BEFORE_A_LIST and (
                    previous[-1:].isalnum() or previous[-1:] in ("_", ")", "]")
                )
                if word == "[" and applied:
                    opener = "subscript"
                elif word in "([" and not applied:
                    # A tuple or list: an assignment target, or part of a value.
                    opener = "group"
                else:
                    opener = word
                frames.append(
                    _Frame(
                        opener,
                        frame.inside or frame.value,
                        previous if word == "(" and applied else "",
                    )
                )
            elif word in ")]}":
                if len(frames) > 1:
                    closed = frames.pop()
                    parent = frames[-1]
                    # `(password, user) = …` and `cfg["password"] = …` name the
                    # target of the depth outside them.
                    if (closed.opener == "group" and closed.named) or closed.keyed:
                        parent.named = True
            elif word == ",":
                frame.first = False
                if len(frames) > 1 and not frame.parameters:
                    # The names of a group such as `(password, user)` add up.
                    frame.named = frame.named and frame.opener == "group"
                    frame.value = frame.key = False
            elif word == ";":
                if len(frames) == 1:
                    frame.reset()
                    previous = ""
                    continue
            else:
                frame.key = False
            previous = word

    scan = _Scan(text)
    # Set once an f-string cannot be delimited: what follows it may be misread.
    unsure = False
    while (token := TOKEN.search(text, position)) is not None:
        if token["comment"] is not None:
            code(token.start())
            position = token.end()
            continue
        group = next(
            name for name in ("long", "single", "double") if token[name] is not None
        )
        start, end = token.span(group)
        after = token.end()
        prefix = _PREFIX.search(text, max(position, token.start() - 3), token.start())
        code(token.start() if prefix is None else prefix.start())
        formatted = prefix is not None and "f" in prefix.group().lower()
        quote = text[token.start() : start]
        if formatted:
            scan.unconfirmed = False
            close = scan.end(start, quote, True)
            opening = token.start() if prefix is None else prefix.start()
            if close is None or (
                scan.unconfirmed and not _is_fstring(text[opening : close + len(quote)])
            ):
                unsure = True
            else:
                end, after = close, close + len(quote)
        position = after
        body = text[start:end]
        frame = frames[-1]
        gap = _GAP.match(text, position)
        following = _CODE.match(text, position if gap is None else gap.end())
        next_code = following.group() if following is not None else ""
        name_like = _NAME_LIKE.fullmatch(body) is not None
        lookup = name_like and (
            (frame.opener == "subscript" and previous == "[" and next_code == "]")
            or (
                frame.callee in _LOOKUPS
                and frame.first
                and previous == "("
                and next_code in (",", ")")
            )
        )
        frame.key = len(body) <= _KEY_LIMIT and "\n" not in body and names(body)
        if frame.key and frame.opener == "subscript":
            frame.keyed = True
        if (
            (frame.value or frame.inside or unsure)
            and not (side and not text.startswith(quote, end))
            and not lookup
            and any(character.isalnum() for character in _ESCAPED.sub("", body))
        ):
            found.append((start, end))
        previous = "'"
    return found


def _one_side(text: str, dropped: str) -> str:
    """Blank one side of a diff, keeping every character in its place."""
    lines = text.split("\n")
    for number, line in enumerate(lines):
        if not line.startswith(("+", "-")) or _DIFF_HEADER.match(line):
            continue
        if line[0] == dropped:
            end = "\r" if line.endswith("\r") else ""
            lines[number] = " " * (len(line) - len(end)) + end
        else:
            lines[number] = " " + line[1:]
    return "\n".join(lines)


def hide_named_values(
    text: str,
    trace: Trace,
    shown: str,
    names: Callable[[str], bool],
) -> str:
    """Return `shown` with the value literals the passes left untouched hidden."""
    if trace.lost:
        return shown
    # A diff is not Python, and Python that merely holds diff lines is not a diff.
    diff = _DIFF.search(text) is not None and not _parses(text)
    literals = _value_literals(text, names, diff)
    if diff:
        # A bracket closed on one side must not close it for the other.
        for dropped in ("+", "-"):
            literals += _value_literals(_one_side(text, dropped), names, diff, True)
    if not literals:
        return shown

    marker = trace.marker
    origins = trace.origins()
    current: dict[int, list[int]] = {}
    for at, origin in enumerate(origins):
        if origin is not None:
            current.setdefault(origin, []).append(at)
    spans: list[tuple[int, int]] = []
    for start, end in set(literals):
        kept = sorted(
            at for origin in range(start, end) for at in current.get(origin, ())
        )
        if not kept:
            continue
        # Runs of what is left of this literal and the markers in it. A character
        # from anywhere else, such as its closing quote, ends a run.
        runs = [[kept[0], kept[0] + 1]]
        for at in kept[1:]:
            between = origins[runs[-1][1] : at]
            if all(origin is None for origin in between):
                runs[-1][1] = at + 1
            else:
                runs.append([at, at + 1])
        for first, last in runs:
            left = trace.text[first:last]
            # What the passes already cut leaves at most the scheme word in front.
            rest = left.replace(marker, "")
            # Bare punctuation holds no credential, and what the passes already
            # cut leaves at most the scheme word in front.
            if any(map(str.isalnum, rest)) and not (
                marker in left and _SCHEME.fullmatch(rest)
            ):
                spans.append((first, last))
    if not spans:
        return shown

    pieces: list[str] = []
    copied = 0
    for first, last in sorted(spans):
        if last <= copied:
            continue
        first = max(first, copied)
        removed = trace.text[first:last]
        pieces += (trace.text[copied:first], marker)
        pieces += _BREAK.findall(removed)
        copied = last
    edited = "".join((*pieces, trace.text[copied:]))

    # A line the second reading replaced whole stays replaced.
    before = trace.text.split("\n")
    marked = shown.split("\n")
    after = edited.split("\n")
    if len(marked) != len(before):
        # Only a result with every line replaced differs in length, so keep it.
        return shown
    return "\n".join(
        new if old == line else line
        for old, line, new in zip(before, marked, after, strict=True)
    )

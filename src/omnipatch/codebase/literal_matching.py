"""Find quoted-literal shapes in linear time, without a backtracking regex.

OP-74. Redaction reads untrusted repository text, and the patterns that described
these shapes backtracked exponentially or quadratically. Each finder here returns the
matches its pattern returned, so only the time changed. `tests/test_redaction_matchers.py`
holds those patterns and compares the two.

Everything rests on `_walk`: inside a literal a backslash takes the next character with
it, so from any position there is one path to the next quote, and each position on it
is visited once.
"""

import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Iterator
from typing import TypeVar

_Result = TypeVar("_Result")
_Match = TypeVar("_Match", "Found", "re.Match[str]")
_Spans = dict[str, tuple[int, int]]
_Value = tuple[int, _Spans]

_OPENING = re.compile(r"(?P<prefix>(?i:br|rb|fr|rf|r|u|b|f)?)(?=['\"])")
_QUOTE_CHAR = re.compile(r"['\"]")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_BLANKS = re.compile(r"[ \t]*")
_SPACES = re.compile(r"\s*")
_ASSIGNMENT_STOP = re.compile(r"[=\r\n]")
_OPEN_BRACKET = re.compile(r"\([ \t]*")
_COMPARES = re.compile(r"\s*(?:==|!=)\s*")
_COLON = re.compile(r"\s*:\s*")
_COMMA = re.compile(r"\s*,\s*")
_SUBSCRIPT_OPEN = re.compile(r"\[\s*")
_SUBSCRIPT_CLOSE = re.compile(r"\s*\]")
_EQUALS = re.compile(r"\s*=\s*")
_SCHEME_RUN = re.compile(r"[A-Za-z0-9+.-]+")
_LETTER = re.compile(r"[A-Za-z]")
_URL_CREDENTIAL = re.compile(
    r"(?P<prefix>[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)"
    r"(?P<password>[^@/\s?#]+)(?P<suffix>@)"
)
_LINE_BREAK = re.compile(r"[\r\n]")
# `(?i)` lets these classes match a few non-ASCII letters, as the pattern did.
_KEY_RUN = re.compile(r"(?i)[A-Za-z0-9_.-]+")
_KEY_SEPARATOR = re.compile(r"\s*[:=]\s*")


class Found:
    """One match, with the parts of `re.Match` that redaction reads."""

    def __init__(
        self, string: str, start: int, end: int, spans: dict[str, tuple[int, int]]
    ) -> None:
        self.string = string
        self._spans = {**spans, "": (start, end)}

    def start(self, name: str | int = 0) -> int:
        return self._spans["" if name == 0 else str(name)][0]

    def end(self, name: str | int = 0) -> int:
        return self._spans["" if name == 0 else str(name)][1]

    def group(self, name: str | int = 0) -> str:
        return self.string[self.start(name) : self.end(name)]


def substitute(
    text: str, matches: Iterable[_Match], replace: Callable[[_Match], str]
) -> str:
    """Do what `re.sub` does, for matches in order that do not overlap."""
    pieces: list[str] = []
    copied = 0
    for match in matches:
        pieces.append(text[copied : match.start()])
        pieces.append(replace(match))
        copied = match.end()
    pieces.append(text[copied:])
    return "".join(pieces)


def _walk(
    text: str,
    position: int,
    quote: str,
    memo: dict[int, _Result | None],
    at_stop: Callable[[int], _Result | None] | None,
    at_escaped: Callable[[int], _Result | None] | None,
) -> _Result | None:
    """Follow escape units to the next `quote` and return the preferred result.

    `at_stop` answers for the unescaped quote that ends the path. `at_escaped`
    answers for a quote behind a backslash on the way, which a pattern reached by
    backtracking: the one furthest along is preferred, and all of them lose to a
    result from the stop.
    """
    path: list[int] = []
    result: _Result | None = None
    while position < len(text):
        if position in memo:
            result = memo[position]
            break
        if text.startswith(quote, position):
            result = None if at_stop is None else at_stop(position)
            memo[position] = result
            break
        path.append(position)
        position += 2 if text[position] == "\\" else 1
    for position in reversed(path):
        if (
            result is None
            and at_escaped is not None
            and text.startswith("\\" + quote, position)
        ):
            result = at_escaped(position)
        memo[position] = result
    return result


class _Literals:
    """Where the literals of one text end."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._stops: dict[str, dict[int, int | None]] = {}
        self._values: dict[str, dict[int, int | None]] = {}

    def first_stop(self, position: int, quote: str) -> int | None:
        """Return the first unescaped `quote` reached from `position`."""
        memo = self._stops.setdefault(quote, {})
        return _walk(self.text, position, quote, memo, lambda stop: stop, None)

    def value_end(self, position: int, quote: str) -> int | None:
        """Return where a value from `position` ends.

        The first unescaped quote, or else the last quote behind a backslash: some
        literals close only there.
        """
        memo = self._values.setdefault(quote, {})
        return _walk(
            self.text,
            position,
            quote,
            memo,
            lambda stop: stop,
            lambda escaped: escaped + 1,
        )

    def at(self, start: int) -> _Value | None:
        """Read one literal, prefix included, that begins at `start`."""
        opening = _OPENING.match(self.text, start)
        if opening is None:
            return None
        body = opening.end()
        character = self.text[body]
        for quote in (character * 3, character):
            if not self.text.startswith(quote, body):
                continue
            value = body + len(quote)
            end = self.value_end(value, quote)
            if end is not None:
                return end + len(quote), {
                    "prefix": (start, body),
                    "quote": (body, value),
                    "value": (value, end),
                }
        return None


class _Parts:
    """Where a run of concatenated literals, closed by `)`, can end.

    A run can often be split into parts in several ways, and trying each split was
    the exponential cost. Here every possible part start is settled once, from the
    end of the text backwards: `_ends[n][i]` is where the run starting at `i` ends
    when at least `2 - n` more parts are required before the `)`.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._literals = _Literals(text)
        self._ends: list[dict[int, int]] = [{}, {}, {}]
        self._escaped: dict[tuple[str, int], dict[int, int | None]] = {}
        self._spaced: dict[int, int] = {}
        starts = {
            start
            for quote in _QUOTE_CHAR.finditer(text)
            for start in range(max(0, quote.start() - 2), quote.start() + 1)
            if (opening := _OPENING.match(text, start))
            and opening.end() == quote.start()
        }
        starts.update(match.start() for match in re.finditer(r"\)", text))
        for start in sorted(starts, reverse=True):
            self._settle(start)

    def end(self, position: int) -> int | None:
        """Return where the whole match ends for two or more parts at `position`."""
        return self._ends[0].get(position)

    def _settle(self, start: int) -> None:
        if self._text[start] == ")":
            self._ends[2][start] = start + 1
            return
        opening = _OPENING.match(self._text, start)
        if opening is None:
            return
        for have in (2, 1, 0):
            end = self._after_part(opening.end(), min(have + 1, 2))
            if end is not None:
                self._ends[have][start] = end

    def _following(self, part_end: int, have: int) -> int | None:
        # Many part starts can end at one quote: read the blanks after it once.
        if part_end not in self._spaced:
            self._spaced[part_end] = _after(_SPACES, self._text, part_end)
        return self._ends[have].get(self._spaced[part_end])

    def _after_part(self, body: int, have: int) -> int | None:
        """Try every way one part can be read at `body`, in the pattern's order."""
        text = self._text
        quote = text[body]
        triple = text.startswith(quote * 3, body)
        if triple:
            stop = self._literals.first_stop(body + 3, quote * 3)
            if stop is not None:
                end = self._following(stop + 3, have)
                if end is not None:
                    return end
        stop = self._literals.first_stop(body + 1, quote)
        if stop is not None:
            end = self._following(stop + 1, have)
            if end is not None:
                return end
        if not triple:
            return None
        closer = "\\" + quote * 3
        return _walk(
            text,
            body + 3,
            quote * 3,
            self._escaped.setdefault((quote, have), {}),
            None,
            lambda at: (
                self._following(at + 4, have) if text.startswith(closer, at) else None
            ),
        )


def _after(pattern: re.Pattern[str], text: str, position: int) -> int:
    match = pattern.match(text, position)
    return position if match is None else match.end()


def _name_led(
    text: str, complete: Callable[[re.Match[str]], Found | None]
) -> Iterator[Found]:
    """Yield the matches of a pattern that starts with an identifier.

    Only the first character of an identifier is tried: a start further inside it
    ends the identifier at the same place, so it cannot do better.
    """
    position = 0
    while name := _IDENTIFIER.search(text, position):
        found = complete(name)
        if found is None:
            position = name.end()
        else:
            yield found
            position = found.end()


def _assigned_at(text: str, name_end: int, stops: list[int]) -> int | None:
    """Find the `=` of `name = value`, allowing a `: annotation` before it."""
    position = _after(_BLANKS, text, name_end)
    if text.startswith(":", position):
        index = bisect_left(stops, position + 1)
        if index == len(stops):
            return None
        stop = stops[index]
        return stop if stop >= position + 2 and text[stop] == "=" else None
    return position if text.startswith("=", position) else None


def _assigned(text: str, value_at: Callable[[int], _Value | None]) -> Iterator[Found]:
    """Yield `name = value` matches, reading each value once however many names share it."""
    stops = [match.start() for match in _ASSIGNMENT_STOP.finditer(text)]
    values: dict[int, tuple[int, _Value | None]] = {}

    def complete(name: re.Match[str]) -> Found | None:
        equals = _assigned_at(text, name.end(), stops)
        if equals is None:
            return None
        if equals not in values:
            start = _after(_BLANKS, text, equals + 1)
            values[equals] = start, value_at(start)
        start, value = values[equals]
        if value is None:
            return None
        end, spans = value
        lhs = (name.start(), start)
        return Found(
            text, name.start(), end, {**spans, "lhs": lhs, "name": name.span()}
        )

    return _name_led(text, complete)


def find_concatenations(text: str) -> Iterator[Found]:
    """Yield `name = ("..." "...")` with two or more literals."""
    parts: _Parts | None = None

    def value_at(position: int) -> _Value | None:
        nonlocal parts
        bracket = _OPEN_BRACKET.match(text, position)
        if bracket is None:
            return None
        parts = parts or _Parts(text)
        body = bracket.end()
        end = parts.end(body)
        if end is None:
            return None
        return end, {
            "before": (position, body),
            "parts": (body, end - 1),
            "after": (end - 1, end),
        }

    return _assigned(text, value_at)


def find_assignments(text: str) -> Iterator[Found]:
    """Yield `name = "literal"`, with or without an annotation."""
    return _assigned(text, _Literals(text).at)


def find_comparisons(text: str) -> Iterator[Found]:
    """Yield `name == "literal"` and `name != "literal"`."""
    literals = _Literals(text)

    def complete(name: re.Match[str]) -> Found | None:
        operator = _COMPARES.match(text, name.end())
        value = None if operator is None else literals.at(operator.end())
        if operator is None or value is None:
            return None
        end, spans = value
        return Found(
            text,
            name.start(),
            end,
            {**spans, "name": name.span(), "operator": operator.span()},
        )

    return _name_led(text, complete)


def find_subscripts(text: str) -> Iterator[Found]:
    """Yield `target["key"] = "literal"`; the key may hold anything."""
    literals = _Literals(text)
    closers: dict[str, list[int]] = {}
    values: dict[int, _Value] = {}

    def value_after(closing_quote: int) -> _Value | None:
        bracket = _SUBSCRIPT_CLOSE.match(text, closing_quote + 1)
        separator = None if bracket is None else _EQUALS.match(text, bracket.end())
        value = None if separator is None else literals.at(separator.end())
        if separator is None or value is None:
            return None
        end, spans = value
        return end, {**spans, "separator": separator.span()}

    def closing(quote: str) -> list[int]:
        """List, once per quote, every position where such a key can close."""
        if quote not in closers:
            closers[quote] = []
            for match in re.finditer(quote, text):
                value = value_after(match.start())
                if value is not None:
                    closers[quote].append(match.start())
                    values[match.start()] = value
        return closers[quote]

    def complete(name: re.Match[str]) -> Found | None:
        bracket = _SUBSCRIPT_OPEN.match(text, name.end())
        if bracket is None or not _QUOTE_CHAR.match(text, bracket.end()):
            return None
        opening = bracket.end()
        candidates = closing(text[opening])
        index = bisect_left(candidates, opening + 1)
        if index == len(candidates):
            return None
        close = candidates[index]
        end, spans = values[close]
        return Found(
            text,
            name.start(),
            end,
            {
                **spans,
                "target": name.span(),
                "key_quote": (opening, opening + 1),
                "key": (opening + 1, close),
            },
        )

    return _name_led(text, complete)


def _pairs(text: str, separator: re.Pattern[str]) -> Iterator[Found]:
    """Yield `"key" <separator> "literal"`."""
    literals = _Literals(text)
    memos: dict[str, dict[int, _Value | None]] = {"'": {}, '"': {}}

    def rest(after_key: int) -> _Value | None:
        between = separator.match(text, after_key)
        value = None if between is None else literals.at(between.end())
        if between is None or value is None:
            return None
        end, spans = value
        return end, {**spans, "separator": between.span()}

    position = 0
    while quote := _QUOTE_CHAR.search(text, position):
        start = quote.start()
        found = _walk(
            text,
            start + 1,
            text[start],
            memos[text[start]],
            lambda stop: rest(stop + 1),
            lambda escaped: rest(escaped + 2),
        )
        if found is None:
            position = start + 1
            continue
        position, spans = found
        key = (start + 1, spans["separator"][0] - 1)
        yield Found(
            text,
            start,
            position,
            {**spans, "key_quote": (start, start + 1), "key": key},
        )


def find_mappings(text: str) -> Iterator[Found]:
    """Yield `"key": "literal"`."""
    return _pairs(text, _COLON)


def find_sequence_pairs(text: str) -> Iterator[Found]:
    """Yield `"key", "literal"`."""
    return _pairs(text, _COMMA)


def find_literals(text: str) -> Iterator[Found]:
    """Yield every string literal, wherever its quote is."""
    literals = _Literals(text)
    position = 0
    while quote := _QUOTE_CHAR.search(text, position):
        at = quote.start()
        # The leftmost start wins, so a prefix before the quote is tried first. A
        # shorter prefix reaches the same quote and cannot succeed where it failed.
        start = next(
            start
            for start in range(max(position, at - 2), at + 1)
            if (opening := _OPENING.match(text, start)) and opening.end() == at
        )
        value = literals.at(start)
        if value is None:
            position = at + 1
            continue
        position, spans = value
        yield Found(text, start, position, spans)


def find_url_credentials(text: str) -> Iterator[re.Match[str]]:
    """Yield `scheme://user:password@`, trying each run of scheme characters once."""
    position = 0
    while run := _SCHEME_RUN.search(text, position):
        letter = _LETTER.search(text, run.start(), run.end())
        match = None if letter is None else _URL_CREDENTIAL.match(text, letter.start())
        if match is None:
            position = run.end()
        else:
            position = match.end()
            yield match


def _lines(text: str) -> Iterator[tuple[int, int]]:
    """Yield where each `\\n`-separated line starts and where its text stops."""
    start = 0
    while True:
        stop = _LINE_BREAK.search(text, start)
        yield start, len(text) if stop is None else stop.start()
        newline = text.find("\n", start)
        if newline < 0:
            return
        start = newline + 1


def _marked(text: str, start: int, stop: int, first: str, second: str) -> bool:
    """Report whether a line holds `first` and, after it, `second`."""
    found = text.find(first, start, stop)
    return found >= 0 and text.find(second, found + len(first), stop) >= 0


def find_pem_blocks(text: str) -> Iterator[Found]:
    """Yield the lines from a private-key BEGIN marker to the next END marker."""
    closing = [
        (start, stop)
        for start, stop in _lines(text)
        if _marked(text, start, stop, "-----END ", "-----")
        and (
            stop == len(text)
            or (stop + 1 == len(text) and text[stop] == "\r")
            or text[stop] == "\n"
            or text.startswith("\r\n", stop)
        )
    ]
    closing_starts = [start for start, _ in closing]
    position = 0
    for start, stop in _lines(text):
        if start < position or not _marked(
            text, start, stop, "-----BEGIN ", "PRIVATE KEY-----"
        ):
            continue
        if text.startswith("\r\n", stop):
            body = stop + 2
        elif text.startswith("\n", stop):
            body = stop + 1
        else:
            continue
        index = bisect_left(closing_starts, body)
        if index == len(closing):
            return
        position = closing[index][1]
        yield Found(text, start, position, {})


def find_inline_key_end(value: str, names: re.Pattern[str]) -> int | None:
    """Return where the first `key=` or `key:` naming one of `names` ends."""
    for run in _KEY_RUN.finditer(value):
        if names.search(value, run.start(), run.end()):
            separator = _KEY_SEPARATOR.match(value, run.end())
            if separator is not None:
                return separator.end()
    return None

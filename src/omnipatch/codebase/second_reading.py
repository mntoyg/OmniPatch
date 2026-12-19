"""Read a text the way Python does, and hide what the passes left visible.

OP-75. The redaction passes pair quote characters without knowing whether a quote
opens a string. An apostrophe in a comment, or a string that ends in `password = `,
pairs with the opening quote of a later literal and leaves that literal readable.

Changing how the passes pair would hide less on some texts, so their output stays as
it is. They are run again over readings in which every quote pairs as Python pairs it,
and a line holding anything a reading hides that the passes left visible becomes the
marker. A line of the result is therefore the passes' line or the marker alone.
"""

import re
from bisect import bisect_right
from collections.abc import Callable, Iterable
from os.path import commonprefix
from typing import Protocol, TypeVar


class _Match(Protocol):
    def start(self) -> int: ...

    def end(self) -> int: ...

    def group(self) -> str: ...


_Found = TypeVar("_Found", bound=_Match)


_CONTINUATION = re.compile(r"\\?(?:\r\n|\r|\n)")


def _continues(text: str, at: int) -> bool:
    """Report whether the character is a backslash that ends its line."""
    return text[at] == "\\" and text[at + 1 : at + 2] in ("\r", "\n")


def _sources(before: str, after: str, marker: str) -> list[int | None] | None:
    """Say which character of `before` each character of `after` is, if any.

    Line breaks are left out: a replacement moves them behind its marker, and none
    can be part of what a reading is looking for. Every other piece between markers
    must be found in order, the first and last at the ends; a piece takes its
    earliest place, which can only understate what was removed. `None` means the
    rewrite cannot be followed.
    """
    repeated = len(after) - len(before)
    if after.endswith(before) and after[:repeated] == before[:repeated]:
        # A value that already holds the marker comes back behind a second copy of
        # its own prefix. Both copies stand for the same characters: a value is gone
        # only when no copy shows it.
        return [*range(repeated), *range(len(before))]
    kept = [at for at, character in enumerate(before) if character not in "\r\n"]
    text = "".join(before[at] for at in kept)
    # A backslash that ends a line is part of its break: a one-line quote keeps a line
    # only that way, so a replacement may add one where the text had none.
    pieces = [_CONTINUATION.sub("", piece) for piece in after.split(marker)]
    places: list[int | None] = []
    position = 0
    for index, piece in enumerate(pieces):
        if index:
            places += [None] * len(marker)
        if index == 0:
            # The cut inside a literal keeps a scheme word and moves it to the front.
            start = len(commonprefix((text, piece)))
            places += kept[:start]
            piece = piece[start:]
            found = text.find(piece, start)
        elif index == len(pieces) - 1:
            end = len(text) - len(piece)
            found = end if end >= position and text.endswith(piece) else -1
        else:
            found = text.find(piece, position)
        if found < 0:
            return None
        places += kept[found : found + len(piece)]
        position = found + len(piece)
    placed = iter(places)
    return [
        None if character in "\r\n" or _continues(after, at) else next(placed)
        for at, character in enumerate(after)
    ]


class Trace:
    """A text under redaction, and where each of its characters came from."""

    def __init__(self, text: str, marker: str) -> None:
        self.text = text
        self.marker = marker
        # Set when a rewrite could not be followed, so `hidden` cannot be trusted.
        self.lost = False
        self._length = len(text)
        self._origins: list[int | None] | None = None

    def replace(
        self, matches: Iterable[_Found], replacement: Callable[[_Found], str]
    ) -> None:
        """Do what `substitute` does, remembering what each replacement removed."""
        pieces: list[str] = []
        origins: list[int | None] = []
        current = self._origins
        copied = 0
        for match in matches:
            before = match.group()
            after = replacement(match)
            if after == before:
                continue
            if current is None:
                current = list(range(self._length))
            start = match.start()
            sources = _sources(before, after, self.marker)
            if sources is None:
                self.lost = True
                sources = [None] * len(after)
            pieces += (self.text[copied:start], after)
            origins += current[copied:start]
            origins += [
                None if source is None else current[start + source]
                for source in sources
            ]
            copied = match.end()
        if current is not None and pieces:
            self.text = "".join(pieces) + self.text[copied:]
            self._origins = origins + current[copied:]

    def origins(self) -> list[int | None]:
        """Say which character of the first text each character of this one is."""
        if self._origins is None:
            return list(range(self._length))
        return self._origins

    def hidden(self) -> set[int]:
        """Positions of the first text that are no longer in this one."""
        if self._origins is None:
            return set()
        return set(range(self._length)).difference(self._origins)


# A comment or a string literal, as Python's tokenizer delimits them. A literal that
# is never closed runs to the end of its line, or of the text if it is triple-quoted.
# Known limit: a 3.12 f-string that nests its own quote is read as two literals.
_ESCAPE = r"\\(?:\r\n|.)"
TOKEN = re.compile(
    r"(?P<comment>#[^\r\n]*)"
    rf"|(?P<triple>'''|\"\"\")(?P<long>(?:{_ESCAPE}|(?!(?P=triple)).)*?)"
    r"(?:(?P=triple)|\Z)"
    rf"|'(?P<single>(?:{_ESCAPE}|[^'\\\r\n])*)'?"
    rf'|"(?P<double>(?:{_ESCAPE}|[^"\\\r\n])*)"?',
    re.DOTALL,
)
_BODIES = ("long", "single", "double")
# Private-use stand-ins of the same length, so positions do not move.
_IN_COMMENT = str.maketrans("'\"", "")
# Separators too: without them a string ending in `password = ` offers no value.
_IN_STRING = str.maketrans("'\"=:,", "")
_UNIMPORTANT = frozenset(" \t\r\n\f\v'\"")


def _only_real_quotes(token: re.Match[str]) -> str:
    """Blank out every quote that neither opens nor closes a string."""
    whole = token.group()
    if token["comment"] is not None:
        return whole.translate(_IN_COMMENT)
    name = next(name for name in _BODIES if token[name] is not None)
    start = token.start(name) - token.start()
    end = token.end(name) - token.start()
    return whole[:start] + whole[start:end].translate(_IN_STRING) + whole[end:]


def _hidden_by_a_reading(
    text: str, passes: Callable[[str], Trace]
) -> tuple[set[int], bool]:
    """Collect what the passes hide when no quote can be paired wrongly.

    The first reading is the whole text, for a literal hidden because of the code
    around it. The second is each literal and comment alone, for what is hidden
    because of its own contents. The flag says a reading could not be followed.
    """
    reading = passes(TOKEN.sub(_only_real_quotes, text))
    hidden, lost = reading.hidden(), reading.lost
    for token in TOKEN.finditer(text):
        offset = token.start()
        reading = passes(token.group())
        hidden.update(offset + at for at in reading.hidden())
        lost = lost or reading.lost
    return hidden, lost


def _every_line(text: str, marker: str) -> str:
    return "\n".join(
        marker + ("\r" if line.endswith("\r") else "") if line else line
        for line in text.split("\n")
    )


def hide_exposed_lines(text: str, result: Trace, passes: Callable[[str], Trace]) -> str:
    """Return the result, with the marker for each line that still shows too much."""
    marker = result.marker
    try:
        hidden, lost = _hidden_by_a_reading(text, passes)
    except (RecursionError, MemoryError):
        # A text the second reading cannot finish has not been shown to be safe.
        return _every_line(text, marker)
    if lost or result.lost:
        return _every_line(text, marker)
    exposed = {at for at in hidden - result.hidden() if text[at] not in _UNIMPORTANT}
    if not exposed:
        return result.text

    breaks = [found.start() for found in re.finditer("\n", text)]
    lines = result.text.split("\n")
    if len(lines) != len(breaks) + 1:
        # The passes dropped a line, so theirs no longer line up with the text's.
        return _every_line(text, marker)
    for number in {bisect_right(breaks, at - 1) for at in exposed}:
        lines[number] = marker + ("\r" if lines[number].endswith("\r") else "")
    return "\n".join(lines)

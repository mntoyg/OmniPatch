"""Keep a patch verdict independent of scanner suppression comments."""

import codecs
import difflib
import io
import re
import tokenize

# Mirrors bandit.core.manager.NOSEC_COMMENT (case-sensitive, searched inside a comment).
_SUPPRESSION = re.compile(r"#\s*nosec")


def _suppression_comments(source: str) -> list[tokenize.TokenInfo]:
    """Comment tokens Bandit would honour. Tokenized from bytes, as Bandit does."""
    found: list[tokenize.TokenInfo] = []
    reader = io.BytesIO(source.encode("utf-8")).readline
    try:
        for token in tokenize.tokenize(reader):
            if token.type == tokenize.COMMENT and _SUPPRESSION.search(token.string):
                found.append(token)
    except (tokenize.TokenError, SyntaxError, LookupError, UnicodeError):
        # Bandit keeps what it collected before the failure and then either parses the
        # file without it or reports the file as skipped, which fails the verdict.
        pass
    return found


def is_utf8_source(source: str) -> bool:
    """True when the file's declared encoding is the one it is read and written in.

    Any other coding cookie makes the scanner decode different text from the text
    judged here, so comment columns, and with them the verdict, cannot be trusted.
    """
    try:
        reader = io.BytesIO(source.encode("utf-8")).readline
        encoding, _ = tokenize.detect_encoding(reader)
        return codecs.lookup(encoding).name in {"utf-8", "utf-8-sig"}
    except (SyntaxError, LookupError, UnicodeError):
        return False


def neutralize_suppressions(source: str) -> str:
    """Return the source with every honoured suppression comment made inert."""
    # The tokenizer strips a byte-order mark, so its columns do not count it.
    mark = "\ufeff" if source.startswith("\ufeff") else ""
    body = source[len(mark) :]
    lines = body.split("\n")
    for token in _suppression_comments(body):
        row, start = token.start
        end = token.end[1]
        line = lines[row - 1]
        inert = token.string.replace("nosec", "no-sec")
        lines[row - 1] = line[:start] + inert + line[end:]
    return mark + "\n".join(lines)


def adds_suppression(original: str, patched: str) -> bool:
    """True when an inserted or changed line carries a suppression comment."""
    suppressed = {token.start[0] for token in _suppression_comments(patched)}
    if not suppressed:
        return False
    matcher = difflib.SequenceMatcher(
        a=original.split("\n"), b=patched.split("\n"), autojunk=False
    )
    return any(
        row in suppressed
        for tag, _, _, start, end in matcher.get_opcodes()
        if tag in ("insert", "replace")
        for row in range(start + 1, end + 1)
    )

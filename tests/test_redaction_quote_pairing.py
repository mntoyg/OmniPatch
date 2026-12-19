"""A quote that opens nothing must not decide what a later literal hides.

Every value here is a self-labelling fixture, not a credential.
"""

import random
import re
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath

import pytest

from omnipatch.codebase import redaction, second_reading
from omnipatch.codebase.ast_tools import extract_context
from omnipatch.codebase.redaction import redact
from omnipatch.models import Finding, Severity

FIRST = "FIXTURE_VALUE_ONE"
SECOND = "FIXTURE_VALUE_TWO"

SHAPES = {
    "comment-comparison": f"# if token == 'x\npassword = '{FIRST}'\n",
    "comment-concatenation": f"# token == 'x\npwd = ('{FIRST}' '{SECOND}')\n",
    "comment-assignment": f"# token = 'x\npassword = '{FIRST}'\n",
    "comment-ordinary-name": f"# a = 'x\npassword = '{FIRST}'\n",
    "comment-mapping": f'# "a": "x\nd = {{"password": "{FIRST}"}}\n',
    "comment-subscript": f"# d['token'] = 'x\npassword = '{FIRST}'\n",
    "comment-apostrophe": f"# don't\ndsn = 'Server=a;pwd={FIRST}'\n",
    "string-ends-with-key": f'log("password = " + user)\ndb_password = "{FIRST}"\n',
    "string-ends-with-compare": f'msg = "token == " + t\npassword = "{FIRST}"\n',
    "string-holds-quote": f"msg = \"token == '\"\npassword = '{FIRST}'\n",
}


@pytest.mark.parametrize("source", SHAPES.values(), ids=SHAPES)
def test_unpaired_quote_does_not_expose_a_later_literal(source: str) -> None:
    compile(source, "<shape>", "exec")

    redacted = redact(source)

    assert FIRST not in redacted
    assert SECOND not in redacted
    assert redacted.count("\n") == source.count("\n")


def assert_only_hides_more(source: str) -> None:
    """Each line is what the passes alone give, or the bare marker."""
    trace = redaction._apply_passes(source)
    before = trace.text.split("\n")
    passes_result = redaction._redact_by_passes(source, trace)
    marker = redaction.REDACTION_MARKER
    shown = iter("".join(passes_result.replace(marker, "\0").split()))
    final = "".join(redact(source).replace(marker, "\0").split())
    assert all(c == "\0" or c in shown for c in final), repr(source)
    after = passes_result.split("\n")
    if len(before) != len(after):
        assert {line.rstrip("\r") for line in after} <= {
            "",
            redaction.REDACTION_MARKER,
        }
        return
    for old, new in zip(before, after, strict=True):
        assert new == old or new.rstrip("\r") == redaction.REDACTION_MARKER


@pytest.mark.parametrize("source", SHAPES.values(), ids=SHAPES)
def test_second_reading_only_hides_more(source: str) -> None:
    assert_only_hides_more(source)
    assert_only_hides_more(source.replace("\n", "\r\n"))


def test_second_reading_only_hides_more_on_random_text() -> None:
    pieces = ["password", "token", "x", " ", "=", "==", ":", ",", "'", '"', "'''", "#"]
    pieces += ["(", ")", "[", "]", "{", "}", "+", "\\", "\n", "\r\n", "pwd=", "Bearer "]
    generator = random.Random(75)
    for _ in range(4000):
        source = "".join(generator.choices(pieces, k=generator.randint(1, 40)))
        assert_only_hides_more(source)


@pytest.mark.parametrize(
    "source",
    [
        'password = "FIXTURE_VALUE_ONE"\n',
        'headers = {"Authorization": "Bearer FIXTURE_VALUE_ONE"}\n',
        'dsn = "Server=a;pwd=FIXTURE_VALUE_ONE"  # don\'t log this\n',
        '"""It\'s a docstring."""\nvalue = compute("a, b")\n',
    ],
)
def test_well_paired_source_is_redacted_as_before(source: str) -> None:
    assert redact(source) == redaction._apply_passes(source).text


def test_a_reading_that_cannot_finish_hides_every_line() -> None:
    def fail(text: str) -> second_reading.Trace:
        raise RecursionError

    source = "a = 'b'\r\nc = 1\n"
    trace = second_reading.Trace(source, redaction.REDACTION_MARKER)

    hidden = second_reading.hide_exposed_lines(source, trace, fail)

    marker = redaction.REDACTION_MARKER
    assert hidden == f"{marker}\r\n{marker}\n"


HOSTILE = {
    "shared-closing-quote": lambda n: "x=(" + "\\'" * (n // 4) + "'" + "\n" * (n // 2),
    "literals-on-one-line": lambda n: "'a' " * (n // 4),
    "exposures-on-one-line": lambda n: 'log("password = "); ' * (n // 20),
    "exposures-on-many-lines": lambda n: "# '\npwd = 'a'\n" * (n // 14),
    "comment-quotes": lambda n: "#'" * (n // 2),
    "triple-quotes": lambda n: "'''" * (n // 3),
    "backslashes": lambda n: "'" + "\\" * n,
    "concatenation-openings": lambda n: "x = (" + "'''\\'''" * (n // 8),
}


@pytest.mark.parametrize("build", HOSTILE.values(), ids=HOSTILE)
def test_hostile_text_of_64_kb_finishes_quickly(build: Callable[[int], str]) -> None:
    source = build(65_536)

    started = time.perf_counter()
    redact(source)

    assert time.perf_counter() - started < 8.0


@pytest.mark.parametrize(
    "source",
    [
        "x = '''pwd=token\nFIXTURE_VALUE_ONE'''\n",
        "x = '''a\npwd=FIXTURE_VALUE_ONE'''\n",
        "# don't\nx = 'password = '\n",
        "# don't\nhost = 1\npwd: q isn't\n",
        'env[\n    "token"\n] = "FIXTURE_VALUE_ONE"\n',
    ],
    ids=[
        "scheme-word-before-newline",
        "newline-before-the-key",
        "mispaired-value",
        "cut-after-a-newline-that-cannot-parse",
        "subscript-over-lines",
    ],
)
def test_passes_keep_the_line_count(source: str) -> None:
    assert redaction._apply_passes(source).text.count("\n") == source.count("\n")


# Review finding: the passes rewrote a spaced subscript, so the text in between was
# counted as removed and the line that still showed a value was left alone.
_SPACED = {
    "multi-line": 'user = env[\n    "token"\n]\n',
    "padded": 'user = env[ "token" ]\n',
}
_AFTER = {
    "string-ends-with-key": f'log("password = " + user)\ndb_password = "{FIRST}"\n',
    "string-ends-with-compare": f'msg = "token == " + u\npassword = "{FIRST}"\n',
    "comment-assignment": f"# token = 'x\npassword = '{FIRST}'\n",
}


@pytest.mark.parametrize("tail", _AFTER.values(), ids=_AFTER)
@pytest.mark.parametrize("head", _SPACED.values(), ids=_SPACED)
def test_a_spaced_subscript_does_not_hide_an_exposure(head: str, tail: str) -> None:
    source = head + tail + 'cfg["name"] = "app"\n'
    compile(source, "<shape>", "exec")

    redacted = redact(source)

    assert FIRST not in redacted
    assert redacted.count("\n") == source.count("\n")


def test_a_backslash_continued_crlf_string_is_read_as_one_literal() -> None:
    source = f'x = "a\\\r\nb"; log("password = "); db_password = "{FIRST}"\r\n'
    compile(source, "<shape>", "exec")

    assert FIRST not in redact(source)


def test_text_only_the_second_reading_cannot_parse_still_returns() -> None:
    source = "# don't\n# f\"{" + "-" * 6000 + "1} pwd=abc\"\n# isn't\n"

    assert "abc" not in redact(source)


@pytest.mark.parametrize(
    ("source", "expected_hidden"),
    [
        (f"password = '{FIRST}'", FIRST),
        (f"dsn = 'a;pwd={FIRST}'", FIRST),
        (f"# u://me:{FIRST}@host", FIRST),
    ],
    ids=["assignment", "embedded", "url"],
)
def test_the_trace_names_exactly_what_was_removed(
    source: str, expected_hidden: str
) -> None:
    trace = redaction._apply_passes(source)

    removed = "".join(source[at] for at in sorted(trace.hidden()))

    assert removed == expected_hidden
    assert not trace.lost


def test_a_rewrite_the_trace_cannot_follow_hides_every_line() -> None:
    source = "a = 'b'\nc = 1\n"
    trace = second_reading.Trace(source, redaction.REDACTION_MARKER)
    trace.replace(re.finditer("a = 'b'", source), lambda _: "rewritten")

    hidden = second_reading.hide_exposed_lines(source, trace, redaction._apply_passes)

    assert trace.lost
    marker = redaction.REDACTION_MARKER
    assert hidden == f"{marker}\n{marker}\n"


def test_the_end_of_a_rewrite_is_matched_to_the_end_of_the_match() -> None:
    """The closing `]` also occurs inside what was removed."""
    source = "k=[xx]yy]"
    trace = second_reading.Trace(source, redaction.REDACTION_MARKER)

    trace.replace(
        re.finditer(re.escape(source), source),
        lambda _: f"k=[{redaction.REDACTION_MARKER}]",
    )

    assert "".join(source[at] for at in sorted(trace.hidden())) == "xx]yy"


@pytest.mark.parametrize(
    "source",
    [
        f"'password', '{redaction.REDACTION_MARKER}'\n",
        f'{{"token": "{redaction.REDACTION_MARKER}"}}\n',
        "x = 'pwd=Bearer abc'\nq: \"pwd = x Bearer isn't\"\n",
        "# don't\nabc pwd=Bearer x isn't\n",
    ],
    ids=["pair-repeated", "mapping-repeated", "scheme-kept", "scheme-moved-forward"],
)
def test_the_passes_own_rewrites_can_all_be_followed(source: str) -> None:
    assert not redaction._apply_passes(source).lost


def test_the_trace_is_never_lost_on_random_text() -> None:
    pieces = ["password", "token", "x", " ", "=", ":", ",", "'", '"', "'''", "#", "["]
    pieces += [
        "]",
        "{",
        "}",
        "\n",
        "pwd=",
        "Bearer ",
        "env[\n",
        redaction.REDACTION_MARKER,
    ]
    generator = random.Random(76)
    for _ in range(4000):
        source = "".join(generator.choices(pieces, k=generator.randint(1, 30)))
        assert not redaction._apply_passes(source).lost, repr(source)


def test_a_repeated_prefix_does_not_count_as_removed(tmp_path: Path) -> None:
    """Review finding: B105 redaction leaves a marker, so a later pass repeats it."""
    source = (
        "def load(env, cfg):\n"
        '    u = env["token"]\n'
        "    # token = 'x\n"
        '    z = "[\'"\n'
        f'    h = "Bearer {FIRST}"\n'
        '    cfg["token"] = "FIXTURE_VALUE_TWO"\n'
    )
    compile(source, "<shape>", "exec")
    (tmp_path / "m.py").write_text(source, encoding="utf-8", newline="\n")
    finding = Finding(
        id="repeated-prefix",
        source="bandit",
        rule_id="B105",
        title="t",
        message="m",
        severity=Severity.LOW,
        file=PurePosixPath("m.py"),
        line_start=6,
        line_end=6,
    )

    snippet = extract_context(finding, tmp_path).snippet

    assert FIRST not in snippet
    assert SECOND not in snippet


def test_a_rewrite_that_repeats_its_prefix_keeps_both_copies_visible() -> None:
    """The later copy is redacted; the earlier one still shows the same characters."""
    source = "k='abc' z"
    marker = redaction.REDACTION_MARKER
    trace = second_reading.Trace(source, marker)

    trace.replace(re.finditer(source, source), lambda m: "k='abc' " + m.group())
    last = trace.text.rindex("abc")
    trace.replace(re.compile("abc").finditer(trace.text, last), lambda _: marker)

    assert trace.text == f"k='abc' k='{marker}' z"
    assert trace.hidden() == set()


def test_every_visible_character_is_traced_to_one_like_it() -> None:
    """Only markers and line breaks may be new; anything else is source text.

    A backslash that ends a line counts as part of the break: a one-line quote keeps a
    line only with a continuation.
    """
    marker = redaction.REDACTION_MARKER
    pieces = ["password", "token", "x", " ", "=", "==", ":", ",", "'", '"', "'''"]
    pieces += ["#", "[", "]", "{", "}", "(", ")", "\n", "pwd=", "Bearer ", marker]
    pieces += ["env[\n", "://u:", "@"]
    generator = random.Random(77)
    for _ in range(6000):
        source = "".join(generator.choices(pieces, k=generator.randint(1, 30)))
        trace = redaction._apply_passes(source)
        if trace._origins is None:
            assert trace.text == source
            continue
        in_marker = {
            found.start() + offset
            for found in re.finditer(re.escape(marker), trace.text)
            for offset in range(len(marker))
        }
        for at, (character, origin) in enumerate(
            zip(trace.text, trace._origins, strict=True)
        ):
            if origin is None:
                continuation = character == "\\" and trace.text[at + 1 : at + 2] in (
                    "\r",
                    "\n",
                )
                assert at in in_marker or character in "\r\n" or continuation, repr(
                    source
                )
            else:
                assert source[origin] == character, repr(source)

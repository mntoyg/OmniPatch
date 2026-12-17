"""The linear finders must match exactly what the backtracking patterns matched.

The patterns below are frozen copies of `codebase/redaction.py` at 791c4e7. They are
the oracle for OP-74: the same spans and groups mean `redact()` cannot hide less.
Inputs stay short because the frozen patterns backtrack badly on long ones.
"""

import random
import re
import time
from collections.abc import Iterable
from typing import Any

import pytest

from omnipatch.codebase import literal_matching as linear
from omnipatch.codebase import redaction
from omnipatch.codebase.redaction import redact

NAMES = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "auth",
    "credential",
    "private_key",
    "passphrase",
    "client_secret",
    "access_key",
    "secret_key",
]
IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
PREFIX = r"(?P<prefix>(?i:br|rb|fr|rf|r|u|b|f)?)"
QUOTE = r"(?P<quote>'''|\"\"\"|'|\")"
VALUE_CHAR = r"(?:\\.|(?!(?P=quote))[^\\])"
KEY_CHAR = r"(?:\\.|(?!(?P=key_quote))[^\\])"
VALUE = (
    rf"(?P<value>{VALUE_CHAR}*?(?=(?P=quote))|{VALUE_CHAR}*\\(?=(?P=quote)))"
    r"(?P=quote)"
)
LITERAL = rf"{PREFIX}{QUOTE}{VALUE}"
KEY = (
    rf"(?P<key_quote>['\"])(?P<key>{KEY_CHAR}*(?:\\(?=(?P=key_quote)))?)(?P=key_quote)"
)
PART = (
    r"(?:(?i:br|rb|fr|rf|r|u|b|f))?"
    r"(?:'''(?:\\.|(?!''')[^\\])*?'''|"
    r"\"\"\"(?:\\.|(?!\"\"\")[^\\])*?\"\"\"|"
    r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"|"
    r"'''(?:\\.|(?!''')[^\\])*\\'''|"
    r"\"\"\"(?:\\.|(?!\"\"\")[^\\])*\\\"\"\")"
)
ASSIGNED = rf"(?P<lhs>(?P<name>{IDENTIFIER})[ \t]*(?::[^=\r\n]+)?[ \t]*=[ \t]*)"

FROZEN = {
    "concatenations": (
        ASSIGNED + rf"(?P<before>\([ \t]*)(?P<parts>(?:{PART}\s*){{2,}})(?P<after>\))",
        ("lhs", "name", "before", "parts", "after"),
    ),
    "assignments": (ASSIGNED + LITERAL, ("lhs", "name", "prefix", "quote", "value")),
    "comparisons": (
        rf"(?P<name>{IDENTIFIER})(?P<operator>\s*(?:==|!=)\s*){LITERAL}",
        ("name", "operator", "prefix", "quote", "value"),
    ),
    "subscripts": (
        (
            rf"(?P<target>{IDENTIFIER})\[\s*(?P<key_quote>['\"])(?P<key>.*?)"
            rf"(?P=key_quote)\s*\](?P<separator>\s*=\s*){LITERAL}"
        ),
        ("target", "key_quote", "key", "separator", "prefix", "quote", "value"),
    ),
    "mappings": (
        KEY + r"(?P<separator>\s*:\s*)" + LITERAL,
        ("key_quote", "key", "separator", "prefix", "quote", "value"),
    ),
    "sequence_pairs": (
        KEY + r"(?P<separator>\s*,\s*)" + LITERAL,
        ("key_quote", "key", "separator", "prefix", "quote", "value"),
    ),
    "literals": (LITERAL, ("prefix", "quote", "value")),
    "url_credentials": (
        (
            r"(?P<prefix>[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:)"
            r"(?P<password>[^@/\s?#]+)(?P<suffix>@)"
        ),
        ("prefix", "password", "suffix"),
    ),
    "pem_blocks": (
        (
            r"(?ms)^[^\r\n]*-----BEGIN [^\r\n]*PRIVATE KEY-----[^\r\n]*"
            r"(?:\r?\n|$).*?^[^\r\n]*-----END [^\r\n]*-----[^\r\n]*(?=\r?$)"
        ),
        (),
    ),
}

QUOTES = ["'", '"', "'''", '"""', "\\", "\\'''", '\\"', "\\'"]
NOISE = [" ", "\n", "\r\n", "\t", "#", "a", "r", "br", "f", "1", ".", "_"]
VOCABULARY = {
    "concatenations": ["x = (", "pwd: str = (", ")", "("],
    "assignments": ["x = ", "a.b", ":", "=", "==", "pwd", " = "],
    "comparisons": ["x", "==", "!=", "=", "!", "a.b"],
    "subscripts": ["d['", "'] = '", 'd["', '"] = "', "d[", "]", " = ", "=", "k"],
    "mappings": [":", " : ", "k", ",", "{", "}"],
    "sequence_pairs": [",", " , ", "k", ":", "(", ")"],
    "literals": ["x", "=", "R", "F", "u"],
    "url_credentials": ["x://u:", "p@", "://", ":", "@", "/", "x", "+", "?"],
    "pem_blocks": [
        "-----BEGIN PRIVATE KEY-----\n",
        "-----END K-----\n",
        "-----END K-----",
        "-----BEGIN ",
        "-----END ",
        "PRIVATE KEY-----",
        "-----",
        "X",
        "\r",
        "\n",
    ],
}


def _flags(family: str) -> int:
    return 0 if family in {"url_credentials", "pem_blocks"} else re.DOTALL


def describe(matches: Iterable[Any], names: tuple[str, ...]) -> list[tuple[Any, ...]]:
    return [
        (m.start(), m.end(), m.group(), *(m.group(name) for name in names))
        for m in matches
    ]


def generated(family: str, count: int) -> Iterable[str]:
    rng = random.Random(f"op74-{family}")
    own = VOCABULARY[family]
    pool = own * 4 + QUOTES * 2 + NOISE
    for _ in range(count):
        head = rng.choice(own) if rng.random() < 0.5 else ""
        yield head + "".join(rng.choice(pool) for _ in range(rng.randint(1, 18)))


@pytest.mark.parametrize("family", sorted(FROZEN))
def test_finder_matches_what_the_frozen_pattern_matched(family: str) -> None:
    pattern, names = FROZEN[family]
    frozen = re.compile(pattern, _flags(family))
    matched = 0
    for text in generated(family, 6000):
        expected = describe(frozen.finditer(text), names)
        assert describe(getattr(linear, f"find_{family}")(text), names) == expected, (
            repr(text)
        )
        matched += bool(expected)

    assert matched > 50, "the generator must actually exercise the pattern"


@pytest.mark.parametrize(
    ("family", "text"),
    [
        ("mappings", "'a\\' : \"x\""),
        ("mappings", "'a\\': 'b\\' , 'c' : 'd'"),
        ("sequence_pairs", "('k\\', 'v\\')"),
        ("literals", "'''abc\\'''"),
        ("literals", "'''abc'"),
        ("concatenations", "x = ('''a''' '''b\\''')"),
        ("concatenations", "x = ('''''' 'a')"),
        ("concatenations", "x = ('a' 'b') y = ('c' 'd')"),
        ("concatenations", "# x = ('\npwd = ('a' 'b')"),
        ("assignments", "a: b: c = 'd'"),
        ("assignments", "a: == 'd'"),
        ("comparisons", "1abc.2de == 'f'"),
        ("pem_blocks", "-----BEGIN PRIVATE KEY-----\r\nx\r\n-----END K-----\r\n"),
        ("pem_blocks", "-----BEGIN PRIVATE KEY-----\rx\n-----END K-----"),
        ("pem_blocks", "-----BEGIN PRIVATE KEY-----\nx\n-----END K-----\r"),
    ],
)
def test_finder_matches_the_frozen_pattern_on_known_edges(
    family: str, text: str
) -> None:
    pattern, names = FROZEN[family]
    expected = describe(re.compile(pattern, _flags(family)).finditer(text), names)

    assert describe(getattr(linear, f"find_{family}")(text), names) == expected


# The order of the passes at 791c4e7. Each one reads what the one before it wrote.
FROZEN_PASSES = (
    ("pem_blocks", redaction._redact_pem),
    ("mappings", redaction._redact_mapping_value),
    ("subscripts", redaction._redact_subscript_value),
    ("comparisons", redaction._redact_comparison_value),
    ("concatenations", redaction._redact_concatenation),
    ("assignments", redaction._redact_assignment),
    ("url_credentials", redaction._redact_url_password),
    ("sequence_pairs", redaction._redact_sequence_pair),
    ("literals", redaction._redact_embedded_literal),
)


def _frozen_redact(text: str) -> str:
    for family, replace in FROZEN_PASSES:
        text = re.compile(FROZEN[family][0], _flags(family)).sub(replace, text)
    for shape in redaction._SHAPE_PATTERNS:
        text = shape.sub(redaction.REDACTION_MARKER, text)
    return text


def _assert_frozen_passes(text: str, expected: str) -> int:
    """The passes give the frozen output; OP-75 may only turn a line into the marker.

    Returns how many lines it turned.
    """
    trace = redaction._apply_passes(text)
    assert trace.text == expected, repr(text)
    before = expected.split("\n")
    passes_result = redaction._redact_by_passes(text, trace)
    marker = redaction.REDACTION_MARKER
    shown = iter("".join(passes_result.replace(marker, "\0").split()))
    final = "".join(redact(text).replace(marker, "\0").split())
    assert all(c == "\0" or c in shown for c in final), repr(text)
    after = passes_result.split("\n")
    if len(before) != len(after):
        assert {line.rstrip("\r") for line in after} <= {
            "",
            redaction.REDACTION_MARKER,
        }, repr(text)
        return len(after)
    for old, new in zip(before, after, strict=True):
        assert new == old or new.rstrip("\r") == redaction.REDACTION_MARKER, repr(text)
    return sum(old != new for old, new in zip(before, after, strict=True))


# One input for each pair of neighbouring passes whose output changes if they swap.
@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN PRIVATE KEY-----\n'token': '''-----END K-----\n'''",
        "d['pwd'] = 'password': \"a\"",
        "d[''token == \"' '] = \"token\": ",
        'pwd = (")\'token == "\' d[\'"")',
        '\'pwd://u:="""@',
        "('pwd', \"x://u:'abc\"'@",
        '"-----BEGIN PRIVATE KEY-----\\n", "Bearer ="',
    ],
    ids=[
        "pem-before-mappings",
        "mappings-before-subscripts",
        "subscripts-before-comparisons",
        "comparisons-before-concatenations",
        "assignments-before-urls",
        "urls-before-sequence-pairs",
        "sequence-pairs-before-literals",
    ],
)
def test_passes_still_read_each_other_in_the_frozen_order(text: str) -> None:
    _assert_frozen_passes(text, _frozen_redact(text))


@pytest.mark.filterwarnings("ignore:invalid escape sequence:DeprecationWarning")
def test_redact_as_a_whole_matches_the_frozen_passes_on_mixed_text() -> None:
    pool = [
        *QUOTES,
        "password",
        "token",
        "x",
        " = ",
        " == ",
        "(",
        ")",
        " ",
        "\n",
        ": ",
        ", ",
        "[",
        "]",
        "#",
        "v1",
        "://u:",
        "@",
        "Bearer ",
        "sk-abcdefgh12",
    ]
    rng = random.Random("op74-whole")
    changed = turned = 0
    for _ in range(20_000):
        text = "".join(rng.choice(pool) for _ in range(rng.randint(3, 24)))
        expected = _frozen_redact(text)

        turned += _assert_frozen_passes(text, expected)
        changed += expected != text

    assert changed > 1000
    # 422 of about 30,000 lines when written: more means OP-75 over-redacts more.
    assert turned < 500


def test_inline_key_end_matches_the_frozen_search() -> None:
    frozen = re.compile(
        rf"(?i)(?P<key>[A-Za-z0-9_.-]*(?:{'|'.join(map(re.escape, NAMES))})"
        r"[A-Za-z0-9_.-]*)(?P<sep>\s*[:=]\s*)"
    )
    names = re.compile(f"(?i){'|'.join(map(re.escape, NAMES))}")
    pool = [*NAMES, "a", "-", ".", "_", " ", "\n", ":", "=", "PASS", "Word", "ſ", "K"]
    rng = random.Random("op74-inline")
    matched = 0
    for _ in range(6000):
        text = "".join(rng.choice(pool) for _ in range(rng.randint(1, 10)))
        hit = frozen.search(text)
        assert linear.find_inline_key_end(text, names) == (
            None if hit is None else hit.end()
        ), repr(text)
        matched += hit is not None

    assert matched > 50


def _repeated(unit: str, size: int = 64_000) -> str:
    return unit * (size // len(unit))


@pytest.mark.parametrize(
    "text",
    [
        "password = (" + _repeated("'''\\'''") + " z",
        "password = (" + _repeated("'''a''' ") + "z",
        "password = ('''" + _repeated("a\\''' ") + "z",
        _repeated("a"),
        _repeated("a."),
        _repeated("auth"),
        _repeated("password: "),
        _repeated("a: "),
        _repeated("a:") + "=" + _repeated(" "),
        '"' + _repeated("password: ") + '"',
        '"' + _repeated("Authorization: Bearer ") + '"',
        '"' + _repeated("auth") + '"',
        "x = " + _repeated('\\"'),
        "'" + _repeated("\\'"),
        _repeated('a["'),
        _repeated('a["x" '),
        _repeated("a://"),
        _repeated("a") + "://",
        _repeated("-----BEGIN X PRIVATE KEY-----\n"),
        _repeated("-----BEGIN PRIVATE KEY----- "),
        # Found in review: many part starts end at one quote, before a long blank run.
        "x=(" + _repeated("\\'", 32_000) + "'" + "\n" * 32_000,
    ],
    ids=[
        "ambiguous-triple-parts",
        "triple-parts-unclosed",
        "escaped-triple-closers",
        "identifier-run",
        "dotted-run",
        "key-fragment-run",
        "sensitive-annotations",
        "annotations",
        "annotations-before-one-equals",
        "inline-keys",
        "inline-schemes",
        "inline-key-run",
        "escaped-double-quotes",
        "escaped-key-quotes",
        "open-subscripts",
        "unclosed-subscripts",
        "url-schemes",
        "long-url-scheme",
        "pem-begins",
        "pem-one-line",
        "blank-run-after-shared-quote",
    ],
)
def test_hostile_text_is_redacted_in_bounded_time(text: str) -> None:
    started = time.perf_counter()
    redact(text)

    assert time.perf_counter() - started < 3.0

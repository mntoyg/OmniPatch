"""Guards for any change to how concatenated literals are redacted.

Each text below was left unredacted by an attempted fix for exponential
backtracking, while the current patterns hide it. The backtracking itself is
still open and is recorded here as a strict xfail.
"""

import time

import pytest

from omnipatch.codebase.redaction import redact

DOCSTRINGS = '"""Doc."""\n' * 11
PAIR = '("ZZfirst-half" "ZZsecond-half")'


@pytest.mark.parametrize(
    "text",
    [
        DOCSTRINGS + 'hint = "expected value = ("\npassword = ' + PAIR + "\n",
        DOCSTRINGS + '"""Returns x = ("""\npassword = ' + PAIR + "\n",
        'password = ("""ZZ""")',
        'hint = "token = ("\npassword = "ZZsecret-value"\n',
        'c("token = (", password="ZZsecret-value")\n',
        'hint = "token = ("\npassword = """ZZsecret-value"""\n',
        'print("token = ")\npassword = ' + PAIR + "\n",
        'connect("""\n  host\n""", password=' + PAIR + ")\n",
    ],
    ids=[
        "earlier-string",
        "earlier-docstring",
        "one-triple-quoted-part",
        "plain-assignment-after",
        "same-line-keyword",
        "triple-quoted-after",
        "label-ending-in-equals",
        "after-a-multiline-string",
    ],
)
def test_a_secret_near_a_quoted_opening_is_redacted(text: str) -> None:
    assert "ZZ" not in redact(text)


@pytest.mark.xfail(strict=True, reason="redaction backtracks exponentially")
def test_ambiguous_triple_quotes_are_redacted_in_bounded_time() -> None:
    text = "# x = (" + "'''\\'''" * 26 + " z"

    started = time.perf_counter()
    redact(text)

    assert time.perf_counter() - started < 0.5

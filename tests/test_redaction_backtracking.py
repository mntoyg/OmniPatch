"""OP-74: a short comment in a scanned file must not stall redaction."""

import time

import pytest

from omnipatch.codebase.redaction import REDACTION_MARKER, redact


@pytest.mark.parametrize("quote", ["'", '"'], ids=["single", "double"])
def test_ambiguous_triple_quotes_are_redacted_in_bounded_time(quote: str) -> None:
    part = quote * 3 + "\\" + quote * 3
    text = "# x = (" + part * 28 + " z"

    started = time.perf_counter()
    redact(text)

    assert time.perf_counter() - started < 2.0


@pytest.mark.parametrize("quote", ["'", '"', "'''", '"""'])
def test_a_concatenated_secret_is_still_redacted(quote: str) -> None:
    text = f"password = ({quote}ZZfirst{quote} {quote}ZZsecond{quote})"

    result = redact(text)

    assert "ZZ" not in result and result.count(REDACTION_MARKER) == 2


@pytest.mark.parametrize("quote", ["'", '"', "'''", '"""'])
def test_a_secret_is_redacted_in_a_file_full_of_triple_quotes(quote: str) -> None:
    docstrings = '"""Doc."""\n' * 30
    text = docstrings + f"password = ({quote}ZZfirst{quote}\n {quote}ZZsecond{quote})"

    result = redact(text)

    assert "ZZ" not in result and result.count("Doc.") == 30


@pytest.mark.parametrize(
    "tail",
    ["'''\\'''" * 10 + " ''" * 3000 + " z", "'''\\'''" * 5000 + " z", "''''''" * 400],
    ids=["at-the-budget", "far-past-it", "empty-runs"],
)
def test_long_ambiguous_input_stays_bounded(tail: str) -> None:
    started = time.perf_counter()
    redact("x = (" + tail)

    assert time.perf_counter() - started < 5.0

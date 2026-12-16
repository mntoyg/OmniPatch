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


@pytest.mark.parametrize(
    "lead",
    [
        'hint = "expected value = ("\n',
        "# default was: mode = ('\n",
        '"""Returns x = ("""\n',
        "# token = ('\n",
    ],
    ids=["string", "comment", "docstring", "sensitive-fake-name"],
)
def test_an_earlier_opening_bracket_does_not_hide_a_later_secret(lead: str) -> None:
    text = '"""Doc."""\n' * 11 + lead
    text += 'password = ("ZZfirst-half" "ZZsecond-half")\n'

    assert "ZZ" not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        'password = ("""ZZ""")',
        'password = ("ZZ", "ZZ")',
        'password = (\n    "ZZ"  # first\n    "ZZ"\n)',
        'password = ("ZZ" "ZZ"',
        'password = (rb"""""", r"ZZ""")',
    ],
    ids=["one-triple", "tuple", "lines-and-comments", "cut-off", "quote-run"],
)
def test_every_literal_of_a_sensitive_bracket_is_redacted(text: str) -> None:
    assert "ZZ" not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        "x = (" + "''''' ''  " * 20 + " ''" * 3000 + " z",
        "password_of_a_rather_long_name = (" + "''''' ''  " * 2000 + " z",
        "token = (" + "'' " * 20000 + '"""',
        "token=('" * 4000,
    ],
    ids=["below-old-budget", "sensitive-name", "unterminated", "many-heads"],
)
def test_runs_of_quotes_stay_bounded(text: str) -> None:
    started = time.perf_counter()
    redact(text)

    assert time.perf_counter() - started < 5.0


def test_a_name_joined_between_literals_does_not_end_the_run() -> None:
    result = redact('password = ("ZZ" + user.name + "ZZ")')

    assert "ZZ" not in result and "user.name" in result


def test_a_call_inside_the_bracket_keeps_its_argument() -> None:
    text = 'password = (os.getenv("DB_PASSWORD_VARIABLE"))'

    assert redact(text) == text


@pytest.mark.parametrize(
    "text",
    [
        'hint = "token = ("\npassword = "ZZsecret-value"\n',
        'c("token = (", password="ZZsecret-value")\n',
        'hint = "token = ("\npassword = """ZZsecret-value"""\n',
        '"""Doc: token = ("""\nconnect(password="ZZsecret-value")\n',
        "# auth = (\nurl = 'Server=x;PWD=ZZsecret-value'\n",
        "note = 'api_key = ('\nsettings['password'] = 'ZZsecret-value'\n",
    ],
    ids=["assignment", "same-line", "triple", "keyword", "pwd", "subscript"],
)
def test_an_opening_inside_a_string_or_comment_hides_nothing_else(text: str) -> None:
    assert "ZZ" not in redact(text)


@pytest.mark.parametrize(
    "text",
    [
        'sql = "SELECT * FROM s WHERE token = (" + user_input + ")"\n',
        'log("auth=(")\nos.system(cmd)\nlog(")")\n',
    ],
    ids=["sql", "call"],
)
def test_code_after_a_quoted_opening_stays_visible(text: str) -> None:
    result = redact(text)

    assert "user_input" in result or "os.system(cmd)" in result


@pytest.mark.parametrize("line", ['# token = (\n"a",\n', "# token = (\n"])
def test_many_openings_stay_linear(line: str) -> None:
    started = time.perf_counter()
    redact(line * 4000)

    assert time.perf_counter() - started < 2.0

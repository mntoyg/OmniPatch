"""A literal under a credential name is hidden however the value is written (OP-76).

The passes only hide a literal that follows the name directly. These shapes put an
operator, a bracket, a call or a line break in between.
"""

import ast
import random
import time

import pytest

from omnipatch.codebase import named_values, redaction
from omnipatch.codebase.redaction import REDACTION_MARKER, redact

SECRET = "ZZQ7secretAA"
S = f'"{SECRET}"'

HIDDEN = {
    "continuation": f"password = \\\n    {S}\n",
    "paren-next-line": f"password = (\n    {S}\n)\n",
    "paren-inline": f"password = ({S})\n",
    "concat-comment": f'password = ("x"  # c\n    {S})\n',
    "walrus": f"print(password := {S})\n",
    "augmented": f"password += {S}\n",
    "or-default": f"password = given or {S}\n",
    "getenv-default": f'password = os.getenv("X", {S})\n',
    "environ-get-default": f'token = os.environ.get("X", {S})\n',
    "unpack": f'password, user = {S}, "bob"\n',
    "tuple-target": f"(password, user) = {S}, None\n",
    "list-target": f'[user, password] = "bob", {S}\n',
    "starred-target": f"*password, user = str({S}), 1\n",
    "call-wrap": f"password = str({S})\n",
    "list": f"passwords = [{S}]\n",
    "list-after-keyword": f"password = given or [{S}]\n",
    "percent": f'password = "%s" % {S}\n',
    "keyword-argument": f'connect(password=os.getenv("X", {S}), host=h)\n',
    "parameter-default": f'def f(password=os.getenv("X", {S})):\n    pass\n',
    "dict-value": f'cfg = {{"password": os.getenv("X", {S})}}\n',
    "subscript-target": f'cfg["password"] = str({S})\n',
    "annotated": f'password: str = os.getenv("X") or {S}\n',
    "conditional": f"password = None if x else {S}\n",
    "second-statement": f"x = 1; password = str({S})\n",
    "one-line-block": f"if x: password = str({S})\n",
    "crlf": f"password = (\r\n    {S}\r\n)\r\n",
    "indented-fragment": f"        password = str({S})\n",
    "diff-lines": f"+password = (\n+    {S}\n+)\n",
    "triple-quoted": f'password = str("""\n{SECRET}\n""")\n',
}


@pytest.mark.parametrize("source", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_literal_is_hidden_and_the_lines_stay(source: str) -> None:
    hidden = redact(source)

    assert SECRET not in hidden
    assert REDACTION_MARKER in hidden
    assert hidden.count("\n") == source.count("\n")


@pytest.mark.parametrize(
    "source",
    [
        source
        for name, source in HIDDEN.items()
        if name not in {"indented-fragment", "diff-lines"}
    ],
)
def test_the_result_is_still_python(source: str) -> None:
    ast.parse(redact(source))


@pytest.mark.parametrize(
    "source",
    [
        'password = os.getenv("DB_PASSWORD")\n',
        'token = os.environ["API_TOKEN"]\n',
        'token = data.get("access_token")\n',
        'tokens = text.split(",")\n',
        'connect(password=pw, host="db.example")\n',
        'for token in tokens:\n    kind = "name"\n',
        'if token:\n    label = "present"\n',
        'if token == other:\n    label = "same"\n',
        'x = get_token("name")\n',
        'if kind == "token": label = "present"\n',
        'log(password, "denied")\n',
        'cache[token] = "seen"\n',
        'name = "bob"\npassword = None\nrole = "admin"\n',
    ],
)
def test_text_that_is_not_the_value_stays_readable(source: str) -> None:
    assert redact(source) == source


@pytest.mark.parametrize("source", HIDDEN.values(), ids=HIDDEN.keys())
def test_redacting_twice_changes_nothing(source: str) -> None:
    once = redact(source)

    assert redact(once) == once


@pytest.mark.parametrize(
    "unit",
    ['password = ("a", ', "(", "password = x or ", '"password": [', "a\\\n"],
)
def test_long_unclosed_input_is_read_in_linear_time(unit: str) -> None:
    text = unit * (64_000 // len(unit)) + '"z"'
    started = time.perf_counter()

    redact(text)

    assert time.perf_counter() - started < 10


def _visible(text: str) -> str:
    return "".join(text.replace(REDACTION_MARKER, "\0").split())


def test_the_reading_only_removes_characters_on_random_text() -> None:
    pieces = ["password", "token", "x", " ", "=", "+=", ":=", "==", ":", ",", "'", '"']
    pieces += ["(", ")", "[", "]", "{", "}", "\\", "\n", "\r\n", "#", "or ", "get"]
    pieces += ["getenv", "Bearer ", "ZZ", "sk-abcdefgh12", "://u:", "@"]
    generator = random.Random(76)
    for _ in range(20_000):
        source = "".join(generator.choices(pieces, k=generator.randint(1, 30)))
        trace = redaction._apply_passes(source)
        before = redaction._redact_by_passes(source, trace)
        after = redact(source)

        shown = iter(_visible(before))
        assert all(c == "\0" or c in shown for c in _visible(after)), repr(source)
        assert after.count("\n") == before.count("\n"), repr(source)


@pytest.mark.parametrize(
    "source",
    ['token = f(x)\nkind = "name"\n', 'log(password)\nrole = "admin"\n'],
)
def test_a_name_does_not_carry_into_the_next_statement(source: str) -> None:
    assert redact(source) == source


@pytest.mark.parametrize("word", ["bearer", "token", "Basic"])
def test_a_value_that_is_only_a_scheme_word_is_hidden(word: str) -> None:
    hidden = redact(f'password = str("{word}")\n')

    assert hidden == f'password = str("{REDACTION_MARKER}")\n'


def test_a_result_already_replaced_whole_is_kept() -> None:
    text = 'password = str("ZZ")\n'
    trace = redaction._apply_passes(text)
    whole = f"{REDACTION_MARKER}\n{REDACTION_MARKER}\n{REDACTION_MARKER}\n"

    shown = named_values.hide_named_values(
        text, trace, whole, redaction._names_a_credential
    )

    assert shown == whole


_DIFF_CALL = (
    ' client_secret = load(\n-    "oldValue99")\n+    "' + SECRET + '")\n x = 1\n'
)


@pytest.mark.parametrize(
    "source",
    [
        _DIFF_CALL,
        "@@ -1,2 +1,2 @@\n" + _DIFF_CALL,
        f'h = {{"db password": str({S})}}\n',
        f'cfg["X-Auth Token"] = str({S})\n',
        f'cfg["{"a" * 70}password"] = str({S})\n',
        f"connect(password=lambda a, b: {S})\n",
        f"password = yield from [{S}]\n",
        f"case.token: str = str({S})\n",
        f"match.password: str = str({S})\n",
        f'password = str(\n    f"{{d[")"]}}",\n    {S})\n',
        f'password = f"{{d["{SECRET}"]}}"\n',
    ],
    ids=[
        "diff-fragment",
        "diff-hunk",
        "key-with-space",
        "subscript-key-with-space",
        "long-key",
        "lambda",
        "yield-from",
        "soft-keyword-case",
        "soft-keyword-match",
        "nested-quote-paren",
        "nested-quote-value",
    ],
)
def test_a_literal_the_review_found_is_hidden(source: str) -> None:
    hidden = redact(source)

    assert SECRET not in hidden
    assert hidden.count("\n") == source.count("\n")


@pytest.mark.parametrize(
    "source",
    [
        'password = str("abc\\\ndefZZQ")\n',
        'password = str("abc\\\r\ndefZZQ")\r\n',
        'password = str("""abc\\\ndefZZQ""")\n',
        'passwd = ("A\\"""")\n',
        'password = str(f"{x:\'^10}ZZQ")\n',
    ],
    ids=["continuation", "crlf", "triple", "escaped-quote", "spec"],
)
def test_valid_python_stays_valid(source: str) -> None:
    ast.parse(source)

    hidden = redact(source)

    ast.parse(hidden)
    assert "ZZQ" not in hidden


def test_an_unclosed_bracket_in_a_diff_stops_at_the_next_file() -> None:
    other = (
        "--- a/b.py\n+++ b/b.py\n@@ -1,3 +1,3 @@\n"
        '-    name = "visible alpha"\n+    name = "visible beta"\n'
        '     url = "visible gamma"\n'
    )
    source = "-password = load(\n+password = load2(\n     path)\n" + other

    assert redact(source).endswith(other)


@pytest.mark.parametrize(
    "source",
    [
        'password = None\rrole = "visible one"\rprint("visible two")\r',
        'token = os.environ.get(b"DB_PASSWORD")\n',
        'token = os.getenv(f"DB_PASSWORD")\n',
        'token = os.environ[\n    "API_TOKEN"  # the name\n]\n',
    ],
    ids=["cr-only", "bytes-key", "f-key", "commented-subscript"],
)
def test_the_review_over_redaction_cases_stay_readable(source: str) -> None:
    assert redact(source) == source


def test_an_fstring_that_reuses_its_quote_is_replaced_whole() -> None:
    hidden = redact('password = str(f"{d["k"]}")\n')

    assert hidden == f'password = str(f"{REDACTION_MARKER}")\n'


@pytest.mark.parametrize(
    "unit",
    ['password = f"{', 'password = f"""{ f"""', "f\"{f'{", "@@ -1 +1 @@\n-x(\n+y(\n"],
)
def test_unclosed_fstrings_and_diffs_are_read_in_linear_time(unit: str) -> None:
    text = unit * (64_000 // len(unit)) + '"z"'
    started = time.perf_counter()

    redact(text)

    assert time.perf_counter() - started < 10


@pytest.mark.parametrize(
    "source",
    [
        (
            'def test_auth_patch():\n    auth_patch = """\\\n--- a/app.py\n+++ b/app.py\n'
            '@@ -1 +1 @@\n-a = 1\n+a = 2"""\n    assert apply(auth_patch) == "visible one"\n'
        ),
        'token_help = """Use:\n- old way\n+ new way"""\nrole = "visible one"\n',
    ],
    ids=["diff-in-a-string", "list-in-a-string"],
)
def test_python_that_holds_diff_lines_is_not_read_as_a_diff(source: str) -> None:
    hidden = redact(source)

    ast.parse(hidden)
    assert '"visible one"' in hidden


@pytest.mark.parametrize(
    "source",
    [
        f"password = str(x\n--- a/1 or {S})\n",
        f"token = (\n+++ b/{S} if b else 1)\n",
        f'password = str(\n    f"{{d[")"]:\'^10}}",\n    {S})\n',
        f"password = f'{{ \"}}\" + '{SECRET}'}}'\n",
        'a = f"""{t:"^{w}}"""\n' * 3
        + f'password = str(\n    f"{{d[")"]}}",\n    {S})\n',
        f'password = str(\n    f"{{d[")"]:"oops}}",\n    {S})\n',
    ],
    ids=[
        "header-like-minus",
        "header-like-plus",
        "quote-as-fill",
        "brace-in-nested-string",
        "after-many-fstrings",
        "fstring-without-an-end",
    ],
)
def test_a_literal_the_second_review_found_is_hidden(source: str) -> None:
    assert SECRET not in redact(source)


def test_a_quote_used_as_fill_keeps_the_text_python() -> None:
    hidden = redact('password = str(f"{d["k"]:\'^10}")\n')

    assert hidden == f'password = str(f"{REDACTION_MARKER}")\n'


def test_a_comment_in_a_field_is_not_read_as_code() -> None:
    source = (
        'a = f"""{x  # see (\n}"""\npassword = str("Zq9vLm2XkT")\n'
        'b = f"""{y  # done)}\n}"""\n'
    )

    assert "Zq9vLm2XkT" not in redact(source)


def test_a_field_that_python_rejects_still_hides_what_follows() -> None:
    """A `#` that opens no comment must not carry the f-string over later lines."""
    source = 'a = f"""{x#"""\npassword = str("Zq9vLm2XkT")\n}"""\n'

    assert "Zq9vLm2XkT" not in redact(source)

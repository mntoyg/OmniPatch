"""A replaced string literal keeps its lines and the output stays valid Python.

A one-line quote cannot hold a raw line break, so a line that the redaction keeps in
place has to be a backslash continuation. Fixtures are synthetic.
"""

import ast

from omnipatch.codebase.redaction import redact

KEEP = '"plain-literal"'
SECRET = "SECRETX"


def parses(text: str) -> bool:
    try:
        ast.parse(text)
    except SyntaxError:
        return False
    return True


def redacted_cleanly(source: str) -> None:
    assert parses(source), "premise: the input is valid Python"
    out = redact(source)
    assert SECRET not in out, out
    assert parses(out), out
    assert out.count("\n") == source.count("\n"), "every line stays in its place"
    assert KEEP in out, "a literal that holds no credential is still shown"


def test_a_continuation_in_a_credential_string_keeps_the_output_parseable() -> None:
    redacted_cleanly(f'password = "{SECRET}\\\ntail"\nkeep = {KEEP}\n')


def test_a_continuation_in_a_dict_value_keeps_the_output_parseable() -> None:
    redacted_cleanly(f'cfg = {{"password": "{SECRET}\\\ntail"}}\nkeep = {KEEP}\n')


def test_a_continuation_after_an_embedded_key_keeps_the_output_parseable() -> None:
    redacted_cleanly(f'x = "password={SECRET}\\\ntail"\nkeep = {KEEP}\n')


def test_a_triple_quoted_credential_still_keeps_its_lines() -> None:
    redacted_cleanly(f'password = """{SECRET}\ntail"""\nkeep = {KEEP}\n')


def test_a_continuation_before_the_value_does_not_lose_the_trace() -> None:
    redacted_cleanly(f'password = \\\n    "{SECRET}"\nkeep = {KEEP}\n')


def test_a_continuation_between_two_hidden_literals_does_not_lose_the_trace() -> None:
    redacted_cleanly(f'password = ("{SECRET}" \\\n    "tail")\nkeep = {KEEP}\n')

"""Regression tests for public code-scanning alerts 2, 4, 5, 8, 11 and 13."""

import ast
import difflib
import json
import os
import random
import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path, PurePosixPath

import pytest

from omnipatch.agents import llm_agent
from omnipatch.codebase import redaction
from omnipatch.codebase.ast_tools import extract_context
from omnipatch.errors import PatchGenerationError
from omnipatch.models import CodeContext, Finding, PatchResult, Severity
from omnipatch.scanners.bandit_scanner import BanditScanner
from omnipatch.validation.patch_validator import (
    materialize_patch_source,
    validate_patch,
)
from omnipatch.verification.patch_verifier import verify_patch
from omnipatch.verification.rule_checks import rule_violation

MARK = "FAKE_SELF_LABELLED_SECRET_9f31ab77"
PLACEHOLDER = "<redacted by omnipatch>"


class _Client:
    name = "fake"
    model = "fake"

    def __init__(self, reply: Callable[[str], str]) -> None:
        self._reply = reply
        self.prompts: list[str] = []

    def complete(self, system: str, user: str) -> str:
        self.prompts.append(user)
        return self._reply(user)


def _snippet(user: str) -> str:
    return str(json.loads(user.split("\n")[0])["snippet"])


def _finding(rule: str, line: int) -> Finding:
    return Finding(
        id=f"{rule}-app.py-{line}",
        rule_id=rule,
        title=rule,
        severity=Severity.HIGH,
        file=PurePosixPath("app.py"),
        line_start=line,
        line_end=line,
        message=rule,
        source="test",
    )


def _diff(before: str, after: str) -> str:
    return "\n".join(
        difflib.unified_diff(
            before.splitlines(), after.splitlines(), "a/app.py", "b/app.py", lineterm=""
        )
    )


def _verify(tmp_path: Path, before: str, after: str, rule: str) -> PatchResult:
    (tmp_path / "app.py").write_text(before, encoding="utf-8", newline="\n")
    scanner = BanditScanner()
    baseline = scanner.scan(tmp_path)
    finding = next(item for item in baseline if item.rule_id == rule)
    patch = validate_patch(_diff(before, after), finding, before, "test")
    return verify_patch(patch, finding, tmp_path, scanner, baseline)


# ------------------------------------------------------------------ alert 5

CREDENTIALS = (
    "def f(connect):\n"
    f'    connect(password="{MARK}")\n\n\n'
    f'def g(password="{MARK}"):\n'
    "    return password\n"
)


@pytest.mark.integration
def test_no_credential_rule_carries_the_literal_out_of_the_scanner(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(CREDENTIALS, encoding="utf-8", newline="\n")
    findings = BanditScanner().scan(tmp_path)
    assert {"B106", "B107"} <= {item.rule_id for item in findings}
    for item in findings:
        assert MARK not in json.dumps(item.to_json_dict()), item.rule_id
        context = extract_context(item, tmp_path)
        client = _Client(_snippet)
        agent = llm_agent.LLMPatchAgent(client, output_mode="function")
        with pytest.raises(PatchGenerationError):
            agent.propose(item, context, CREDENTIALS)
        assert client.prompts
        assert not any(MARK in prompt for prompt in client.prompts), item.rule_id


# ------------------------------------------------------------------ alert 13

WITH_SECRET = f'def f(x):\n    password = "{MARK}"\n    return eval(x), password\n'


def test_a_patch_cannot_write_the_redaction_placeholder_into_the_source() -> None:
    after = WITH_SECRET.replace(MARK, PLACEHOLDER).replace("eval(x)", "int(x)")
    with pytest.raises(PatchGenerationError, match="redaction placeholder"):
        materialize_patch_source(
            _diff(WITH_SECRET, after), _finding("B307", 3), WITH_SECRET
        )


def test_source_that_already_holds_the_placeholder_can_still_be_patched() -> None:
    before = f'MARKER = "{PLACEHOLDER}"\n\n\ndef f(x):\n    return eval(x)\n'
    after = before.replace("eval(x)", "int(x)")
    patched = materialize_patch_source(
        _diff(before, after), _finding("B307", 5), before
    )
    assert patched == after


# ------------------------------------------------------------------ alert 8

B602_HEAD = "import shutil\nimport subprocess\nimport sys\n\n\ndef f(cmd, extra):\n"


def _b602(body: str) -> str | None:
    original = B602_HEAD + "    return subprocess.call(cmd, shell=True)\n"
    return rule_violation("B602", original, B602_HEAD + body, 7)


@pytest.mark.parametrize(
    "body",
    [
        '    return subprocess.call([shutil.which(cmd), "x"])\n',
        '    return subprocess.call([shutil.which("git", path=cmd), "x"])\n',
        '    return subprocess.call([shutil.which("git", 1, cmd), "x"])\n',
        '    return subprocess.call([shutil.which("./git"), "x"])\n',
        '    return subprocess.call([shutil.which(f"{cmd}"), "x"])\n',
        '    return subprocess.call(["/usr/bin/git"], executable=cmd)\n',
        '    return subprocess.call(["/usr/bin/git"], **extra)\n',
        '    argv = ["/usr/bin/git"]\n    argv[0] = cmd\n    return subprocess.call(argv)\n',
        '    argv = ["/usr/bin/git"]\n    argv.insert(0, cmd)\n    return subprocess.call(argv)\n',
        "    from subprocess import run\n\n    return run([cmd])\n",
        "    return subprocess.getoutput(cmd)\n",
    ],
)
def test_an_executable_chosen_at_run_time_is_refused(body: str) -> None:
    assert _b602(body) is not None


@pytest.mark.parametrize("rule", ["B602", "B604", "B605", "B609"])
def test_a_shell_injection_repair_is_never_verified_automatically(rule: str) -> None:
    """Even the textbook fix: a fixed program can still be a shell."""
    original = B602_HEAD + "    return subprocess.call(cmd, shell=True)\n"
    patched = B602_HEAD + '    return subprocess.call(["/usr/bin/git", cmd])\n'
    reason = rule_violation(rule, original, patched, 7)
    assert reason is not None and "not verified automatically" in reason


@pytest.mark.integration
def test_a_run_time_executable_does_not_verify(tmp_path: Path) -> None:
    before = (
        "import shutil\nimport subprocess\n\n\n"
        "def f(cmd):\n    return subprocess.call(cmd, shell=True)\n"
    )
    after = before.replace(
        "subprocess.call(cmd, shell=True)", 'subprocess.call([shutil.which(cmd), "x"])'
    )
    result = _verify(tmp_path, before, after, "B602")
    assert not result.verified
    assert "not verified automatically" in (result.error or "")


# ------------------------------------------------------------------ alert 11

BOUND = '    cursor.execute("SELECT 1 WHERE 1 = ?", (1,))\n'
B608_HEAD = "def f(cursor, name, table):\n"


def _b608(body: str) -> str | None:
    original = B608_HEAD + '    cursor.execute("SELECT %s" % name)\n'
    return rule_violation("B608", original, B608_HEAD + body, 2)


@pytest.mark.parametrize(
    "body",
    [
        BOUND + '    q = " ".join(["SELECT", name])\n    cursor.execute(q)\n',
        BOUND + '    cursor.execute(" ".join(["SELECT", name]))\n',
        BOUND + "    cursor.execute(name)\n",
        BOUND + '    cursor.executescript("SELECT " + name)\n',
        BOUND + "    run = cursor.execute\n    run(name)\n",
        BOUND + "    cursor.execute(*name)\n",
        BOUND + "    cursor.execute(**name)\n",
        BOUND + '    def g():\n        cursor.execute("SELECT %s" % name)\n\n    g()\n',
        '    q = "SELECT a WHERE b = ?"\n    q += name\n    cursor.execute(q, (1,))\n',
        '    q = "SELECT a WHERE b = ?"\n    for q in [name]:\n        cursor.execute(q, (1,))\n',
        '    table = "SELECT a WHERE b = ?"\n    cursor.execute(table, (1,))\n',
    ],
)
def test_no_dynamic_query_survives_next_to_a_bound_one(body: str) -> None:
    assert _b608(body) is not None


@pytest.mark.parametrize(
    "body",
    [
        '    q = "SELECT a WHERE b = ?"\n    cursor.execute(q, (name,))\n',
    ],
)
def test_static_queries_are_still_accepted(body: str) -> None:
    assert _b608(body) is None


def test_another_dynamic_query_in_the_file_does_not_block_this_repair() -> None:
    other = '\n\ndef other(cursor, x):\n    cursor.execute("SELECT " + x)\n'
    original = B608_HEAD + '    cursor.execute("SELECT %s" % name)\n' + other
    patched = B608_HEAD + '    cursor.execute("SELECT ?", (name,))\n' + other
    assert rule_violation("B608", original, patched, 2) is None


def test_moving_the_dynamic_query_to_a_helper_is_refused() -> None:
    original = B608_HEAD + '    cursor.execute("SELECT %s" % name)\n'
    patched = (
        B608_HEAD
        + '    cursor.execute("SELECT 1")\n    helper(cursor, name)\n\n\n'
        + 'def helper(cursor, name):\n    cursor.execute("SELECT " + name)\n'
    )
    assert rule_violation("B608", original, patched, 2) is not None


@pytest.mark.integration
def test_sql_assembled_where_bandit_cannot_see_it_does_not_verify(
    tmp_path: Path,
) -> None:
    before = (
        "def f(cursor, name):\n"
        "    cursor.execute(\"SELECT id FROM t WHERE name = '%s'\" % name)\n"
    )
    after = (
        "def f(cursor, name):\n"
        '    cursor.execute("SELECT 1 WHERE 1 = ?", (1,))\n'
        '    query = " ".join(["SELECT id FROM t WHERE name =", name])\n'
        "    cursor.execute(query)\n"
    )
    result = _verify(tmp_path, before, after, "B608")
    assert not result.verified
    assert "only binding parameters" in (result.error or "")


# ------------------------------------------------------------------ alert 2


def test_a_rejection_reason_never_carries_a_source_comment_to_the_model() -> None:
    source = f"def run(x):\n    import os  # key {MARK}\n    return eval(x)\n"
    context = CodeContext(
        finding_id="B307-app.py-3",
        snippet="def run(x):\n    import os  # key removed\n    return eval(x)",
        snippet_line_start=1,
        symbol="run",
        imports=(),
    )
    client = _Client(lambda user: _snippet(user).replace("eval(x)", "int(x)"))
    agent = llm_agent.LLMPatchAgent(client, output_mode="function")
    with pytest.raises(PatchGenerationError) as caught:
        agent.propose(_finding("B307", 3), context, source)
    assert len(client.prompts) > 1
    assert not any(MARK in prompt for prompt in client.prompts)
    assert MARK not in str(caught.value)


# ------------------------------------------------------------------ alert 4


def test_a_string_of_backslashes_does_not_backtrack_exponentially() -> None:
    text = '"' + "\\\\" * 17 + '"\n'
    start = time.perf_counter()
    redaction.redact(text)
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize("quote", ['"', "'", '"""'])
def test_a_long_run_of_backslashes_is_redacted_in_bounded_time(quote: str) -> None:
    code = (
        "from omnipatch.codebase.redaction import redact\n"
        f"q = {quote!r}\n"
        "for head in ('', 'password = ', 'password = ('):\n"
        "    redact(head + q + '\\\\' * 20000 + q)\n"
    )
    # CI installs no package, so the child is told where the source is.
    source_root = Path(__file__).resolve().parents[1] / "src"
    subprocess.run(
        [sys.executable, "-c", code],
        check=True,
        timeout=30,
        env={**os.environ, "PYTHONPATH": str(source_root)},
    )


_OLD_VALUE = r"(?P<value>(?:\\.|(?!(?P=quote)).)*?)(?P=quote)"
_OLD_PARTS = (
    r"(?:(?i:br|rb|fr|rf|r|u|b|f))?"
    r"(?:'''(?:\\.|(?!(?:''')).)*?'''|"
    r"\"\"\"(?:\\.|(?!(?:\"\"\")).)*?\"\"\"|"
    r"'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\")"
)


def _covered(pattern: "re.Pattern[str]", group: str, text: str) -> set[int]:
    return {
        index for match in pattern.finditer(text) for index in range(*match.span(group))
    }


def test_the_faster_patterns_never_redact_less_than_the_old_ones() -> None:
    """Differential check on short random text, where the old patterns still terminate."""
    head = (
        r"(?P<lhs>(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*)"
        r"(?P<prefix>(?i:br|rb|fr|rf|r|u|b|f)?)(?P<quote>'''|\"\"\"|'|\")"
    )
    pairs = [
        (
            re.compile(
                r"(?P<prefix>(?i:br|rb|fr|rf|r|u|b|f)?)(?P<quote>'''|\"\"\"|'|\")"
                + _OLD_VALUE,
                re.DOTALL,
            ),
            redaction._STRING_LITERAL_RE,
            "value",
        ),
        (re.compile(head + _OLD_VALUE, re.DOTALL), redaction._ASSIGNMENT_RE, "value"),
    ]
    old_mapping = re.compile(
        r"(?P<key_quote>['\"])(?P<key>(?:\\.|(?!(?P=key_quote)).)*)(?P=key_quote)"
        r"(?P<separator>\s*:\s*)(?P<prefix>(?i:br|rb|fr|rf|r|u|b|f)?)"
        r"(?P<quote>'''|\"\"\"|'|\")" + _OLD_VALUE,
        re.DOTALL,
    )
    pairs.append((old_mapping, redaction._MAPPING_RE, "value"))
    pieces = ["a", "b", "\\", "\\", '"', '"', "'", "\n", " ", ":", ")", '"""']
    heads = ["", "p = ", "p = (", '"k": ', 'p = "', "p = '", 'p = """']
    rng = random.Random(20261216)
    for _ in range(60000):
        text = rng.choice(heads) + "".join(rng.choices(pieces, k=rng.randrange(1, 12)))
        for old, new, group in pairs:
            lost = _covered(old, group, text) - _covered(new, group, text)
            assert not lost, (old.pattern[:30], text)


def test_reading_literals_one_at_a_time_hides_all_the_old_pattern_hid() -> None:
    """On Python that parses, no secret the whole-run pattern hid may survive."""
    old = re.compile(
        r"(?P<lhs>(?P<name>[A-Za-z_]\w*)[ \t]*=[ \t]*)(?P<before>\([ \t]*)"
        rf"(?P<parts>(?:{_OLD_PARTS}\s*){{2,}})(?P<after>\))",
        re.DOTALL,
    )

    def hide(match: re.Match[str]) -> str:
        parts = redaction._STRING_LITERAL_RE.sub(
            redaction._redact_literal, match["parts"]
        )
        return match["lhs"] + match["before"] + parts + match["after"]

    quotes = ["'", '"', "'''", '"""']
    content = ["Z", "x", " ", "'", '"', "\\\\", "\\'", "#", ")", "(", "\n"]
    rng = random.Random(74)
    compared = 0
    for _ in range(20000):
        literals = []
        for _ in range(rng.randrange(1, 4)):
            quote = rng.choice(quotes)
            body = "".join(rng.choices(content, k=rng.randrange(0, 6)))
            literals.append(rng.choice(["", "r", "b", "rb"]) + quote + body + quote)
        gap = rng.choice(["", " ", "\n ", "  # n\n "])
        text = "password = (" + gap.join(literals) + ")\n"
        try:
            ast.parse(text)
        except SyntaxError:
            continue
        compared += 1
        new = redaction._redact_concatenations(text)
        assert new.count("Z") <= old.sub(hide, text).count("Z"), text
    assert compared > 1000


@pytest.mark.parametrize("head", ["password = ", ""])
def test_an_unterminated_string_of_backslashes_is_bounded(head: str) -> None:
    """With no closing quote the match fails, which is where overlap backtracks."""
    start = time.perf_counter()
    redaction.redact(head + '"' + "\\\\" * 17)
    assert time.perf_counter() - start < 1.0


DEVELOPMENT = Path(__file__).resolve().parents[1] / "benchmarks" / "v1" / "development"


@pytest.mark.parametrize(
    "case", ["dev-b608-static-query", "dev-b608-concatenated-query"]
)
def test_the_b608_reference_fixes_are_still_accepted(case: str) -> None:
    original = (DEVELOPMENT / case / "vulnerable.py").read_text(encoding="utf-8")
    patched = (DEVELOPMENT / case / "reference_fix.py").read_text(encoding="utf-8")
    line = next(
        number
        for number, text in enumerate(original.splitlines(), 1)
        if "SELECT" in text
    )
    assert rule_violation("B608", original, patched, line) is None


DYNAMIC_LINE = '    cursor.execute("SELECT %s" % name)\n'
FIXED_LINE = '    cursor.execute("SELECT ?", (name,))\n'
ORIGINAL_608 = (
    "def log(message):\n    print(message)\n\n\n"
    "def f(cursor, name):\n    log(name)\n" + DYNAMIC_LINE
)
BOUND_608 = ORIGINAL_608.replace(DYNAMIC_LINE, FIXED_LINE)


def test_a_plain_parameter_binding_repair_is_accepted() -> None:
    assert rule_violation("B608", ORIGINAL_608, BOUND_608, 7) is None


@pytest.mark.parametrize(
    "patched",
    [
        BOUND_608 + "    name.strip()\n",
        BOUND_608 + "    eval(name)\n",
        BOUND_608 + "    import os\n",
        BOUND_608 + "    log = eval\n    log(name)\n",
        BOUND_608.replace("print(message)", "print(message + message)"),
        BOUND_608.replace("def f(cursor, name):", "def f(cursor, name=None):"),
    ],
    ids=["attribute", "call", "import", "rebound-callee", "outside-body", "signature"],
)
def test_a_repair_that_does_more_than_bind_is_refused(patched: str) -> None:
    assert rule_violation("B608", ORIGINAL_608, patched, 7) is not None


@pytest.mark.parametrize(
    ("head", "indent", "tail"),
    [
        (
            "try:\n    def f(cursor, name):\n",
            "        ",
            "except ImportError:\n    pass\n",
        ),
        ("if True:\n    def f(cursor, name):\n", "        ", ""),
        ("class C:\n    def f(self, cursor, name):\n", "        ", ""),
    ],
    ids=["try-block", "if-block", "method"],
)
def test_a_function_that_is_not_top_level_is_still_checked(
    head: str, indent: str, tail: str
) -> None:
    """The lookup must find a definition at any depth."""
    unsafe = indent + 'cursor.execute("SELECT %s" % name)\n'
    original = head + unsafe + tail
    fixed = head + indent + 'cursor.execute("SELECT ?", (name,))\n' + tail
    line = next(n for n, t in enumerate(original.splitlines(), 1) if "SELECT" in t)
    assert rule_violation("B608", original, fixed, line) is None
    changed = head + indent + 'cursor.execute("SELECT %d" % name)\n' + tail
    assert rule_violation("B608", original, changed, line) is not None


def test_a_duplicate_definition_of_the_scope_is_refused() -> None:
    original = B608_HEAD + '    cursor.execute("SELECT %s" % name)\n'
    patched = B608_HEAD + '    cursor.execute("SELECT ?", (name,))\n'
    patched += "\n\n" + original
    assert rule_violation("B608", original, patched, 2) is not None


@pytest.mark.parametrize(
    "rebinding",
    [
        "    match name:\n        case q:\n            pass\n",
        "    try:\n        pass\n    except ValueError as q:\n        pass\n",
        "    import os as q\n",
    ],
    ids=["match-capture", "except-as", "import-as"],
)
def test_a_query_name_bound_twice_by_any_syntax_is_not_static(rebinding: str) -> None:
    original = B608_HEAD + rebinding + '    cursor.execute("SELECT %s" % name)\n'
    patched = (
        B608_HEAD + rebinding + '    q = "SELECT ?"\n    cursor.execute(q, (name,))\n'
    )
    line = original.splitlines().index('    cursor.execute("SELECT %s" % name)') + 1
    assert rule_violation("B608", original, patched, line) is not None


def test_rebinding_an_existing_callee_is_refused() -> None:
    """No call is added: the existing ``log(name)`` is pointed at something else."""
    patched = BOUND_608.replace("    log(name)\n", "    log = eval\n    log(name)\n")
    reason = rule_violation("B608", ORIGINAL_608, patched, 7)
    assert reason is not None and "only binding parameters" in reason


def test_only_the_innermost_scope_of_a_method_is_judged() -> None:
    """Another method's dynamic query must not block the repair of this one."""
    original = (
        "class C:\n"
        "    def f(self, cursor, name):\n"
        '        cursor.execute("SELECT %s" % name)\n\n'
        "    def g(self, cursor, name):\n"
        '        cursor.execute("SELECT " + name)\n'
    )
    patched = original.replace('"SELECT %s" % name)', '"SELECT ?", (name,))')
    assert rule_violation("B608", original, patched, 3) is None


def test_a_function_name_defined_twice_is_refused_by_name() -> None:
    first = 'def f(cursor, name):\n    cursor.execute("SELECT 1")\n\n\n'
    original = first + 'def f(cursor, name):\n    cursor.execute("SELECT %s" % name)\n'
    patched = original.replace('"SELECT %s" % name)', '"SELECT ?", (name,))')
    reason = rule_violation("B608", original, patched, 6)
    assert reason is not None and "duplicated" in reason

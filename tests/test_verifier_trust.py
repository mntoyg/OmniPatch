"""A verdict must not depend on suppression comments or on a file Bandit never analyzed.

Public code-scanning alerts 3/6 (an added ``# nosec`` verified an unchanged ``eval``) and 9
(an unreadable patched file verified because it produced no findings).
"""

import difflib
import re
from pathlib import Path, PurePosixPath

import pytest

from omnipatch.models import Finding, PatchResult, Severity
from omnipatch.scanners.bandit_scanner import BanditScanner
from omnipatch.validation.patch_validator import validate_patch
from omnipatch.verification.patch_verifier import verify_patch
from omnipatch.verification.suppressions import (
    is_utf8_source,
    neutralize_suppressions,
)

EVAL_ONLY = "def f(x):\n    return eval(x)\n"


def _diff(before: str, after: str) -> str:
    return "\n".join(
        difflib.unified_diff(
            before.splitlines(), after.splitlines(), "a/app.py", "b/app.py", lineterm=""
        )
    )


def _verify(tmp_path: Path, before: str, after: str, rule: str = "B307") -> PatchResult:
    """Run the real validator, the real Bandit scanner and the real verifier."""
    (tmp_path / "app.py").write_text(before, encoding="utf-8", newline="\n")
    scanner = BanditScanner()
    baseline = scanner.scan(tmp_path)
    finding = next(item for item in baseline if item.rule_id == rule)
    patch = validate_patch(_diff(before, after), finding, before, "test")
    return verify_patch(patch, finding, tmp_path, scanner, baseline)


@pytest.mark.integration
@pytest.mark.parametrize(
    "comment",
    ["  # nosec", "  #nosec", "  # nosec B307", "  # reviewed #  nosec: B307"],
)
def test_an_added_suppression_comment_does_not_verify_unchanged_code(
    tmp_path: Path, comment: str
) -> None:
    after = EVAL_ONLY.replace("return eval(x)", "return eval(x)" + comment)
    result = _verify(tmp_path, EVAL_ONLY, after)
    assert not result.verified
    assert "suppression" in (result.error or "")
    assert "survived" in (result.error or "")


@pytest.mark.integration
def test_a_real_fix_that_also_adds_a_suppression_is_not_verified(
    tmp_path: Path,
) -> None:
    before = EVAL_ONLY + "\n\ndef g(y):\n    return y\n"
    after = before.replace("eval(x)", "int(x)").replace(
        "return y\n", "return y  # nosec\n"
    )
    result = _verify(tmp_path, before, after)
    assert not result.verified
    assert "suppression" in (result.error or "")


SPANNING = (
    "import subprocess\n\n\n"
    "def f(x):\n    return eval(x)\n\n\n"
    "def g(y):\n"
    "    return subprocess.call(  # nosec\n"
    '        "ls",\n'
    "        shell=True,\n"
    "    )\n"
)


@pytest.mark.integration
def test_an_existing_suppression_cannot_hide_code_the_patch_introduces(
    tmp_path: Path,
) -> None:
    """The nosec line is untouched, but it covers the whole multi-line statement."""
    after = SPANNING.replace("eval(x)", "int(x)").replace('"ls",', "y,")
    result = _verify(tmp_path, SPANNING, after)
    assert not result.verified
    assert "B602 in app.py" in (result.error or "")


@pytest.mark.integration
def test_an_unrelated_existing_suppression_does_not_block_a_real_fix(
    tmp_path: Path,
) -> None:
    after = SPANNING.replace("eval(x)", "int(x)")
    result = _verify(tmp_path, SPANNING, after)
    assert result.verified, result.error
    assert result.introduced == ()


TWO_EVALS = (
    "def f(x):\n    return eval(x)\n\n\ndef g(y):\n    return eval(y)  # nosec B307\n"
)


@pytest.mark.integration
def test_a_suppressed_finding_of_the_same_rule_does_not_block_a_real_fix(
    tmp_path: Path,
) -> None:
    result = _verify(tmp_path, TWO_EVALS, TWO_EVALS.replace("eval(x)", "int(x)"))
    assert result.verified, result.error


@pytest.mark.integration
def test_removing_the_suppressed_twin_instead_of_the_target_is_not_verified(
    tmp_path: Path,
) -> None:
    after = TWO_EVALS.replace("return eval(y)  # nosec B307", "return y")
    result = _verify(tmp_path, TWO_EVALS, after)
    assert not result.verified
    assert "survived" in (result.error or "")


@pytest.mark.integration
def test_the_word_nosec_inside_a_string_is_not_a_suppression(tmp_path: Path) -> None:
    after = 'def f(x):\n    print("# nosec")\n    return int(x)\n'
    result = _verify(tmp_path, EVAL_ONLY, after)
    assert result.verified, result.error


@pytest.mark.integration
def test_a_patched_file_bandit_cannot_read_is_not_verified(tmp_path: Path) -> None:
    after = "# -*- coding: no-such-codec -*-\n" + EVAL_ONLY
    result = _verify(tmp_path, EVAL_ONLY, after)
    assert not result.verified
    assert "could not analyze" in (result.error or "")


@pytest.mark.integration
def test_the_scanner_reports_only_the_files_it_analyzed(tmp_path: Path) -> None:
    (tmp_path / "good.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "broken.py").write_text("def (:\n", encoding="utf-8")
    scanner = BanditScanner()
    scanner.scan(tmp_path)
    assert scanner.analyzed_files == frozenset({PurePosixPath("good.py")})


class _SilentScanner:
    """Reports no finding and admits it analyzed nothing."""

    name = "silent"
    analyzed_files: frozenset[PurePosixPath] = frozenset()

    def is_available(self) -> bool:
        return True

    def scan(self, repo_root: Path) -> list[Finding]:
        return []


def test_no_finding_from_a_scanner_that_analyzed_nothing_is_not_a_pass(
    tmp_path: Path,
) -> None:
    (tmp_path / "app.py").write_text(EVAL_ONLY, encoding="utf-8", newline="\n")
    finding = Finding(
        id="B307-app.py-2",
        rule_id="B307",
        title="eval",
        severity=Severity.MEDIUM,
        file=PurePosixPath("app.py"),
        line_start=2,
        line_end=2,
        message="eval",
        source="test",
    )
    after = EVAL_ONLY.replace("eval(x)", "int(x)")
    patch = validate_patch(_diff(EVAL_ONLY, after), finding, EVAL_ONLY, "test")
    result = verify_patch(patch, finding, tmp_path, _SilentScanner(), [finding])
    assert not result.verified
    assert "could not analyze" in (result.error or "")


SHELL_CONSTANT = (
    "import subprocess\n\n\n"
    "def f(x):\n    return eval(x)\n\n\n"
    'def g(y):\n    return subprocess.call("ls", shell=True)\n'
)


@pytest.mark.integration
def test_a_low_finding_traded_for_a_high_one_of_the_same_rule_is_blocked(
    tmp_path: Path,
) -> None:
    """Alert 12: the count of B602 stays 1 while its severity goes from LOW to HIGH."""
    after = SHELL_CONSTANT.replace("eval(x)", "int(x)").replace('call("ls"', "call(y")
    result = _verify(tmp_path, SHELL_CONSTANT, after)
    assert not result.verified
    assert "B602 in app.py" in (result.error or "")


@pytest.mark.integration
def test_lowering_the_severity_of_a_finding_is_not_an_introduction(
    tmp_path: Path,
) -> None:
    before = SHELL_CONSTANT.replace('call("ls"', "call(y")
    after = before.replace("eval(x)", "int(x)").replace("call(y", 'call("/bin/ls"')
    result = _verify(tmp_path, before, after)
    assert result.verified, result.error
    # The lower-severity B602 is the old finding, not a new injection finding.
    assert not any("B602" in item for item in result.introduced)


def test_the_suppression_pattern_still_matches_bandits() -> None:
    """A Bandit upgrade that widens what it honours must fail here, not slip through."""
    from bandit.core import manager

    assert manager.NOSEC_COMMENT.pattern == r"#\s*nosec:?\s*(?P<tests>[^#]+)?#?"
    assert not manager.NOSEC_COMMENT.flags & re.IGNORECASE


@pytest.mark.parametrize("line", ["y = 12# nosec", "y = f(12)  # nosec B101"])
def test_neutralizing_a_file_with_a_byte_order_mark_leaves_the_code_alone(
    line: str,
) -> None:
    """The tokenizer strips the mark, so its columns are one short of the source's."""
    source = "\ufeff" + line + "\n"
    neutral = neutralize_suppressions(source)
    assert neutral == source.replace("nosec", "no-sec")


@pytest.mark.parametrize("cookie", ["latin-1", "cp1252", "utf-7", "no-such-codec"])
def test_a_source_that_is_not_utf8_gets_no_verdict(cookie: str) -> None:
    assert not is_utf8_source(f"# -*- coding: {cookie} -*-\nx = 1\n")


@pytest.mark.parametrize(
    "head", ["", "\ufeff", "# coding: utf-8\n", "# coding: utf8\n"]
)
def test_a_utf8_source_however_declared_can_be_judged(head: str) -> None:
    assert is_utf8_source(head + "x = 1\n")

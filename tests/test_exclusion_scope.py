"""The host path and an empty rule list must not decide what Bandit skips."""

import fnmatch
import glob
from collections.abc import Sequence
from pathlib import Path

import pytest

from omnipatch.scanners.bandit_scanner import BanditScanner

SECRET = 'PASSWORD = "synthetic-not-a-real-credential"\n'


def scan_files(root: Path, excluded: Sequence[str]) -> set[str]:
    scanner = BanditScanner(excluded_dirs=tuple(excluded))
    return {finding.file.as_posix() for finding in scanner.scan(root)}


def write(path: Path, text: str = SECRET) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_exclusion_patterns_are_anchored_at_the_scanned_root(tmp_path: Path) -> None:
    from omnipatch.scanners.bandit_scanner import _exclusion_argument

    root = tmp_path / "Temp" / "repo"
    patterns = _exclusion_argument(root, ("Temp", "vendor")).split(",")

    def excluded(path: Path) -> bool:
        return any(fnmatch.fnmatch(str(path), pattern) for pattern in patterns)

    assert not excluded(root / "app.py"), (
        "a rule must not match the root's own ancestors"
    )
    assert not excluded(root / "pkg" / "app.py")
    assert excluded(root / "Temp" / "x.py"), "a top-level excluded directory"
    assert excluded(root / "pkg" / "Temp" / "x.py"), "a nested excluded directory"
    assert excluded(root / "vendor" / "x.py")
    assert excluded(root / "a" / "b" / "vendor" / "x.py")
    assert not excluded(root / "vendors" / "x.py"), "whole segments only"


@pytest.mark.parametrize("awkward", ["a[1]", "a*b", "a?b", "a,b", "a[b],c*d?"])
def test_the_root_is_matched_literally_and_cannot_split_the_list(
    tmp_path: Path, awkward: str
) -> None:
    """Glob characters and commas in the root path must neither widen nor split a pattern."""
    from omnipatch.scanners.bandit_scanner import _exclusion_argument

    root = tmp_path / awkward
    patterns = _exclusion_argument(root, ("vendor",)).split(",")
    assert len(patterns) == 2, patterns
    assert any(fnmatch.fnmatch(str(root / "vendor" / "x.py"), p) for p in patterns)
    sibling = tmp_path / awkward.replace("a", "z", 1)
    assert not any(
        fnmatch.fnmatch(str(sibling / "vendor" / "x.py"), p) for p in patterns
    )


def test_exclusion_patterns_are_not_the_old_unanchored_form(tmp_path: Path) -> None:
    from omnipatch.scanners.bandit_scanner import _exclusion_argument

    for pattern in _exclusion_argument(tmp_path, ("build",)).split(","):
        assert not pattern.startswith("*/"), pattern
        assert pattern.startswith(glob.escape(str(tmp_path)).replace(",", "?")), pattern


@pytest.mark.integration
def test_a_rule_naming_an_ancestor_of_the_root_drops_nothing(tmp_path: Path) -> None:
    """On Windows the rule is ``Temp``; on Linux ``tmp``; here it is a directory we make."""
    root = tmp_path / "Temp" / "repo"
    write(root / "app.py")
    write(root / "pkg" / "Temp" / "inner.py")
    assert scan_files(root, ("Temp",)) == {"app.py"}, (
        "only the repo's own Temp is excluded"
    )


@pytest.mark.integration
def test_an_empty_exclusion_list_drops_no_dot_github_or_cvs_path(
    tmp_path: Path,
) -> None:
    root = tmp_path / "repo"
    write(root / "app.py")
    write(root / ".github" / "deploy.py")
    write(root / "CVSnotes.py")
    assert scan_files(root, ()) == {"app.py", ".github/deploy.py", "CVSnotes.py"}


@pytest.mark.integration
def test_the_documented_exclusions_still_exclude(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    write(root / "app.py")
    write(root / ".venv" / "lib" / "probe.py")
    write(root / "pkg" / "node_modules" / "probe.py")
    write(root / "build" / "probe.py")
    defaults = (".venv", "node_modules", "build")
    assert scan_files(root, defaults) == {"app.py"}

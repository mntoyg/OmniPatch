"""A default scan exclusion must never hide a project's own source.

`build` and `dist` are ordinary package and directory names, so a default that skips them
drops real findings without the operator asking for it. Fixtures are synthetic.
"""

from pathlib import Path

from omnipatch.defaults import EXCLUDED_DIRS
from omnipatch.scanners.bandit_scanner import BanditScanner

SECRET = 'PASSWORD = "synthetic-not-a-real-credential"\n'


def test_the_default_list_names_only_tool_and_cache_directories() -> None:
    assert set(EXCLUDED_DIRS) == {
        ".venv",
        ".git",
        "node_modules",
        "__pycache__",
        ".tox",
    }


def test_source_under_a_directory_called_build_or_dist_is_scanned_by_default(
    tmp_path: Path,
) -> None:
    for name in ("build", "dist"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "settings.py").write_text(SECRET, encoding="utf-8")
    findings = BanditScanner(excluded_dirs=EXCLUDED_DIRS).scan(tmp_path)
    assert {finding.file.as_posix() for finding in findings} == {
        "build/settings.py",
        "dist/settings.py",
    }

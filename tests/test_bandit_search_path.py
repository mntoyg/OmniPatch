"""The scanner must not import Bandit from the directory the operator stands in."""

from pathlib import Path

import pytest

from omnipatch.scanners.bandit_scanner import BanditScanner


def test_a_bandit_package_in_the_working_directory_is_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    planted = tmp_path / "planted"
    package = planted / "bandit"
    package.mkdir(parents=True)
    marker = tmp_path / "ran.txt"
    body = f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n"
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "__main__.py").write_text(body, encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(planted)

    scanner = BanditScanner()
    assert scanner.is_available()
    scanner.scan(target)

    assert not marker.exists()

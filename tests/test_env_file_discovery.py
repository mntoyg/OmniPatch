"""configuration must not be read from the directory the operator happens to be in.

``.env`` used to be a path relative to the working directory, so running
``omnipatch scan --repo .`` inside a scanned repository loaded that repository's ``.env`` as
trusted configuration; it could select the stub scanner (fabricated findings, empty stderr).
The default ``.env`` is now the one beside this checkout's ``pyproject.toml``, and a ``.env``
in the working directory that is not that file is reported and ignored.

The real checkout ``.env`` may hold real credentials, so no test here reads it: the helper that
finds it is replaced with a temporary one.
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from omnipatch import config
from omnipatch.cli import app
from omnipatch.config import Settings, load_settings

# The conftest fixture replaces the finder for every test; this keeps the real one.
REAL_PROJECT_ENV_FILE = config._project_env_file
REAL_DEFAULT_ENV_FILE = config._default_env_file

SECRET = 'PASSWORD = "synthetic-not-a-real-credential"\n'


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    for key in list(os.environ):
        if key.startswith("OMNIPATCH_"):
            monkeypatch.delenv(key)


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def use_project_env(monkeypatch: pytest.MonkeyPatch, path: Path | None) -> None:
    monkeypatch.setattr(config, "_default_env_file", REAL_DEFAULT_ENV_FILE)
    monkeypatch.setattr(config, "_project_env_file", lambda root=None: path)


# ---------------------------------------------------------------- where .env is found


def test_the_working_directory_env_is_not_the_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    write(tmp_path / "repo" / ".env", "OMNIPATCH_MAX_FINDINGS=7\n")
    monkeypatch.chdir(tmp_path / "repo")
    use_project_env(monkeypatch, None)
    assert load_settings().max_findings == 10


def test_direct_settings_never_read_a_working_directory_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """``Settings()`` built outside ``load_settings`` must not fall back to ``./.env``."""
    write(tmp_path / ".env", "OMNIPATCH_MAX_FINDINGS=7\n")
    monkeypatch.chdir(tmp_path)
    assert Settings().max_findings == 10  # type: ignore[call-arg]


def test_the_checkout_env_is_still_loaded_from_any_working_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    project_env = write(tmp_path / "checkout" / ".env", "OMNIPATCH_MAX_FINDINGS=3\n")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    use_project_env(monkeypatch, project_env)
    assert load_settings().max_findings == 3


def test_an_explicit_env_file_is_honoured(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    chosen = write(tmp_path / "chosen.env", "OMNIPATCH_MAX_FINDINGS=4\n")
    use_project_env(monkeypatch, None)
    assert load_settings(env_file=str(chosen)).max_findings == 4


def test_no_env_file_means_none_is_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    write(tmp_path / ".env", "OMNIPATCH_MAX_FINDINGS=7\n")
    monkeypatch.chdir(tmp_path)
    use_project_env(monkeypatch, write(tmp_path / "checkout" / ".env", ""))
    assert load_settings(env_file=None).max_findings == 10


def test_project_env_file_needs_a_checkout_marker_and_an_env(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    assert REAL_PROJECT_ENV_FILE(root) is None, "no pyproject.toml, no .env"
    write(root / ".env", "")
    assert REAL_PROJECT_ENV_FILE(root) is None, "an installed package has no marker"
    write(root / "pyproject.toml", "")
    assert REAL_PROJECT_ENV_FILE(root) == root / ".env"
    (root / ".env").unlink()
    assert REAL_PROJECT_ENV_FILE(root) is None, "marker but no .env"


def test_the_real_project_env_lies_beside_this_checkouts_pyproject() -> None:
    found = REAL_PROJECT_ENV_FILE()
    if found is not None:
        assert found.name == ".env"
        assert (found.parent / "pyproject.toml").is_file()
        assert found.parent == Path(config.__file__).resolve().parents[2]


# ------------------------------------------------------- an ignored .env is reported


def test_a_working_directory_env_that_is_ignored_is_reported(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ignored = write(tmp_path / "repo" / ".env", "OMNIPATCH_SCANNER=stub\n")
    monkeypatch.chdir(tmp_path / "repo")
    use_project_env(monkeypatch, None)
    load_settings()
    err = capsys.readouterr().err
    assert "ignoring" in err
    assert str(ignored.resolve()) in err or ".env" in err
    assert "OMNIPATCH_SCANNER" not in err, "never echo values from the ignored file"


def test_no_report_when_the_working_directory_env_is_the_checkouts(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project_env = write(tmp_path / ".env", "OMNIPATCH_MAX_FINDINGS=3\n")
    monkeypatch.chdir(tmp_path)
    use_project_env(monkeypatch, project_env)
    assert load_settings().max_findings == 3
    assert capsys.readouterr().err == ""


def test_no_report_when_there_is_no_working_directory_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    use_project_env(monkeypatch, None)
    load_settings()
    assert capsys.readouterr().err == ""


def test_no_report_when_the_caller_chose_no_env_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(tmp_path / ".env", "OMNIPATCH_MAX_FINDINGS=7\n")
    monkeypatch.chdir(tmp_path)
    load_settings(env_file=None)
    assert capsys.readouterr().err == ""


# ------------------------------------------------------- end to end (the real command)


@pytest.mark.integration
def test_a_repository_env_cannot_replace_the_scanner_end_to_end(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The red team's proof shape, with the report: findings are the real ones."""
    repo = tmp_path / "repo"
    write(repo / "app.py", SECRET)
    write(repo / ".env", "OMNIPATCH_SCANNER=stub\n")
    use_project_env(monkeypatch, None)
    monkeypatch.chdir(repo)
    result = CliRunner().invoke(app, ["scan", "--repo", ".", "--json"])
    assert result.exit_code == 0, result.stderr
    assert {item["file"] for item in json.loads(result.stdout)} == {"app.py"}
    assert "ignoring" in result.stderr


def test_the_ignored_env_warning_cannot_carry_terminal_controls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    hostile = tmp_path / ("evil" + chr(0x202E) + "gpj.dir")
    write(hostile / ".env", "OMNIPATCH_SCANNER=stub\n")
    monkeypatch.chdir(hostile)

    config._report_ignored_working_directory_env(None)

    err = capsys.readouterr().err
    assert "warning: ignoring" in err and chr(0x202E) not in err

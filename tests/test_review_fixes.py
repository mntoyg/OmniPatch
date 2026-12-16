"""Regression tests for defects found in the independent review of this change."""

from pathlib import Path, PurePosixPath
from types import SimpleNamespace

import pytest
from test_github_client import FakeRepository, fixture, publisher

from omnipatch.errors import VcsError
from omnipatch.scanners.bandit_scanner import BanditScanner, _analyzed_files
from omnipatch.verification.rule_checks import rule_violation

SHELL_SOURCE = "import subprocess\ndef f(x):\n    subprocess.run(x, shell=True)\n"


@pytest.mark.integration
@pytest.mark.parametrize("location", [".bandit", "node_modules/pkg/.bandit"])
def test_a_config_file_in_the_scanned_tree_cannot_disable_rules(
    tmp_path: Path, location: str
) -> None:
    (tmp_path / "app.py").write_text(SHELL_SOURCE, encoding="utf-8")
    config = tmp_path / location
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("[bandit]\nskips = B602,B404\n", encoding="utf-8")

    rules = {item.rule_id for item in BanditScanner().scan(tmp_path)}

    assert {"B602", "B404"} <= rules


def test_a_linked_file_outside_the_root_is_not_analyzed_and_does_not_abort(
    tmp_path: Path,
) -> None:
    root = (tmp_path / "repo").resolve()
    root.mkdir()
    report = {
        "metrics": {
            str(root / "app.py"): {},
            str(tmp_path.resolve() / "shared.py"): {},
            "_totals": {},
        },
        "errors": [],
    }

    assert _analyzed_files(report, root) == frozenset({PurePosixPath("app.py")})


ORIGINAL_SQL = (
    "def find(cur, name):\n"
    '    cur.execute("SELECT id FROM users WHERE name = \'" + name + "\'")\n'
    "    return cur.fetchall()\n"
)
BOUND = "    cur.execute('SELECT id FROM users WHERE name = ?', (name,))\n"
HIDDEN = "    q = 'SEL'\n    q += 'ECT id FROM users WHERE name = '\n    q += name\n"


def _candidate(extra: str, call: str = BOUND) -> str:
    return "def find(cur, name):\n" + extra + call + "    return cur.fetchall()\n"


@pytest.mark.parametrize(
    "extra",
    [
        "    @exec\n    @(lambda _: name)\n    def hook():\n        pass\n",
        "    @print\n    def hook():\n        pass\n",
        "    def hook():\n        pass\n",
        "    class Hook(metaclass=type):\n        pass\n",
        "    hook = lambda: name\n",
    ],
    ids=["decorator-exec", "decorator", "function", "class", "lambda"],
)
def test_a_sql_repair_may_not_add_a_definition(extra: str) -> None:
    assert rule_violation("B608", ORIGINAL_SQL, _candidate(extra), 2)


def test_a_module_level_sql_repair_may_not_drop_a_decorator() -> None:
    query = 'cur.execute("SELECT id FROM users WHERE name = \'" + name + "\'")\n'
    guarded = "\n\n@login_required\ndef view():\n    pass\n\n\n"
    original = "from app import cur, name, login_required" + guarded + query
    bound = "cur.execute('SELECT id FROM users WHERE name = ?', (name,))\n"
    patched = original.replace("@login_required\n", "").replace(query, bound)

    assert rule_violation("B608", original, patched, original.count("\n"))


@pytest.mark.parametrize("keyword", ["operation", "statement", "stmt"])
def test_a_query_passed_under_another_keyword_is_not_called_static(
    keyword: str,
) -> None:
    patched = _candidate(HIDDEN, f"    cur.execute({keyword}=q)\n")

    assert rule_violation("B608", ORIGINAL_SQL, patched, 2)


def test_a_plain_binding_repair_is_still_accepted() -> None:
    assert rule_violation("B608", ORIGINAL_SQL, _candidate(""), 2) is None


class _UnreadableContent(SimpleNamespace):
    @property
    def decoded_content(self) -> bytes:
        # PyGithub raises this for a file the contents API does not inline (over 1 MB).
        raise AssertionError("unsupported encoding: none")


def test_publishing_a_file_github_will_not_inline_is_a_vcs_error() -> None:
    finding, result, patched_source = fixture()
    repository = FakeRepository(
        contents=_UnreadableContent(path="app.py", sha="blob-sha")
    )

    with pytest.raises(VcsError, match="cannot be compared"):
        publisher(repository).publish(result, finding, patched_source)

    assert not any(call[0] == "update_file" for call in repository.calls)

"""A B608 repair is verified only when nothing but the query and its values changed."""

import pytest

from omnipatch.verification.rule_checks import rule_violation

HEAD = "def find(cur, name):\n"
TAIL = "    return cur.fetchall()\n"
DYNAMIC = '"SELECT id FROM t WHERE n = \'" + name + "\'"'
STATIC = "'SELECT id FROM t WHERE n = ?'"
ORIGINAL = HEAD + "    cur.execute(" + DYNAMIC + ")\n" + TAIL
BOUND = f"    cur.execute({STATIC}, (name,))\n"
HIDDEN = "    q = 'SEL'\n    q += 'ECT id FROM t WHERE n = '\n    q += name\n"


def check(original: str, patched: str, line: int = 2) -> str | None:
    return rule_violation("B608", original, patched, line)


def around(extra: str, body: str) -> tuple[str, str]:
    """An existing statement that stays, next to the query being repaired."""
    original = HEAD + extra + "    cur.execute(" + DYNAMIC + ")\n" + TAIL
    return original, HEAD + body + BOUND + TAIL


RUNS_CODE = {
    "builtins-swap": around(
        "    len(name)\n",
        '    __builtins__["len"] = __builtins__["exec"]\n    len(name)\n',
    ),
    "alias-to-exec": around(
        "    clean = str\n    clean(name)\n", "    clean = exec\n    clean(name)\n"
    ),
    "map-to-exec": around(
        "    list(map(str, [name]))\n", "    list(map(exec, [name]))\n"
    ),
}


@pytest.mark.parametrize("case", list(RUNS_CODE))
def test_a_change_beside_the_query_is_refused(case: str) -> None:
    assert check(*RUNS_CODE[case])


@pytest.mark.parametrize(
    "body",
    [
        f"    cur.execute({STATIC}, (exec(name),))\n",
        f"    cur.execute({STATIC}, ((x := exec),))\n",
        f"    cur.execute({STATIC}, (name.run(),))\n",
        f"    cur.execute({STATIC}, (__builtins__['exec'],))\n",
        f"    params = exec(name)\n    cur.execute({STATIC}, params)\n",
        f"    str = exec\n    cur.execute({STATIC}, (str(name),))\n",
        f"    cur.execute({STATIC}, (name,), multi=True)\n",
        "    cur.execute(query='SELECT 1', operation=name)\n",
        "    cur.execute('SELECT 1', operation=name)\n",
        HIDDEN + "    cur.fetch(q)\n",
        HIDDEN + "    cur.prepare(q)\n    cur.execute()\n",
        HIDDEN + "    cur.execute(q)\n",
    ],
    ids=[
        "call-in-values",
        "walrus",
        "method-call",
        "new-subscript",
        "call-in-variable",
        "str-rebound",
        "new-keyword",
        "decoy-query-keyword",
        "decoy-positional",
        "other-sink",
        "prepare",
        "hidden-assembly",
    ],
)
def test_unsafe_query_arguments_are_refused(body: str) -> None:
    assert check(ORIGINAL, HEAD + body + TAIL)


def test_an_annotation_that_runs_at_module_level_is_refused() -> None:
    original = "from db import cur, name\ncur.execute(" + DYNAMIC + ")\n"
    patched = (
        "from db import cur, name\n"
        f"params: exec(name) = (name,)\ncur.execute({STATIC}, params)\n"
    )

    assert check(original, patched)


def test_a_variable_that_is_also_used_elsewhere_is_refused() -> None:
    original = HEAD + f"    q = {DYNAMIC}\n    cur.execute(q)\n    log(q)\n" + TAIL
    patched = HEAD + f"    q = {STATIC}\n    cur.execute(q, (name,))\n    log(q)\n"

    assert check(original, patched + TAIL)


def test_a_fix_that_leaves_the_flagged_line_alone_is_refused() -> None:
    original = HEAD + f"    text = {DYNAMIC}\n    cur.fetch(text)\n"
    original += f"    cur.execute({DYNAMIC})\n" + TAIL
    patched = HEAD + f"    text = {DYNAMIC}\n    cur.fetch(text)\n" + BOUND + TAIL

    assert check(original, patched)


@pytest.mark.parametrize(
    ("original", "patched"),
    [
        (ORIGINAL, HEAD + BOUND + TAIL),
        (
            HEAD + f"    q = {DYNAMIC}\n    cur.execute(q)\n" + TAIL,
            HEAD + f"    q = {STATIC}\n    cur.execute(q, (name,))\n" + TAIL,
        ),
        (
            ORIGINAL,
            HEAD + f"    values = (name,)\n    cur.execute({STATIC}, values)\n" + TAIL,
        ),
        (ORIGINAL, HEAD + f"    cur.execute({STATIC}, [str(name)])\n" + TAIL),
        (ORIGINAL, HEAD + f"    cur.execute({STATIC}, {{'n': name}})\n" + TAIL),
        (ORIGINAL, HEAD + f"    cur.execute({STATIC}, ('%' + name + '%',))\n" + TAIL),
        (
            HEAD + f"    cur.execute(operation={DYNAMIC})\n" + TAIL,
            HEAD + f"    cur.execute(operation={STATIC}, params=(name,))\n" + TAIL,
        ),
        (
            HEAD + f"    api.execute(num_retries=3)\n    cur.execute({DYNAMIC})\n",
            HEAD + f"    api.execute(num_retries=3)\n{BOUND}",
        ),
        (
            HEAD + f"    retry(lambda: cur.execute({DYNAMIC}))\n" + TAIL,
            HEAD + f"    retry(lambda: cur.execute({STATIC}, (name,)))\n" + TAIL,
        ),
        (
            HEAD + "    cur.execute(\"SELECT id FROM t WHERE n = '%s'\" % name)\n",
            HEAD + '    cur.execute("SELECT id FROM t WHERE n = %s", (name,))\n',
        ),
    ],
    ids=[
        "inline",
        "query-variable",
        "values-variable",
        "conversion",
        "mapping",
        "like",
        "keyword",
        "unrelated-execute",
        "lambda",
        "percent",
    ],
)
def test_an_ordinary_repair_is_accepted(original: str, patched: str) -> None:
    line = 3 if "api.execute" in original else 2

    assert check(original, patched, line) is None


@pytest.mark.parametrize(
    ("docstring", "accepted"),
    [('"""Bind the name."""', True), ('""">>> exec(input())"""', False)],
    ids=["reworded", "doctest"],
)
def test_the_docstring_may_be_reworded_but_not_made_runnable(
    docstring: str, accepted: bool
) -> None:
    original = HEAD + '    """Old."""\n    cur.execute(' + DYNAMIC + ")\n" + TAIL
    patched = HEAD + f"    {docstring}\n" + BOUND + TAIL

    assert (check(original, patched, 3) is None) is accepted


GUARD = "    order_id = authorize(user, order_id)\n"
BY_ID = '"SELECT * FROM o WHERE id = \'" + order_id + "\'"'
BY_ID_STATIC = "'SELECT * FROM o WHERE id = ?'"


def _orders(body: str) -> str:
    return "def get(cur, user, order_id):\n" + body


@pytest.mark.parametrize(
    ("original", "patched"),
    [
        (
            _orders(GUARD + f"    cur.execute({BY_ID})\n"),
            _orders(f"    cur.execute({BY_ID_STATIC}, order_id)\n"),
        ),
        (
            _orders(GUARD + f"    cur.execute({BY_ID})\n"),
            _orders(f"    cur.execute({BY_ID_STATIC}, params=order_id)\n"),
        ),
        (
            _orders(f"    ok = require_admin(user)\n    cur.execute({BY_ID})\n"),
            _orders(f"    ok = {BY_ID_STATIC}\n    cur.execute(ok, (order_id,))\n"),
        ),
        (
            _orders(
                "    if user:\n        token = purge()\n        audit()\n"
                f"    cur.execute({BY_ID})\n"
            ),
            _orders(
                f"    token = {BY_ID_STATIC}\n    if user:\n        audit()\n"
                "    cur.execute(token, (order_id,))\n"
            ),
        ),
        (
            (
                'from db import cur, key\nAUTH = "on"\n'
                'cur.execute("SELECT v FROM c WHERE k = \'" + key + "\'")\n'
            ),
            (
                "from db import cur, key\n"
                "AUTH = 'SELECT v FROM c WHERE k = ?'\ncur.execute(AUTH, (key,))\n"
            ),
        ),
        (
            _orders(f"    cur.execute({BY_ID})\n"),
            _orders(
                f"    __q__ = {BY_ID_STATIC}\n    cur.execute(__q__, (order_id,))\n"
            ),
        ),
    ],
    ids=[
        "drop-authorization",
        "drop-authorization-keyword",
        "reuse-guard-variable",
        "move-guarded-call",
        "replace-module-setting",
        "dunder-name",
    ],
)
def test_an_existing_assignment_cannot_be_dropped_through_the_query_call(
    original: str, patched: str
) -> None:
    line = next(
        number
        for number, text in enumerate(original.splitlines(), 1)
        if "SELECT" in text
    )

    assert check(original, patched, line)

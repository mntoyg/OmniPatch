"""Rule-specific limits on what may be called verified, whatever the scanner reports.

Bandit stops reporting shell-injection and SQL findings for several constructs that are
still injectable, so a finding that disappeared is not enough for these rules. A list
of dangerous shapes can never be complete, so these checks allow instead of
forbid: shell repairs are left to a person, and a SQL repair may only bind.
"""

import ast
from collections import Counter

# A fixed program can still be a shell or an interpreter that runs its argument.
_SHELL_RULES = frozenset({"B602", "B604", "B605", "B609"})
# A new finding of one of these blocks at any severity. Code, not configuration,
# so that no setting can switch the floor off.
INJECTION_RULES = frozenset(
    {"B102", "B307", "B701", *(f"B{number}" for number in range(601, 610))}
)
_SQL_METHODS = frozenset({"execute", "executemany", "executescript"})
_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def rule_violation(
    rule_id: str, original_source: str, patched_source: str, finding_line: int
) -> str | None:
    """Why the candidate cannot be verified for its rule, or None."""
    if rule_id in _SHELL_RULES:
        return (
            f"{rule_id} repairs are not verified automatically, because a fixed "
            "program can still be a shell; review the candidate and apply it yourself."
        )
    if rule_id != "B608":
        return None
    try:
        original = ast.parse(original_source)
        patched = ast.parse(patched_source)
        return _b608_violation(original, patched, finding_line)
    except (SyntaxError, RecursionError, MemoryError):
        return "B608 candidate could not be analyzed; review it manually."


# ------------------------------------------------------------------ scopes


def _definitions(tree: ast.Module) -> list[tuple[tuple[str, ...], ast.AST]]:
    """Every function and class at any depth, with its qualified name."""
    found: list[tuple[tuple[str, ...], ast.AST]] = []
    pending: list[tuple[tuple[str, ...], ast.AST]] = [((), tree)]
    while pending:
        names, node = pending.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _DEFINITIONS):
                qualified = (*names, child.name)
                found.append((qualified, child))
                pending.append((qualified, child))
            else:
                pending.append((names, child))
    return found


def _enclosing(tree: ast.Module, line: int) -> tuple[str, ...]:
    """Qualified name of the innermost definition holding a line; () is module level."""
    holding = [
        names
        for names, node in _definitions(tree)
        if isinstance(node, _DEFINITIONS)
        and node.lineno <= line <= (node.end_lineno or node.lineno)
    ]
    return max(holding, key=len, default=())


def _only_definition(tree: ast.Module, names: tuple[str, ...]) -> ast.AST | None:
    """The one definition of that name; None when absent or ambiguous."""
    matches = [node for found, node in _definitions(tree) if found == names]
    return matches[0] if len(matches) == 1 else None


def _without_body(tree: ast.Module, scope: ast.AST) -> str:
    """The module with the scope's body blanked, to compare everything else."""
    if isinstance(scope, _DEFINITIONS):
        scope.body = [ast.Pass()]
    return ast.dump(tree)


# ------------------------------------------------------------------ names


def _bound_name(node: ast.AST) -> str | None:
    """The name this node binds or deletes, through any syntax that can."""
    if isinstance(node, ast.Name):
        return None if isinstance(node.ctx, ast.Load) else node.id
    if isinstance(node, ast.arg):
        return node.arg
    if isinstance(node, ast.alias):
        return node.asname or node.name.partition(".")[0]
    if isinstance(node, ast.MatchMapping):
        return node.rest
    if isinstance(node, (ast.MatchAs, ast.MatchStar, ast.ExceptHandler)):
        return node.name
    return node.name if isinstance(node, _DEFINITIONS) else None


def _only_binding(name: str, nodes: list[ast.AST]) -> ast.expr | None:
    """The value of a name bound exactly once, by a plain assignment; else None."""
    bindings = 0
    values: list[ast.expr] = []
    for node in nodes:
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return None
        bindings += _bound_name(node) == name
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        if value is not None:
            values += [
                value
                for target in targets
                if isinstance(target, ast.Name) and target.id == name
            ]
    return values[0] if bindings == 1 and len(values) == 1 else None


# ------------------------------------------------------------------ B608


def _is_static_query(call: ast.Call, nodes: list[ast.AST]) -> bool:
    keywords = {item.arg: item.value for item in call.keywords}
    if None in keywords:
        return False
    query = call.args[0] if call.args else keywords.get("query", keywords.get("sql"))
    if query is None:
        # A keyword this check does not know may be the query.
        return not keywords
    if isinstance(query, ast.Name):
        query = _only_binding(query.id, nodes)
    return isinstance(query, ast.Constant) and isinstance(query.value, str)


def _every_query_is_static(nodes: list[ast.AST]) -> bool:
    return all(
        _is_static_query(node, nodes)
        for node in nodes
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _SQL_METHODS
    )


def _reach(tree: ast.Module) -> Counter[tuple[str, str]]:
    """What the code can reach: calls, attributes, imports and definitions.

    Applying a decorator, a metaclass or a base class runs code with no call node,
    so every definition counts together with those.
    """
    reach: Counter[tuple[str, str]] = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            reach["call", ast.dump(node.func)] += 1
        elif isinstance(node, ast.Attribute):
            reach["attribute", f"{ast.dump(node.value)}.{node.attr}"] += 1
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            reach["import", ast.dump(node)] += 1
        elif isinstance(node, ast.Lambda):
            reach["definition", ast.dump(node)] += 1
        elif isinstance(node, _DEFINITIONS):
            header: list[ast.AST] = [*node.decorator_list]
            if isinstance(node, ast.ClassDef):
                header += [*node.bases, *node.keywords]
            dumped = ",".join(ast.dump(item) for item in header)
            reach["definition", f"{type(node).__name__} {node.name} {dumped}"] += 1
    return reach


def _rebinds_a_callee(original: ast.Module, patched: ast.Module) -> bool:
    """True when the patch newly binds a name that the code calls."""

    def bound(tree: ast.Module) -> Counter[str]:
        return Counter(
            name for node in ast.walk(tree) if (name := _bound_name(node)) is not None
        )

    called = {
        node.func.id
        for node in ast.walk(patched)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    return bool(called & set(bound(patched) - bound(original)))


def _b608_violation(
    original: ast.Module, patched: ast.Module, finding_line: int
) -> str | None:
    before_reach, after_reach = _reach(original), _reach(patched)
    if after_reach - before_reach or _rebinds_a_callee(original, patched):
        return (
            "B608 candidate adds a call, attribute access, import or definition; "
            "only binding parameters is verified automatically."
        )
    names = _enclosing(original, finding_line)
    scope: ast.AST | None = patched
    before: ast.AST | None = original
    if names:
        scope = _only_definition(patched, names)
        before = _only_definition(original, names)
    if scope is None or before is None:
        return "B608 candidate removed, renamed or duplicated the finding's scope."
    if not _every_query_is_static(list(ast.walk(scope))):
        return "B608 candidate still executes SQL that is not a static string."
    # Blanking the bodies changes the trees, so this comparison comes last.
    if names and _without_body(original, before) != _without_body(patched, scope):
        return "B608 candidate changes code outside the finding's function."
    return None

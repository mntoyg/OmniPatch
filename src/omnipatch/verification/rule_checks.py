"""Rule-specific limits on what may be called verified, whatever the scanner reports.

Bandit stops reporting shell-injection and SQL findings for several constructs that are
still injectable, so a finding that disappeared is not enough for these rules. A list
of dangerous shapes can never be complete, so these checks allow instead of
forbid: shell repairs are left to a person, and a SQL repair may change the query
and the values bound to it, nothing else.
"""

import ast

# A fixed program can still be a shell or an interpreter that runs its argument.
_SHELL_RULES = frozenset({"B602", "B604", "B605", "B609"})
# A new finding of one of these blocks at any severity. Code, not configuration,
# so that no setting can switch the floor off.
INJECTION_RULES = frozenset(
    {"B102", "B307", "B701", *(f"B{number}" for number in range(601, 610))}
)
_SQL_METHODS = frozenset({"execute", "executemany", "executescript"})
# Keyword names under which drivers take the query and the values bound to it.
_QUERY_KEYWORDS = ("query", "sql", "operation", "statement")
_VALUE_KEYWORDS = frozenset({"params", "parameters"})
_CONVERSIONS = frozenset({"str", "int", "float"})
_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_ONLY_BINDING = "only binding parameters is verified automatically."
_BEYOND_THE_QUERY = (
    f"B608 candidate changes more than the query and its values; {_ONLY_BINDING}"
)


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


def _walk_scope(scope: ast.AST) -> list[ast.AST]:
    """The scope's nodes in source order, nested functions and classes left out."""
    found: list[ast.AST] = []
    pending = list(ast.iter_child_nodes(scope))[::-1]
    while pending:
        node = pending.pop()
        if isinstance(node, _DEFINITIONS):
            continue
        found.append(node)
        pending.extend(list(ast.iter_child_nodes(node))[::-1])
    return found


def _sql_calls(nodes: list[ast.AST]) -> list[ast.Call]:
    return [
        node
        for node in nodes
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _SQL_METHODS
    ]


def _query_of(call: ast.Call) -> ast.expr | None:
    if call.args:
        return call.args[0]
    keywords = (item for item in call.keywords if item.arg in _QUERY_KEYWORDS)
    return next((item.value for item in keywords), None)


def _is_static(query: ast.expr | None, nodes: list[ast.AST]) -> bool:
    if isinstance(query, ast.Name):
        query = _only_binding(query.id, nodes)
    return isinstance(query, ast.Constant) and isinstance(query.value, str)


def _target(node: ast.AST) -> str | None:
    """The single plain name an assignment statement writes, if that is all it does."""
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target: ast.expr = node.targets[0]
    elif (
        isinstance(node, ast.AugAssign)
        or isinstance(node, ast.AnnAssign)
        and node.value is not None
    ):
        target = node.target
    else:
        return None
    return target.id if isinstance(target, ast.Name) else None


def _inert(node: ast.AST, known: set[str], conversions: frozenset[str]) -> bool:
    """True when evaluating this can do nothing the original query did not do."""
    if isinstance(node, ast.Constant) or ast.dump(node) in known:
        return True
    parts: list[ast.expr]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        parts = node.elts
    elif isinstance(node, ast.Dict):
        if not all(isinstance(key, ast.Constant) for key in node.keys):
            return False
        parts = node.values
    elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        parts = [node.left, node.right]
    elif isinstance(node, ast.JoinedStr):
        parts = node.values
    elif isinstance(node, ast.FormattedValue):
        parts = [node.value] + ([node.format_spec] if node.format_spec else [])
    elif (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in conversions
        and not node.keywords
    ):
        parts = node.args
    else:
        return False
    return all(_inert(part, known, conversions) for part in parts)


def _arguments_allowed(
    call: ast.Call,
    original: ast.Call,
    known: set[str],
    conversions: frozenset[str],
) -> bool:
    """A repaired call binds inert values to its query, and takes nothing new."""
    query = _query_of(call)
    if len(call.args) > 2:
        return False
    if not all(_inert(value, known, conversions) for value in call.args[1:]):
        return False
    before = {item.arg: ast.dump(item.value) for item in original.keywords}
    for item in call.keywords:
        if item.arg is None:
            return False
        if item.value is query:
            allowed = item.arg in before
        elif item.arg in _VALUE_KEYWORDS:
            allowed = _inert(item.value, known, conversions)
        else:
            allowed = before.get(item.arg) == ast.dump(item.value)
        if not allowed:
            return False
    return True


def _drop_docstring(scope: ast.AST) -> None:
    """A repair may reword the docstring, unless doctest would run the new one."""
    if not isinstance(scope, (ast.Module, *_DEFINITIONS)) or not scope.body:
        return
    text = ast.get_docstring(scope, clean=False)
    if text is not None and ">>>" not in text:
        del scope.body[0]


class _DropAssignments(ast.NodeTransformer):
    """Remove the statements that only feed the repaired call."""

    def __init__(self, owned: set[str]) -> None:
        self.owned = owned

    def visit(self, node: ast.AST) -> ast.AST | None:
        if isinstance(node, _DEFINITIONS):
            return node
        if _target(node) in self.owned:
            return None
        return self.generic_visit(node)


def _uses(scope: ast.AST, owned: set[str]) -> bool:
    return any(
        (isinstance(node, ast.Name) and node.id in owned)
        or (
            isinstance(node, (ast.Global, ast.Nonlocal))
            and not owned.isdisjoint(node.names)
        )
        for node in ast.walk(scope)
    )


def _b608_violation(
    original: ast.Module, patched: ast.Module, finding_line: int
) -> str | None:
    names = _enclosing(original, finding_line)
    before: ast.AST | None = original
    scope: ast.AST | None = patched
    if names:
        before = _only_definition(original, names)
        scope = _only_definition(patched, names)
    if before is None or scope is None:
        return "B608 candidate removed, renamed or duplicated the finding's scope."

    old_nodes, new_nodes = _walk_scope(before), _walk_scope(scope)
    old_calls, new_calls = _sql_calls(old_nodes), _sql_calls(new_nodes)
    if len(old_calls) != len(new_calls):
        return f"B608 candidate adds or removes a query; {_ONLY_BINDING}"
    old_all = list(ast.walk(before))
    pairs = [
        (old, new)
        for old, new in zip(old_calls, new_calls, strict=True)
        if _query_of(old) is not None and not _is_static(_query_of(old), old_all)
    ]
    # Only the statements that fed the original query may go. Passing some other
    # existing name to the repaired call must not excuse dropping its assignments.
    existing = {_bound_name(node) for node in ast.walk(original)} | {
        node.id for node in ast.walk(original) if isinstance(node, ast.Name)
    }
    fed = {
        query.id for old, _ in pairs if isinstance(query := _query_of(old), ast.Name)
    }
    passed = {
        value.id
        for _, new in pairs
        for value in (*new.args, *(item.value for item in new.keywords))
        if isinstance(value, ast.Name)
    }
    owned = fed | {name for name in passed - existing if not name.startswith("__")}
    old_feeds = [node for node in old_nodes if _target(node) in owned]
    new_feeds = [node for node in new_nodes if _target(node) in owned]

    changeable: list[ast.stmt | ast.expr] = [old for old, _ in pairs]
    changeable += [node for node in old_feeds if isinstance(node, ast.stmt)]
    if not any(
        node.lineno <= finding_line <= (node.end_lineno or node.lineno)
        for node in changeable
    ):
        return "B608 candidate does not repair a query on the flagged line."

    roots: list[ast.expr] = [
        value
        for old, _ in pairs
        for value in (*old.args, *(item.value for item in old.keywords))
    ]
    roots += [
        node.value
        for node in old_feeds
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and node.value
    ]
    known = {
        ast.dump(part)
        for root in roots
        for part in ast.walk(root)
        if isinstance(part, ast.expr)
    }
    # A name the repair assigns itself may be passed on; its value is checked below.
    known |= {
        ast.dump(ast.Name(id=name, ctx=ast.Load()))
        for node in new_feeds
        if (name := _target(node)) is not None
    }
    conversions = _CONVERSIONS - {_bound_name(node) for node in ast.walk(patched)}
    annotations = {
        ast.dump(node.annotation)
        for node in old_feeds
        if isinstance(node, ast.AnnAssign)
    }
    for node in new_feeds:
        if (
            isinstance(node, ast.AnnAssign)
            and ast.dump(node.annotation) not in annotations
        ):
            return _BEYOND_THE_QUERY
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and (
            node.value is None or not _inert(node.value, known, conversions)
        ):
            return _BEYOND_THE_QUERY
    new_all = list(ast.walk(scope))
    if not all(_is_static(_query_of(new), new_all) for _, new in pairs):
        return "B608 candidate still executes SQL that is not a static string."
    if not all(_arguments_allowed(new, old, known, conversions) for old, new in pairs):
        return _BEYOND_THE_QUERY

    # Everything that may change is taken out; what is left must be identical.
    for pair in pairs:
        for call in pair:
            call.args, call.keywords = [], []
    for tree_scope in (before, scope):
        _drop_docstring(tree_scope)
        _DropAssignments(owned).generic_visit(tree_scope)
        if _uses(tree_scope, owned):
            return _BEYOND_THE_QUERY
    if ast.dump(original) != ast.dump(patched):
        return _BEYOND_THE_QUERY
    return None

"""Verify validated patches by scanning their materialized file in isolation."""

from collections import Counter
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Literal

from omnipatch.codebase.repo_io import patched_sandbox
from omnipatch.codebase.source import source_sha256
from omnipatch.errors import PatchApplyError
from omnipatch.models import Finding, Patch, PatchResult
from omnipatch.scanners.base import ReportsAnalyzedFiles, Scanner
from omnipatch.validation.patch_validator import materialize_patch_source
from omnipatch.verification.rule_checks import INJECTION_RULES, rule_violation
from omnipatch.verification.suppressions import (
    adds_suppression,
    is_utf8_source,
    neutralize_suppressions,
)


def _scan_isolated(
    scanner: Scanner, file: PurePosixPath, source: str, root: Path
) -> list[Finding] | None:
    """Scan one source text outside the repository; None when it was not analyzed."""
    with patched_sandbox(file, source, forbidden_root=root) as sandbox_root:
        scan_root = sandbox_root.resolve()
        if scan_root.is_relative_to(root):
            raise PatchApplyError("Temporary sandbox is inside the source repository")
        findings = scanner.scan(scan_root)
        if (
            isinstance(scanner, ReportsAnalyzedFiles)
            and file not in scanner.analyzed_files
        ):
            return None
    return findings


def _counts_by_rule(
    findings: Sequence[Finding], file: PurePosixPath
) -> Counter[tuple[str, str]]:
    """Count one file's findings per rule."""
    return Counter(
        (item.rule_id, item.file.as_posix()) for item in findings if item.file == file
    )


def _introduced_severity(
    pair: tuple[str, str],
    before: Sequence[Finding],
    after: Sequence[Finding],
) -> int | None:
    """Severity rank of what the patch added for one rule, or None when nothing was.

    More findings than before counts at the worst severity now present. The same
    number counts when more of them are at or above some severity than before, so a
    LOW cannot be traded for a HIGH of the same rule.
    """

    def ranks(findings: Sequence[Finding]) -> list[int]:
        return [
            item.severity.rank
            for item in findings
            if (item.rule_id, item.file.as_posix()) == pair
        ]

    old, new = ranks(before), ranks(after)
    if len(new) > len(old):
        return max(new)
    for level in sorted(set(new), reverse=True):
        if sum(r >= level for r in new) > sum(r >= level for r in old):
            return level
    return None


def verify_patch(
    patch: Patch,
    finding: Finding,
    repo_root: Path,
    scanner: Scanner,
    baseline: Sequence[Finding],
    policy: Literal["severity", "strict"] = "severity",
) -> PatchResult:
    """Re-scan the patched file in isolation and judge the patch."""
    if policy not in ("severity", "strict"):
        raise PatchApplyError(f"Unknown verification policy: {policy}")
    root = repo_root.resolve()
    if patch.finding_id != finding.id or patch.touched_files != (finding.file,):
        raise PatchApplyError("Patch metadata does not match the finding")
    source_path = (root / Path(finding.file.as_posix())).resolve()
    if not source_path.is_relative_to(root):
        raise PatchApplyError(
            f"Finding path resolves outside repository: {finding.file}"
        )
    try:
        original_source = source_path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeError) as exc:
        raise PatchApplyError(f"Unable to read finding source: {finding.file}") from exc

    if patch.source_sha256 != source_sha256(original_source):
        return PatchResult(
            patch=patch,
            applied=False,
            verified=False,
            error="Repository source changed after patch validation.",
        )
    patched_source = materialize_patch_source(
        patch.unified_diff, finding, original_source
    )
    # Suppression comments must not decide the verdict: they are made inert in both
    # versions and each version is scanned as if they had never been written.
    if not (is_utf8_source(original_source) and is_utf8_source(patched_source)):
        return PatchResult(
            patch=patch,
            applied=True,
            verified=False,
            error=(
                f"Scanner could not analyze {finding.file.as_posix()} reliably: it "
                "declares an encoding other than UTF-8; no verdict is possible."
            ),
        )
    original_view = neutralize_suppressions(original_source)
    patched_view = neutralize_suppressions(patched_source)
    after = _scan_isolated(scanner, finding.file, patched_source, root)
    unhidden_after = after
    if after is not None and patched_view != patched_source:
        unhidden_after = _scan_isolated(scanner, finding.file, patched_view, root)
    unhidden_before: list[Finding] | None = list(baseline)
    if original_view != original_source:
        unhidden_before = _scan_isolated(scanner, finding.file, original_view, root)
    if after is None or unhidden_after is None or unhidden_before is None:
        return PatchResult(
            patch=patch,
            applied=True,
            verified=False,
            error=(
                f"Scanner could not analyze {finding.file.as_posix()}; "
                "no verdict is possible."
            ),
        )

    baseline_counts = _counts_by_rule(baseline, finding.file)
    before_counts = _counts_by_rule(unhidden_before, finding.file)
    after_counts = _counts_by_rule(unhidden_after, finding.file)
    target = (finding.rule_id, finding.file.as_posix())
    blocking: list[tuple[str, str]] = []
    tolerated: list[str] = []
    for pair in sorted(after_counts):
        severity = _introduced_severity(pair, unhidden_before, unhidden_after)
        if severity is None:
            continue
        if (
            policy == "strict"
            or pair[0] in INJECTION_RULES
            or severity >= finding.severity.rank
        ):
            blocking.append(pair)
        else:
            tolerated.append(f"{pair[0]} in {pair[1]}")
    reasons: list[str] = []
    if not baseline_counts[target]:
        reasons.append(
            f"Target finding {finding.rule_id} in {finding.file.as_posix()} "
            "was absent from the baseline scan."
        )
    # Findings of this rule that were already suppressed may stay; no other may.
    already_suppressed = max(before_counts[target] - baseline_counts[target], 0)
    still_reported = any(
        item.rule_id == finding.rule_id and item.file == finding.file for item in after
    )
    if still_reported or after_counts[target] > already_suppressed:
        reasons.append(
            f"Target finding {finding.rule_id} in {finding.file.as_posix()} survived."
        )
    if adds_suppression(original_source, patched_source):
        reasons.append("Patch adds a scanner suppression comment.")
    violation = rule_violation(
        finding.rule_id, original_source, patched_source, finding.line_start
    )
    if violation:
        reasons.append(violation)
    if blocking:
        labels = ", ".join(f"{rule} in {file}" for rule, file in blocking)
        reasons.append(f"Patch introduced new findings: {labels}.")
    error = " ".join(reasons) if reasons else None
    return PatchResult(
        patch=patch,
        applied=True,
        verified=error is None,
        error=error,
        introduced=tuple(tolerated),
    )

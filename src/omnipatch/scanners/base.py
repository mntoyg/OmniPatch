"""Scanner protocol contract."""

from pathlib import Path, PurePosixPath
from typing import Protocol, runtime_checkable

from omnipatch.models import Finding


@runtime_checkable
class ReportsAnalyzedFiles(Protocol):
    """A scanner that can say which files its last scan really analyzed."""

    analyzed_files: frozenset[PurePosixPath]


class Scanner(Protocol):
    """Interface implemented by scanners."""

    name: str

    def is_available(self) -> bool:
        """False when the backing tool is missing. Must never raise."""
        ...

    def scan(self, repo_root: Path) -> list[Finding]:
        """Raise ScannerError on failure. Never return [] to mask an error."""
        ...

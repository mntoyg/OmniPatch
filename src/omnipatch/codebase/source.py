"""Fingerprint source text so a patch stays bound to the revision it was built from."""

import hashlib


def normalize_source_text(source: str) -> str:
    """Apply the newline normalization that reading a file as text applies."""
    return source.replace("\r\n", "\n").replace("\r", "\n")


def source_sha256(source: str) -> str:
    """Return the fingerprint of the normalized UTF-8 source."""
    return hashlib.sha256(normalize_source_text(source).encode("utf-8")).hexdigest()

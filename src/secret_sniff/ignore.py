"""Ignore-path and inline suppression helpers."""

from fnmatch import fnmatch
from pathlib import Path

IGNORED_DIRECTORIES = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"})
INLINE_MARKERS = ("#nosecret", "# nosecret", "# secret-sniff: ignore")


def load_ignore_patterns(root: Path) -> tuple[str, ...]:
    """Read non-empty glob patterns from ``root/.secretsignore``."""
    ignore_file = root / ".secretsignore"
    if not ignore_file.is_file():
        return ()
    patterns: list[str] = []
    for line in ignore_file.read_text(encoding="utf-8").splitlines():
        pattern = line.split("#", 1)[0].strip()
        if pattern:
            patterns.append(pattern)
    return tuple(patterns)


def is_ignored_path(path: str, patterns: tuple[str, ...] = ()) -> bool:
    """Check standard excluded directories and user-defined glob patterns."""
    normalized = path.replace("\\", "/").lstrip("./")
    if any(part in IGNORED_DIRECTORIES for part in normalized.split("/")):
        return True
    return any(fnmatch(normalized, pattern) or fnmatch("/" + normalized, pattern) for pattern in patterns)


def is_suppressed_line(line: str) -> bool:
    """Return whether an inline opt-out marker appears in a source line."""
    lowered = line.lower()
    return any(marker in lowered for marker in INLINE_MARKERS)

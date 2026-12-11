"""Text and filesystem scanning implementation."""

from collections.abc import Iterable
from pathlib import Path

from .entropy import suspicious_values
from .ignore import IGNORED_DIRECTORIES, is_ignored_path, is_suppressed_line, load_ignore_patterns
from .models import Finding
from .rules import RULES, mask_secret


def scan_text(
    text: str,
    path: str = "<string>",
    *,
    line_offset: int = 0,
    entropy_threshold: float = 4.2,
    ignore_patterns: tuple[str, ...] = (),
) -> list[Finding]:
    """Scan text and return findings with all detected values masked."""
    findings: list[Finding] = []
    for line_number, line in enumerate(text.splitlines(), start=1 + line_offset):
        if is_suppressed_line(line):
            continue
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                value = match.group(rule.secret_group)
                findings.append(Finding(path, line_number, rule.rule_id, rule.description, mask_secret(value)))
        for rule_id, value in suspicious_values(line, entropy_threshold):
            findings.append(Finding(path, line_number, rule_id, "High-entropy value in suspicious assignment", mask_secret(value)))
    return _unique(findings)


def scan_file(
    path: str | Path,
    *,
    root: str | Path | None = None,
    entropy_threshold: float = 4.2,
    ignore_patterns: tuple[str, ...] | None = None,
) -> list[Finding]:
    """Scan a UTF-8 text file, skipping binary files and configured ignores."""
    file_path = Path(path)
    base = Path(root) if root is not None else Path.cwd()
    display_path = _display_path(file_path, base)
    patterns = ignore_patterns if ignore_patterns is not None else load_ignore_patterns(base)
    if is_ignored_path(display_path, patterns):
        return []
    data = file_path.read_bytes()
    if b"\x00" in data:
        return []
    text = data.decode("utf-8", errors="replace")
    return scan_text(text, display_path, entropy_threshold=entropy_threshold)


def scan_paths(
    paths: Iterable[str | Path], *, entropy_threshold: float = 4.2
) -> list[Finding]:
    """Scan files and recursively scan directories, excluding common build trees."""
    findings: list[Finding] = []
    for supplied_path in paths:
        target = Path(supplied_path)
        root = target if target.is_dir() else target.parent
        patterns = load_ignore_patterns(root)
        if target.is_file():
            findings.extend(scan_file(target, root=root, entropy_threshold=entropy_threshold, ignore_patterns=patterns))
            continue
        if not target.is_dir():
            raise FileNotFoundError(f"Path does not exist: {target}")
        pending = [target]
        while pending:
            directory = pending.pop()
            for child in directory.iterdir():
                relative = _display_path(child, target)
                if child.is_dir():
                    if child.name not in IGNORED_DIRECTORIES and not is_ignored_path(relative, patterns):
                        pending.append(child)
                elif child.is_file() and not is_ignored_path(relative, patterns):
                    findings.extend(scan_file(child, root=target, entropy_threshold=entropy_threshold, ignore_patterns=patterns))
    return _unique(findings)


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _unique(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int, str, str]] = set()
    result: list[Finding] = []
    for finding in findings:
        key = (finding.path, finding.line, finding.rule_id, finding.masked_value)
        if key not in seen:
            seen.add(key)
            result.append(finding)
    return result

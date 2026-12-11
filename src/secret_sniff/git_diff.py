"""Git diff parsing and staged-change scanning."""

from dataclasses import dataclass
import re
import subprocess
from pathlib import Path

from .ignore import is_ignored_path, is_suppressed_line, load_ignore_patterns
from .models import Finding
from .scanner import scan_text

_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclass(frozen=True, slots=True)
class AddedLine:
    """An added source line and its exact line number in the new file."""

    path: str
    line: int
    text: str


def parse_unified_diff(diff: str) -> list[AddedLine]:
    """Extract added lines from a unified diff, excluding file headers."""
    added: list[AddedLine] = []
    current_path: str | None = None
    new_line = 0
    in_hunk = False
    for line in diff.splitlines():
        if line.startswith("+++ "):
            file_name = line[4:]
            current_path = file_name[2:] if file_name.startswith("b/") else file_name
            if current_path == "/dev/null":
                current_path = None
            in_hunk = False
            continue
        hunk = _HUNK.match(line)
        if hunk:
            new_line = int(hunk.group(1))
            in_hunk = True
            continue
        if not in_hunk or current_path is None or not line:
            continue
        marker = line[0]
        if marker == "+":
            added.append(AddedLine(current_path, new_line, line[1:]))
            new_line += 1
        elif marker == " ":
            new_line += 1
        elif marker != "-":
            in_hunk = False
    return added


def scan_git_staged(*, entropy_threshold: float = 4.2) -> list[Finding]:
    """Scan only staged additions in the current Git repository."""
    result = subprocess.run(
        ["git", "diff", "--cached", "--no-ext-diff", "--no-color", "--unified=0"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return _scan_diff_output(result.stdout, entropy_threshold)


def scan_git_diff(base: str = "main", *, entropy_threshold: float = 4.2) -> list[Finding]:
    """Scan additions relative to a base ref using Git's merge-base diff."""
    result = subprocess.run(
        ["git", "diff", "--no-ext-diff", "--no-color", "--unified=0", f"{base}..."],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return _scan_diff_output(result.stdout, entropy_threshold)


def _scan_diff_output(diff: str, entropy_threshold: float) -> list[Finding]:
    root = Path.cwd()
    patterns = load_ignore_patterns(root)
    findings: list[Finding] = []
    for added in parse_unified_diff(diff):
        if "\x00" in added.text or is_ignored_path(added.path, patterns) or is_suppressed_line(added.text):
            continue
        findings.extend(scan_text(added.text, added.path, line_offset=added.line - 1, entropy_threshold=entropy_threshold))
    return findings

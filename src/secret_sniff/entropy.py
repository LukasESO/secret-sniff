"""Entropy-based detection for high-entropy values in suspicious assignments."""

import math
import re
from collections.abc import Iterator

_SUSPICIOUS_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|credential|auth[_-]?key)\b"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9_+/=-]{12,})"
)


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy in bits per character for ``value``."""
    if not value:
        return 0.0
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in _counts(value).values())


def _counts(value: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    return counts


def suspicious_values(line: str, threshold: float) -> Iterator[tuple[str, str]]:
    """Yield (rule id, value) for entropy-qualified suspicious assignments."""
    for match in _SUSPICIOUS_ASSIGNMENT.finditer(line):
        value = match.group(1).rstrip(";,")
        if len(value) >= 16 and shannon_entropy(value) >= threshold:
            yield "high-entropy-assignment", value

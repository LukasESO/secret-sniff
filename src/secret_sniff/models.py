"""Data models shared by the scanner and output formatters."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Finding:
    """A detected secret, containing only a masked representation of its value."""

    path: str
    line: int
    rule_id: str
    description: str
    masked_value: str


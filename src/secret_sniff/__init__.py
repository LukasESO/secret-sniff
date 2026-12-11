"""Public API for secret-sniff."""

from .git_diff import scan_git_staged
from .models import Finding
from .rules import Rule
from .scanner import scan_file, scan_text

__all__ = ["Finding", "Rule", "scan_file", "scan_git_staged", "scan_text"]
__version__ = "0.1.0"

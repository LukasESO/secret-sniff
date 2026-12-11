"""Built-in high-signal secret detection rules."""

from dataclasses import dataclass
import re
from typing import Pattern


@dataclass(frozen=True, slots=True)
class Rule:
    """A compiled detector rule; ``secret_group`` selects the text to mask."""

    rule_id: str
    description: str
    pattern: Pattern[str]
    secret_group: int = 0


RULES: tuple[Rule, ...] = (
    Rule("aws-access-key", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    Rule("aws-secret-key", "AWS secret access key", re.compile(r"(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"), 1),
    Rule("github-token", "GitHub personal access token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    Rule("stripe-key", "Stripe secret or restricted key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    Rule("slack-token", "Slack access token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    Rule("openai-key", "OpenAI API key", re.compile(r"\bsk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    Rule("anthropic-key", "Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    Rule("private-key", "PEM private key header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", re.I)),
    Rule("database-url", "Database URL with embedded password", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@]+:([^\s/@]+)@[^\s]+"), 1),
    Rule("jwt", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b")),
)


def mask_secret(value: str) -> str:
    """Return a stable masked value without exposing short credentials."""
    if not value:
        return "********"
    if len(value) < 12:
        return "*" * len(value)
    visible = min(4, max(2, len(value) // 8))
    return f"{value[:visible]}{'*' * min(16, len(value) - visible)}{value[-visible:]}"

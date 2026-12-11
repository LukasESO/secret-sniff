from secret_sniff import scan_text


def test_detects_built_in_token_rules_without_exposing_values() -> None:
    candidates = [
        "AKIA" + "A" * 16,
        'aws_secret_access_key="' + "B" * 40 + '"',
        "ghp_" + "C" * 30,
        "github_pat_" + "D" * 30,
        "sk_live_" + "E" * 24,
        "xoxb-" + "F" * 20,
        "sk-proj-" + "G" * 25,
        "sk-ant-" + "H" * 25,
        "-----BEGIN " + "RSA " + "PRIVATE KEY-----",
        "postgres://alice:" + "password123456" + "@db.example.test/app",
        "eyJ" + "A" * 8 + "." + "B" * 12 + "." + "C" * 12,
    ]
    expected = {
        "aws-access-key", "aws-secret-key", "github-token", "stripe-key", "slack-token",
        "openai-key", "anthropic-key", "private-key", "database-url", "jwt",
    }
    findings = [finding for candidate in candidates for finding in scan_text(candidate)]
    assert expected <= {finding.rule_id for finding in findings}
    for finding in findings:
        assert "password123456" not in finding.masked_value
        assert "A" * 16 not in finding.masked_value


def test_suppressions_and_line_numbers() -> None:
    token = "ghp_" + "Z" * 30
    findings = scan_text(
        f"safe = 1\nvalue = '{token}' # nosecret\nother = '{token}' # secret-sniff: ignore\nactive = '{token}'",
        "config.py",
    )
    assert len(findings) == 1
    assert findings[0].path == "config.py"
    assert findings[0].line == 4
    assert token not in findings[0].masked_value


def test_openai_and_anthropic_rules_are_distinct() -> None:
    openai = scan_text("sk-proj-" + "A" * 24)
    anthropic = scan_text("sk-ant-" + "B" * 24)
    assert [finding.rule_id for finding in openai] == ["openai-key"]
    assert [finding.rule_id for finding in anthropic] == ["anthropic-key"]

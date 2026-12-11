from secret_sniff import Finding, Rule, scan_file, scan_git_staged, scan_text


def test_public_api_exports() -> None:
    assert Finding and Rule and scan_file and scan_git_staged and scan_text

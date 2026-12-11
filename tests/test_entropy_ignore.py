from pathlib import Path

from secret_sniff import scan_file, scan_text
from secret_sniff.entropy import shannon_entropy


def test_shannon_entropy_and_suspicious_assignment_threshold() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaaaaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0
    value = "aB3dE7fG9hJ2kL5m"
    assert shannon_entropy(value) > 3.5
    assert scan_text(f'api_key="{value}"', entropy_threshold=3.5)
    assert not scan_text(f'api_key="{value}"', entropy_threshold=4.5)


def test_binary_and_secretsignore(tmp_path: Path) -> None:
    (tmp_path / ".secretsignore").write_text("*.fixture # test data\n", encoding="utf-8")
    token = "ghp_" + "Q" * 30
    ignored = tmp_path / "sample.fixture"
    ignored.write_text(token, encoding="utf-8")
    binary = tmp_path / "image.bin"
    binary.write_bytes(b"not text\x00" + token.encode())
    visible = tmp_path / "config.txt"
    visible.write_text(token, encoding="utf-8")
    assert scan_file(ignored, root=tmp_path) == []
    assert scan_file(binary, root=tmp_path) == []
    found = scan_file(visible, root=tmp_path)
    assert len(found) == 1
    assert token not in found[0].masked_value

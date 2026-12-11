import json

from secret_sniff.cli import main


def test_json_output_masks_the_complete_token(tmp_path, capsys) -> None:
    token = "ghp_" + "R" * 30
    source = tmp_path / "settings.py"
    source.write_text(f'token = "{token}"\n', encoding="utf-8")
    exit_code = main(["scan", str(source), "--json"])
    output = capsys.readouterr().out
    assert exit_code == 1
    assert token not in output
    result = json.loads(output)
    assert result[0]["path"] == "settings.py"
    assert result[0]["line"] == 1

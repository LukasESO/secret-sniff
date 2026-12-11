"""Command-line interface for secret-sniff."""

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from . import __version__
from .git_diff import scan_git_diff, scan_git_staged
from .models import Finding
from .scanner import scan_paths


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="secret-sniff", description="Find accidentally committed secrets.")
    parser.add_argument("--version", action="version", version=f"secret-sniff {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser("scan", help="scan files or directories")
    scan.add_argument("paths", nargs="*", default=["."], help="paths to scan (default: current directory)")
    _add_output_options(scan)
    staged = commands.add_parser("staged", help="scan staged Git additions")
    _add_output_options(staged)
    diff = commands.add_parser("diff", help="scan additions relative to a Git base ref")
    diff.add_argument("--base", default="main", help="base ref (default: main)")
    _add_output_options(diff)
    commands.add_parser("init-ignore", help="create a starter .secretsignore file")
    return parser


def _add_output_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="write findings as JSON")
    parser.add_argument("--sarif", action="store_true", help="write SARIF 2.1.0")
    parser.add_argument("--entropy-threshold", type=float, default=4.2, help="minimum Shannon entropy (default: 4.2)")


def _finding_dict(finding: Finding) -> dict[str, object]:
    return {
        "path": finding.path,
        "line": finding.line,
        "rule_id": finding.rule_id,
        "description": finding.description,
        "masked_value": finding.masked_value,
    }


def _write_findings(findings: list[Finding], *, as_json: bool, as_sarif: bool) -> None:
    if as_json and as_sarif:
        raise ValueError("Choose either --json or --sarif, not both")
    if as_json:
        print(json.dumps([_finding_dict(item) for item in findings], indent=2))
    elif as_sarif:
        rules = sorted({item.rule_id for item in findings})
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "secret-sniff", "rules": [{"id": rule} for rule in rules]}},
                "results": [{
                    "ruleId": item.rule_id,
                    "level": "error",
                    "message": {"text": f"{item.description}: {item.masked_value}"},
                    "locations": [{"physicalLocation": {
                        "artifactLocation": {"uri": item.path},
                        "region": {"startLine": item.line},
                    }}],
                } for item in findings],
            }],
        }
        print(json.dumps(sarif, indent=2))
    elif findings:
        for item in findings:
            print(f"{item.path}:{item.line}: {item.rule_id}: {item.description} [{item.masked_value}]")
    else:
        print("No secrets detected.")


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return its process exit code."""
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "init-ignore":
        target = Path(".secretsignore")
        if target.exists():
            print(".secretsignore already exists", file=sys.stderr)
            return 2
        target.write_text("# Add glob patterns to exclude paths from scanning\n# examples/*.fixture\n", encoding="utf-8")
        print("Created .secretsignore")
        return 0
    try:
        if args.command == "scan":
            findings = scan_paths(args.paths or ["."], entropy_threshold=args.entropy_threshold)
        elif args.command == "staged":
            findings = scan_git_staged(entropy_threshold=args.entropy_threshold)
        else:
            findings = scan_git_diff(args.base, entropy_threshold=args.entropy_threshold)
        _write_findings(findings, as_json=args.json, as_sarif=args.sarif)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"secret-sniff: {error}", file=sys.stderr)
        return 2
    except Exception as error:
        if error.__class__.__module__ == "subprocess":
            print(f"secret-sniff: {error}", file=sys.stderr)
            return 2
        raise
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())

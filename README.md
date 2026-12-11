# secret-sniff

[![CI](https://github.com/LukasESO/secret-sniff/actions/workflows/ci.yml/badge.svg)](https://github.com/LukasESO/secret-sniff/actions/workflows/ci.yml) [![PyPI](https://img.shields.io/pypi/v/secret-sniff)](https://pypi.org/project/secret-sniff/) [![Python](https://img.shields.io/pypi/pyversions/secret-sniff)](https://pypi.org/project/secret-sniff/) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A fast, zero-runtime-dependency Python CLI and library for finding accidentally exposed credentials in files and Git changes. Findings are always masked; the scanner skips binary files and common generated directories.

> Secret scanning is a safety net, not a guarantee. Rotate credentials immediately if they may have been exposed.

## Install

```bash
python -m pip install secret-sniff
```

Python 3.10 or newer is required. The installed package has no third-party runtime dependencies.

## Usage

Scan the current directory or selected paths:

```bash
secret-sniff scan .
secret-sniff scan src config.toml
```

Scan staged additions before committing, or compare changes against a base branch:

```bash
secret-sniff staged
secret-sniff diff --base main
```

Use `--json` or `--sarif` for machine-readable output. SARIF output is compatible with GitHub code scanning. Tune entropy checks with `--entropy-threshold` (default `4.2` bits per character):

```bash
secret-sniff scan . --json
secret-sniff scan . --sarif > secret-sniff.sarif
secret-sniff scan . --entropy-threshold 4.5
```

The command returns `1` when findings exist, `0` when clean, and `2` for usage or operational errors. Secret values are never emitted in full.

## Pre-commit

Add the hook to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/LukasESO/secret-sniff
    rev: v0.1.0
    hooks:
      - id: secret-sniff
```

The hook inspects staged additions and does not receive filenames from pre-commit.

## GitHub Actions

Use the composite action in a workflow and upload its SARIF report to code scanning:

```yaml
name: Secret scan
on: [pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: LukasESO/secret-sniff@v0.1.0
        id: secret-sniff
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: secret-sniff.sarif
```

The action writes `secret-sniff.sarif` in the workspace. Its scan step fails when findings are present; `if: always()` ensures the report upload still runs.

## Detected patterns

| Rule | Detection |
| --- | --- |
| AWS | Access key IDs and assigned secret access keys |
| GitHub | Personal access tokens (`ghp_`, `github_pat_`, and related prefixes) |
| Stripe | Secret and restricted keys (`sk_`, `rk_`) |
| Slack | Access tokens (`xox...`) |
| OpenAI / Anthropic | API key prefixes |
| Private keys | PEM private-key headers |
| Database URLs | Embedded passwords in PostgreSQL, MySQL, MongoDB, and Redis URLs |
| JWT | Three-part JSON Web Tokens |
| Entropy | High-entropy hex/Base64-like values assigned to suspicious variable names |

Entropy checks are heuristic and may need tuning for a codebase. Lower the threshold to catch more candidates, or raise it to reduce noise.

## Ignoring intentional fixtures

Add glob patterns to `.secretsignore`; blank lines and `#` comments are ignored:

```gitignore
fixtures/**
*.example # documented sample values
```

A single source line can also be suppressed with `#nosecret` or `# secret-sniff: ignore`:

```python
sample_token = "not-a-real-token"  #nosecret
```

Common generated directories (`.git`, `node_modules`, `.venv`, `venv`, `__pycache__`, `dist`, and `build`) and files containing NUL bytes are skipped automatically. Suppressions should be narrowly scoped and never used to hide a real credential.

## Python API

```python
from secret_sniff import scan_file, scan_git_staged, scan_text

findings = scan_text('api_key = "example-value"')
findings = scan_file("config.py")
staged_findings = scan_git_staged()
```

Each finding includes a path, line number, rule identifier, description, and masked value. The scanner never retains the original matched value in a finding.

## Development

```bash
python -m pip install -e '.[dev]'
pytest
ruff check .
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines. Licensed under MIT; see [LICENSE](LICENSE).

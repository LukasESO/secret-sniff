# Contributing

Thanks for helping improve secret-sniff. Contributions that improve detection quality, reduce false positives, or improve integrations are welcome.

## Development setup

- Use Python 3.10 or newer.
- Create a virtual environment and install development tools with `python -m pip install -e '.[dev]'`.
- Run `pytest` and `ruff check .` before opening a pull request.

## Changes

- Add or update focused tests for behavior changes. Use synthetic, non-working credential strings only; never commit real secrets.
- Keep runtime code dependent only on the Python standard library.
- Ensure any output, including JSON and SARIF, contains masked values only.
- Explain new detections, expected false positives, and any ignore behavior in the README.

## Pull requests

Describe the problem, approach, and validation performed. Keep changes focused and be responsive to review feedback. By contributing, you agree that your contributions are provided under the repository's MIT license.

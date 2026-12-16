# Contributing to pkg-inspect

Thank you for your interest in improving pkg-inspect! This guide explains how to contribute smoothly.

## Development setup

```bash
python -m pip install -e ".[dev]"
```

## Running checks

Run these before opening a pull request:

```bash
pytest
ruff check .
```

## Workflow

1. Open an issue to discuss larger changes before you start.
2. Fork the repository and create a branch from `main` (for example `feat/short-name`).
3. Keep changes focused; add or update tests and documentation.
4. Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/) style,
   e.g. `feat: add date filter` or `fix: crash on rotation`.
5. Add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.
6. Open a pull request. CI must pass before it can be merged.

## Reporting bugs and requesting features

Use the issue templates. For security problems, do **not** open a public issue; see
[SECURITY.md](SECURITY.md).

## Code of Conduct

By participating you agree to abide by the [Code of Conduct](CODE_OF_CONDUCT.md).

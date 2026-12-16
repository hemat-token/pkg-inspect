# pkg-inspect

> Universal Developer Ecosystem & Dependency Intelligence Monitor

[![CI](https://github.com/hemat-token/pkg-inspect/actions/workflows/ci.yml/badge.svg)](https://github.com/hemat-token/pkg-inspect/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pkg-inspect.svg)](https://pypi.org/project/pkg-inspect/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

A CLI tool to scan, monitor, and report on project dependencies across **10+ ecosystems** — Python, JavaScript/TypeScript, Rust, Go, Java, PHP, Ruby, Dart, Swift, Docker, and more.

## Features

- **Multi-ecosystem scanning** — Detects dependencies from `requirements.txt`, `pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, `pom.xml`, `composer.json`, `Gemfile`, `pubspec.yaml`, `Package.swift`, `Dockerfile`, and lock files
- **Real-time version checks** — Queries PyPI, npm, crates.io, Go proxy, Maven Central, Packagist, RubyGems, Pub.dev, Swift Package Index for latest versions
- **Security vulnerability scanning** — Fetches CVEs/GHSAs from OSV.dev and GitHub Security Advisories
- **Repository health scoring** — Analyzes GitHub/GitLab repo activity, stars, issues, license, maintenance status
- **Change detection** — Compares scans to detect added/removed/updated dependencies
- **Multiple report formats** — Markdown, JSON, HTML output for CI integration
- **File-based storage** — No database needed; uses local JSON/TOML in `~/.local/share/pkg-inspect/`
- **Modular connector architecture** — Easy to add new registries or intelligence sources

## Requirements

- Python 3.11+
- Internet access (for registry queries)

## Installation

```bash
# From PyPI (when published)
pip install pkg-inspect

# From source (development)
git clone https://github.com/hemat-token/pkg-inspect.git
cd pkg-inspect
pip install -e .
```

## Usage

```bash
# Quick start: scan current directory
pkg-inspect scan
pkg-inspect check

# Register a project for persistent tracking
pkg-inspect add /path/to/project --name "my-project"
pkg-inspect scan --project-id my-project
pkg-inspect check --project-id my-project

# View outdated dependencies
pkg-inspect outdated --project-id my-project

# Check security vulnerabilities
pkg-inspect security --project-id my-project

# Inspect a specific package
pkg-inspect package requests --ecosystem python
pkg-inspect package express --ecosystem javascript

# Generate reports
pkg-inspect report --project-id my-project --format markdown > report.md
pkg-inspect report --project-id my-project --format html --output report.html
pkg-inspect report --project-id my-project --format json

# View scan history
pkg-inspect history --project-id my-project
```

## Supported Ecosystems

| Ecosystem | Manifest Files | Registry |
|-----------|---------------|----------|
| Python | `requirements*.txt`, `pyproject.toml`, `setup.py`, `Pipfile`, `poetry.lock` | PyPI |
| JavaScript | `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | npm |
| TypeScript | `package.json` | npm |
| Rust | `Cargo.toml`, `Cargo.lock` | crates.io |
| Go | `go.mod`, `go.sum` | Go Proxy |
| Java | `pom.xml`, `build.gradle`, `build.gradle.kts` | Maven Central |
| PHP | `composer.json`, `composer.lock` | Packagist |
| Ruby | `Gemfile`, `Gemfile.lock` | RubyGems |
| Dart | `pubspec.yaml`, `pubspec.lock` | Pub.dev |
| Swift | `Package.swift`, `Package.resolved` | Swift Package Index |
| Docker | `Dockerfile`, `docker-compose.yml` | Docker Hub |

## Documentation

See the [`docs/`](docs/index.md) folder for detailed guides.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Released under the MIT License. See [LICENSE](LICENSE).
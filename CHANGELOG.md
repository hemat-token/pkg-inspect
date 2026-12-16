# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-16

### Added
- **Core architecture**: Modular connector system with BaseConnector abstract class
- **10 ecosystem scanners**: Python, JavaScript/TypeScript, Rust, Go, Java, PHP, Ruby, Dart, Swift, Docker
- **4 registry connectors**: PyPI, npm, OSV.dev, GitHub API
- **CLI commands**: scan, check, outdated, security, health, changes, package, report, history, info, sources, add, projects, remove, project, cache, config, backup, restore, doctor
- **Version analyzer**: SemVer-aware comparison per ecosystem (PEP 440, SemVer, Cargo, Go, Maven, etc.)
- **Security analyzer**: Vulnerability aggregation from OSV + GitHub, severity classification, recommendations
- **Health analyzer**: Repository health scoring (activity, stars, issues, license, maintenance)
- **Change detector**: Diff between scans (added/removed/updated/version-changed)
- **Report generator**: Markdown, JSON, HTML output formats
- **Notification system**: Webhook, Discord, Telegram, Email (pluggable)
- **Security features**: Integrity verification, Sigstore verification, SBOM generation (CycloneDX/SPDX)
- **File-based storage**: Projects, scans, history, cache, config in `~/.local/share/pkg-inspect/`
- **Cross-dogfooding CI**: GitHub Actions testing with projdoc, source-navigator, runbook-tool, reposkel
- **50 tests**: 34 unit + 16 integration (mocked HTTP with responses)

### Changed
- HTTP client migrated from urllib to requests (for responses mocking compatibility)

### Fixed
- PyPI connector version parsing for pre-releases
- npm connector dist-tags handling
- OSV ecosystem mapping for all supported languages
- GitHub connector rate limit handling with retries

## [Unreleased]

### Planned
- Configuration file (`.pkg-inspect.toml`) per project
- GitLab connector for self-hosted instances
- Dependabot/Renovate integration
- Web dashboard (optional)
- Plugin system for custom analyzers
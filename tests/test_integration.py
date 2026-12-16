"""Integration tests for pkg-inspect with mocked HTTP responses."""

from __future__ import annotations

import json
import responses
import pytest
from pathlib import Path
from datetime import datetime

from pkg_inspect.models import Ecosystem, PackageIdentity, Severity, Vulnerability
from pkg_inspect.connectors import PyPIConnector, NpmConnector, OSVConnector, GitHubConnector
from pkg_inspect.core import AppContext
from pkg_inspect.scanners import ManifestScanner
from pkg_inspect.storage import Storage


@pytest.fixture
def app_context(tmp_path):
    """Create an AppContext with temporary directories."""
    data_dir = tmp_path / "data"
    config_dir = tmp_path / "config"
    ctx = AppContext(data_dir, config_dir)
    # Disable cache for tests (directly modify config to avoid TOML serialization issues)
    ctx.config._config["cache_ttl_seconds"] = 0
    return ctx


@pytest.fixture(autouse=True)
def clear_cache(app_context):
    """Clear cache before each test."""
    app_context.storage.cache_clear()
    yield
    app_context.storage.cache_clear()


@pytest.fixture
def mock_pypi_response():
    """Mock PyPI API response for requests package."""
    return {
        "info": {
            "name": "requests",
            "summary": "Python HTTP for Humans.",
            "author": "Kenneth Reitz",
            "author_email": "me@kennethreitz.org",
            "maintainers": [{"name": "user1"}, {"name": "user2"}],
            "home_page": "https://requests.readthedocs.io",
            "docs_url": "https://requests.readthedocs.io",
            "license": "Apache-2.0",
            "keywords": "http,requests,web",
            "classifiers": [
                "License :: OSI Approved :: Apache Software License",
                "Programming Language :: Python :: 3",
            ],
            "requires_python": ">=3.7",
            "project_urls": {
                "Homepage": "https://requests.readthedocs.io",
                "Source": "https://github.com/psf/requests",
            },
            "version": "2.31.0",
        },
        "releases": {
            "2.31.0": [],
            "2.30.0": [],
            "2.29.0": [],
            "2.28.0": [],
            "2.27.0": [],
        },
        "urls": [],
    }


@pytest.fixture
def mock_npm_response():
    """Mock npm API response for express package."""
    return {
        "name": "express",
        "description": "Fast, unopinionated, minimalist web framework",
        "author": {"name": "TJ Holowaychuk"},
        "maintainers": [{"name": "user1"}],
        "homepage": "https://expressjs.com",
        "repository": {"type": "git", "url": "https://github.com/expressjs/express"},
        "license": "MIT",
        "keywords": ["express", "framework", "web"],
        "version": "4.18.2",
        "dist-tags": {"latest": "4.18.2"},
        "versions": {
            "4.18.2": {},
            "4.18.1": {},
            "4.18.0": {},
        },
        "time": {
            "created": "2012-01-01T00:00:00.000Z",
            "4.18.2": "2022-10-01T00:00:00.000Z",
        },
    }


@pytest.fixture
def mock_osv_response():
    """Mock OSV.dev API response for vulnerabilities."""
    return {
        "vulns": [
            {
                "id": "GHSA-j8r2-6x86-q33q",
                "summary": "Requests vulnerable to ReDoS via crafted header",
                "details": "A carefully crafted header can cause ReDoS",
                "severity": [{"type": "CVSS_V3", "score": "HIGH"}],
                "affected": [
                    {
                        "package": {"name": "requests", "ecosystem": "PyPI"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [
                                    {"introduced": "0"},
                                    {"fixed": "2.31.0"},
                                ],
                            }
                        ],
                    }
                ],
                "references": [
                    {"url": "https://github.com/psf/requests/security/advisories/GHSA-j8r2-6x86-q33q"}
                ],
            }
        ],
    }


@pytest.fixture
def mock_github_repo_response():
    """Mock GitHub API response for repository info."""
    return {
        "name": "requests",
        "full_name": "psf/requests",
        "description": "Python HTTP for Humans",
        "owner": {"login": "psf"},
        "stargazers_count": 50000,
        "forks_count": 10000,
        "watchers_count": 50000,
        "open_issues_count": 100,
        "license": {"spdx_id": "Apache-2.0"},
        "language": "Python",
        "default_branch": "main",
        "archived": False,
        "disabled": False,
        "created_at": "2011-01-01T00:00:00Z",
        "updated_at": "2024-01-01T00:00:00Z",
        "pushed_at": "2024-01-15T10:00:00Z",
        "homepage": "https://requests.readthedocs.io",
        "topics": ["http", "python", "requests"],
        "visibility": "public",
    }


class TestPyPIConnectorIntegration:
    """Integration tests for PyPI connector."""

    @responses.activate
    def test_fetch_metadata_success(self, app_context, mock_pypi_response):
        """Test successful metadata fetch from PyPI."""
        responses.add(
            responses.GET,
            "https://pypi.org/pypi/requests/json",
            json=mock_pypi_response,
            status=200,
        )

        connector = PyPIConnector(app_context)
        identity = PackageIdentity(ecosystem=Ecosystem.PYTHON, package_name="requests")
        result = connector.fetch_metadata(identity)

        assert result.success is True
        assert result.data["name"] == "requests"
        assert result.data["description"] == "Python HTTP for Humans."
        assert result.data["license"] == "Apache-2.0"
        assert result.source == "pypi"

    @responses.activate
    def test_fetch_metadata_not_found(self, app_context):
        """Test metadata fetch for non-existent package."""
        responses.add(
            responses.GET,
            "https://pypi.org/pypi/nonexistent-package-xyz/json",
            status=404,
        )

        connector = PyPIConnector(app_context)
        identity = PackageIdentity(ecosystem=Ecosystem.PYTHON, package_name="nonexistent-package-xyz")
        result = connector.fetch_metadata(identity)

        assert result.success is False
        assert result.status.value == "unavailable"

    @responses.activate
    def test_fetch_versions_success(self, app_context, mock_pypi_response):
        """Test successful version fetch from PyPI."""
        responses.add(
            responses.GET,
            "https://pypi.org/pypi/requests/json",
            json=mock_pypi_response,
            status=200,
        )

        connector = PyPIConnector(app_context)
        identity = PackageIdentity(ecosystem=Ecosystem.PYTHON, package_name="requests")
        result = connector.fetch_versions(identity)

        assert result.success is True
        assert "versions" in result.data
        assert result.data["latest"] == "2.31.0"


class TestNpmConnectorIntegration:
    """Integration tests for npm connector."""

    @responses.activate
    def test_fetch_metadata_success(self, app_context, mock_npm_response):
        """Test successful metadata fetch from npm."""
        responses.add(
            responses.GET,
            "https://registry.npmjs.org/express",
            json=mock_npm_response,
            status=200,
        )

        connector = NpmConnector(app_context)
        identity = PackageIdentity(ecosystem=Ecosystem.JAVASCRIPT, package_name="express")
        result = connector.fetch_metadata(identity)

        assert result.success is True
        assert result.data["name"] == "express"
        assert result.data["description"] == "Fast, unopinionated, minimalist web framework"
        assert result.data["license"] == "MIT"
        assert result.source == "npm"

    @responses.activate
    def test_fetch_versions_success(self, app_context, mock_npm_response):
        """Test successful version fetch from npm."""
        responses.add(
            responses.GET,
            "https://registry.npmjs.org/express",
            json=mock_npm_response,
            status=200,
        )

        connector = NpmConnector(app_context)
        identity = PackageIdentity(ecosystem=Ecosystem.JAVASCRIPT, package_name="express")
        result = connector.fetch_versions(identity)

        assert result.success is True
        assert "versions" in result.data
        assert result.data["latest"] == "4.18.2"


class TestOSVConnectorIntegration:
    """Integration tests for OSV connector."""

    @responses.activate
    def test_fetch_vulnerabilities_success(self, app_context, mock_osv_response):
        """Test successful vulnerability fetch from OSV."""
        responses.add(
            responses.POST,
            "https://api.osv.dev/v1/query",
            json=mock_osv_response,
            status=200,
        )

        connector = OSVConnector(app_context)
        identity = PackageIdentity(ecosystem=Ecosystem.PYTHON, package_name="requests")
        result = connector.fetch_vulnerabilities(identity)

        assert result.success is True
        assert "vulnerabilities" in result.data
        assert len(result.data["vulnerabilities"]) == 1
        vuln = result.data["vulnerabilities"][0]
        assert vuln.vulnerability_id == "GHSA-j8r2-6x86-q33q"
        assert vuln.severity == Severity.HIGH

    @responses.activate
    def test_fetch_vulnerabilities_none(self, app_context):
        """Test vulnerability fetch with no vulnerabilities."""
        responses.add(
            responses.POST,
            "https://api.osv.dev/v1/query",
            json={"vulns": []},
            status=200,
        )

        connector = OSVConnector(app_context)
        identity = PackageIdentity(ecosystem=Ecosystem.PYTHON, package_name="safe-package")
        result = connector.fetch_vulnerabilities(identity)

        assert result.success is True
        assert result.data["vulnerabilities"] == []


class TestGitHubConnectorIntegration:
    """Integration tests for GitHub connector."""

    @responses.activate
    def test_fetch_metadata_success(self, app_context, mock_github_repo_response):
        """Test successful repository metadata fetch from GitHub."""
        responses.add(
            responses.GET,
            "https://api.github.com/repos/psf/requests",
            json=mock_github_repo_response,
            status=200,
        )

        connector = GitHubConnector(app_context)
        identity = PackageIdentity(
            ecosystem=Ecosystem.PYTHON,
            package_name="requests",
            repository_url="https://github.com/psf/requests",
        )
        result = connector.fetch_metadata(identity)

        assert result.success is True
        assert result.data["name"] == "requests"
        assert result.data["full_name"] == "psf/requests"
        assert result.data["stars"] == 50000
        assert result.data["license"] == "Apache-2.0"
        assert result.source == "github"

    @responses.activate
    def test_fetch_metadata_not_github(self, app_context):
        """Test metadata fetch for non-GitHub repository."""
        connector = GitHubConnector(app_context)
        identity = PackageIdentity(
            ecosystem=Ecosystem.PYTHON,
            package_name="requests",
            repository_url="https://gitlab.com/user/repo",
        )
        result = connector.fetch_metadata(identity)

        assert result.success is False
        assert result.status.value == "unsupported"


class TestScannerIntegration:
    """Integration tests for project scanners."""

    def test_scan_python_project(self, tmp_path):
        """Test scanning a Python project with multiple manifest files."""
        project_dir = tmp_path / "test_project"
        project_dir.mkdir()

        # Create pyproject.toml
        (project_dir / "pyproject.toml").write_text("""
[project]
name = "test"
dependencies = [
    "requests>=2.28.0",
    "numpy==1.24.0",
]
optional-dependencies = { dev = ["pytest>=7.0.0"] }
""")

        # Create requirements.txt
        (project_dir / "requirements.txt").write_text("flask==2.0.0\n")

        scanner = ManifestScanner(project_dir)
        results = scanner.scan()

        assert Ecosystem.PYTHON in results
        deps = results[Ecosystem.PYTHON]
        names = [d["name"] for d in deps]
        assert "requests" in names
        assert "numpy" in names
        assert "flask" in names
        assert "pytest" in names

    def test_scan_javascript_project(self, tmp_path):
        """Test scanning a JavaScript project."""
        project_dir = tmp_path / "test_project"
        project_dir.mkdir()

        (project_dir / "package.json").write_text("""
{
    "name": "test",
    "dependencies": {
        "express": "^4.18.0",
        "lodash": "4.17.21"
    },
    "devDependencies": {
        "jest": "^29.0.0"
    }
}
""")

        scanner = ManifestScanner(project_dir)
        results = scanner.scan()

        assert Ecosystem.JAVASCRIPT in results
        deps = results[Ecosystem.JAVASCRIPT]
        names = [d["name"] for d in deps]
        assert "express" in names
        assert "lodash" in names
        assert "jest" in names

    def test_scan_rust_project(self, tmp_path):
        """Test scanning a Rust project."""
        project_dir = tmp_path / "test_project"
        project_dir.mkdir()

        (project_dir / "Cargo.toml").write_text("""
[package]
name = "test"
version = "0.1.0"

[dependencies]
serde = "1.0"
tokio = { version = "1.0", features = ["full"] }

[dev-dependencies]
tempfile = "3.0"
""")

        scanner = ManifestScanner(project_dir)
        results = scanner.scan()

        assert Ecosystem.RUST in results
        deps = results[Ecosystem.RUST]
        names = [d["name"] for d in deps]
        assert "serde" in names
        assert "tokio" in names
        assert "tempfile" in names


class TestAnalyzerIntegration:
    """Integration tests for analyzers."""

    def test_version_comparison_python(self):
        """Test version comparison for Python packages."""
        from pkg_inspect.analyzers import VersionComparator, UpdateType

        # Major update
        result = VersionComparator.compare("1.0.0", "2.0.0", Ecosystem.PYTHON)
        assert result.update_type == UpdateType.MAJOR
        assert result.is_outdated is True

        # Minor update
        result = VersionComparator.compare("1.0.0", "1.1.0", Ecosystem.PYTHON)
        assert result.update_type == UpdateType.MINOR
        assert result.is_outdated is True

        # Patch update
        result = VersionComparator.compare("1.0.0", "1.0.1", Ecosystem.PYTHON)
        assert result.update_type == UpdateType.PATCH
        assert result.is_outdated is True

        # Same version
        result = VersionComparator.compare("1.0.0", "1.0.0", Ecosystem.PYTHON)
        assert result.is_outdated is False

    def test_security_analysis(self):
        """Test security vulnerability analysis."""
        from pkg_inspect.analyzers import SecurityAnalyzer
        from datetime import datetime

        analyzer = SecurityAnalyzer()

        vulns = [
            Vulnerability(
                vulnerability_id="CVE-2024-001",
                severity=Severity.CRITICAL,
                affected_versions=["<1.0.0"],
                patched_versions=[">=1.0.1"],
                advisory_url="https://example.com/1",
                source="osv",
                detected_at=datetime.now(),
            ),
            Vulnerability(
                vulnerability_id="CVE-2024-002",
                severity=Severity.HIGH,
                affected_versions=["<2.0.0"],
                patched_versions=[">=2.0.1"],
                advisory_url="https://example.com/2",
                source="osv",
                detected_at=datetime.now(),
            ),
        ]

        result = analyzer.analyze(vulns, None)
        assert result["has_vulnerabilities"] is True
        assert result["max_severity"] == Severity.CRITICAL
        assert result["vulnerability_count"] == 2
        assert result["by_severity"]["critical"] == 1
        assert result["by_severity"]["high"] == 1
        assert any("URGENT" in r for r in result["recommendations"])


class TestStorageIntegration:
    """Integration tests for storage."""

    def test_full_project_lifecycle(self, tmp_path):
        """Test complete project lifecycle: add, scan, check, history."""
        storage = Storage(tmp_path / "data", tmp_path / "config")

        from pkg_inspect.models import Project

        # Add project
        project = Project(
            id="test-project",
            name="Test Project",
            path=str(tmp_path / "test_project"),
            ecosystems=[Ecosystem.PYTHON],
        )
        storage.add_project(project)

        # Verify project added
        loaded = storage.get_project("test-project")
        assert loaded is not None
        assert loaded.name == "Test Project"

        # Save scan
        scan_data = {
            "project_id": "test-project",
            "scanned_at": datetime.now().isoformat(),
            "ecosystems": ["python"],
            "dependencies": [
                {"name": "requests", "version_constraint": ">=2.28.0", "type": "direct", "ecosystem": "python"},
            ],
        }
        storage.save_project_scan("test-project", scan_data)

        # Load scan
        latest = storage.load_latest_scan("test-project")
        assert latest is not None
        assert len(latest["dependencies"]) == 1

        # Save check
        check_data = {
            "project_id": "test-project",
            "checked_at": datetime.now().isoformat(),
            "outdated": [{"name": "requests", "current": "2.28.0", "latest": "2.31.0"}],
            "vulnerabilities": [],
        }
        storage.save_history_event("test-project", "check", check_data)

        # Load history
        history = storage.load_history("test-project", "check")
        assert len(history) == 1
        assert len(history[0]["outdated"]) == 1


class TestEndToEndWorkflow:
    """End-to-end workflow tests."""

    @responses.activate
    def test_scan_and_check_workflow(self, app_context, mock_pypi_response):
        """Test complete scan and check workflow."""
        # Mock PyPI responses
        responses.add(
            responses.GET,
            "https://pypi.org/pypi/requests/json",
            json=mock_pypi_response,
            status=200,
        )
        responses.add(
            responses.GET,
            "https://pypi.org/pypi/numpy/json",
            json={**mock_pypi_response, "info": {**mock_pypi_response["info"], "name": "numpy", "version": "1.26.0"}},
            status=200,
        )

        # Create a test project
        import tempfile
        with tempfile.TemporaryDirectory() as tmpdir:
            project_path = Path(tmpdir) / "test_project"
            project_path.mkdir()
            (project_path / "requirements.txt").write_text("requests==2.28.0\nnumpy==1.24.0\n")

            # Register project
            from pkg_inspect.models import Project
            project = Project(
                id="e2e-test",
                name="E2E Test",
                path=str(project_path),
                ecosystems=[Ecosystem.PYTHON],
            )
            app_context.storage.add_project(project)

            # Scan
            scanner = ManifestScanner(project_path)
            scan_results = scanner.scan()
            assert Ecosystem.PYTHON in scan_results

            # Save scan
            scan_data = {
                "project_id": project.id,
                "scanned_at": datetime.now().isoformat(),
                "ecosystems": ["python"],
                "dependencies": [],
            }
            for eco, deps in scan_results.items():
                for dep in deps:
                    dep_copy = dep.copy()
                    dep_copy["ecosystem"] = eco.value
                    scan_data["dependencies"].append(dep_copy)
            app_context.storage.save_project_scan(project.id, scan_data)

            # Check
            registry = app_context.registry if hasattr(app_context, 'registry') else None
            # (ConnectorRegistry is created on demand in CLI)

            # Verify outdated detection works
            from pkg_inspect.connectors import ConnectorRegistry
            registry = ConnectorRegistry(app_context)
            identity = PackageIdentity(ecosystem=Ecosystem.PYTHON, package_name="requests")
            connectors = registry.get_for_package(identity)

            for connector in connectors:
                version_result = connector.fetch_versions(identity)
                if version_result.success and version_result.data and version_result.data.get("latest"):
                    latest = version_result.data["latest"]
                    from pkg_inspect.analyzers import VersionComparator
                    comparison = VersionComparator.compare("2.28.0", latest, Ecosystem.PYTHON)
                    assert comparison.is_outdated is True
                    break
"""Tests for pkg-inspect analyzers."""

from __future__ import annotations

from pkg_inspect.models import Ecosystem, Severity, Vulnerability
from pkg_inspect.analyzers import VersionComparator, SecurityAnalyzer, HealthAnalyzer, ChangeDetector


def test_version_comparator_python():
    """Test PEP 440 version comparison."""
    # Major update
    result = VersionComparator.compare("1.0.0", "2.0.0", Ecosystem.PYTHON)
    assert result.update_type.name == "MAJOR"
    assert result.is_outdated is True

    # Minor update
    result = VersionComparator.compare("1.0.0", "1.1.0", Ecosystem.PYTHON)
    assert result.update_type.name == "MINOR"
    assert result.is_outdated is True

    # Patch update
    result = VersionComparator.compare("1.0.0", "1.0.1", Ecosystem.PYTHON)
    assert result.update_type.name == "PATCH"
    assert result.is_outdated is True

    # Pre-release
    result = VersionComparator.compare("1.0.0", "2.0.0a1", Ecosystem.PYTHON)
    assert result.update_type.name == "PRERELEASE"
    assert result.is_prerelease is True

    # Same version
    result = VersionComparator.compare("1.0.0", "1.0.0", Ecosystem.PYTHON)
    assert result.is_outdated is False


def test_version_comparator_semver():
    """Test SemVer comparison for JS/Rust/Go."""
    # Major
    result = VersionComparator.compare("1.0.0", "2.0.0", Ecosystem.JAVASCRIPT)
    assert result.update_type.name == "MAJOR"

    # Minor
    result = VersionComparator.compare("1.0.0", "1.1.0", Ecosystem.JAVASCRIPT)
    assert result.update_type.name == "MINOR"

    # Patch
    result = VersionComparator.compare("1.0.0", "1.0.1", Ecosystem.JAVASCRIPT)
    assert result.update_type.name == "PATCH"

    # Pre-release
    result = VersionComparator.compare("1.0.0", "1.1.0-beta.1", Ecosystem.JAVASCRIPT)
    assert result.is_prerelease is True


def test_version_comparator_generic():
    """Test generic fallback comparison."""
    result = VersionComparator.compare("abc", "def", Ecosystem.PYTHON)
    assert result.update_type.name == "UNKNOWN"
    assert result.is_outdated is True

    result = VersionComparator.compare("1.0", "1.0", Ecosystem.PYTHON)
    assert result.is_outdated is False


def test_security_analyzer():
    """Test security analysis."""
    analyzer = SecurityAnalyzer()

    # No vulnerabilities
    result = analyzer.analyze([], None)
    assert result["has_vulnerabilities"] is False
    assert result["max_severity"] == Severity.NONE
    assert result["vulnerability_count"] == 0

    # With vulnerabilities
    from datetime import datetime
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
    assert len(result["recommendations"]) > 0
    assert any("URGENT" in r for r in result["recommendations"])


def test_health_analyzer_repo():
    """Test repository health analysis."""
    from datetime import datetime, timedelta, timezone
    analyzer = HealthAnalyzer()

    # Healthy repo - pushed recently
    recent_date = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    repo_data = {
        "pushed_at": recent_date,
        "archived": False,
        "stars": 5000,
        "open_issues": 5,
        "license": "MIT",
    }
    result = analyzer.analyze_repository(repo_data)
    assert result["status"] in ["healthy", "active"]
    assert result["percentage"] > 60

    # Archived repo
    repo_data["archived"] = True
    result = analyzer.analyze_repository(repo_data)
    assert result["status"] == "archived"

    # Low activity
    repo_data["archived"] = False
    repo_data["pushed_at"] = "2020-01-01T00:00:00Z"
    repo_data["stars"] = 10
    repo_data["open_issues"] = 100
    result = analyzer.analyze_repository(repo_data)
    assert result["status"] in ["low_activity", "potentially_abandoned"]


def test_health_analyzer_package():
    """Test package health analysis."""
    analyzer = HealthAnalyzer()

    # Healthy package
    metadata = {
        "license": "MIT",
        "maintainers": [{"name": "user1"}, {"name": "user2"}],
        "description": "A test package",
    }
    version_info = {
        "latest": "1.0.0",
        "deprecated": False,
        "yanked": False,
    }
    result = analyzer.analyze_package(metadata, version_info)
    assert result["status"] in ["healthy", "active"]
    assert result["percentage"] > 60

    # Deprecated package
    version_info["deprecated"] = True
    result = analyzer.analyze_package(metadata, version_info)
    assert result["status"] == "deprecated"


def test_change_detector():
    """Test change detection between scans."""
    detector = ChangeDetector()

    old_scan = {
        "dependencies": [
            {"ecosystem": "python", "name": "requests", "version": "2.28.0"},
            {"ecosystem": "python", "name": "numpy", "version": "1.24.0"},
        ]
    }

    new_scan = {
        "dependencies": [
            {"ecosystem": "python", "name": "requests", "version": "2.29.0"},
            {"ecosystem": "python", "name": "numpy", "version": "1.24.0"},
            {"ecosystem": "python", "name": "flask", "version": "2.3.0"},
        ]
    }

    changes = detector.detect_changes(old_scan, new_scan)

    # Should detect: requests version change, flask added
    change_types = [c["type"] for c in changes]
    assert "dependency_changed" in change_types
    assert "dependency_added" in change_types

    # Find specific changes
    requests_change = next(c for c in changes if c["name"] == "requests")
    assert requests_change["type"] == "dependency_changed"
    assert requests_change["old_version"] == "2.28.0"
    assert requests_change["new_version"] == "2.29.0"

    flask_change = next(c for c in changes if c["name"] == "flask")
    assert flask_change["type"] == "dependency_added"

    # numpy unchanged - should not appear
    numpy_changes = [c for c in changes if c["name"] == "numpy"]
    assert len(numpy_changes) == 0
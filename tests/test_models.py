"""Tests for pkg-inspect models."""

from __future__ import annotations

from datetime import datetime
from pkg_inspect.models import (
    Ecosystem,
    DependencyType,
    AvailabilityStatus,
    HealthStatus,
    Severity,
    PackageIdentity,
    Project,
    MetadataField,
    VersionInfo,
    Vulnerability,
)


def test_package_identity():
    """Test PackageIdentity creation."""
    identity = PackageIdentity(
        ecosystem=Ecosystem.PYTHON,
        package_name="requests",
        namespace="psf",
    )
    assert identity.canonical_name == "psf/requests"
    assert str(identity) == "psf/requests"

    # Without namespace
    identity2 = PackageIdentity(
        ecosystem=Ecosystem.JAVASCRIPT,
        package_name="express",
    )
    assert identity2.canonical_name == "express"
    assert str(identity2) == "express"


def test_metadata_field():
    """Test MetadataField freshness."""
    from datetime import timedelta
    now = datetime.now()
    past = now - timedelta(seconds=10)
    field = MetadataField(
        value="1.0.0",
        source="pypi",
        checked_at=past,
        status=AvailabilityStatus.AVAILABLE,
    )
    assert field.is_fresh(3600) is True
    assert field.is_fresh(1) is False

    # With expiry
    future = now + timedelta(seconds=7200)
    field2 = MetadataField(
        value="1.0.0",
        source="pypi",
        checked_at=now,
        expires_at=future,
    )
    assert field2.is_fresh(3600) is True


def test_project():
    """Test Project model."""
    project = Project(
        id="test-project",
        name="Test Project",
        path="/path/to/project",
        ecosystems=[Ecosystem.PYTHON, Ecosystem.JAVASCRIPT],
    )
    assert project.id == "test-project"
    assert project.name == "Test Project"
    assert Ecosystem.PYTHON in project.ecosystems
    assert project.dependency_count == 0


def test_vulnerability():
    """Test Vulnerability model."""
    vuln = Vulnerability(
        vulnerability_id="CVE-2024-1234",
        severity=Severity.HIGH,
        affected_versions=["<1.0.0"],
        patched_versions=[">=1.0.1"],
        advisory_url="https://example.com/advisory",
        source="osv",
        detected_at=datetime.now(),
        description="Test vulnerability",
    )
    assert vuln.vulnerability_id == "CVE-2024-1234"
    assert vuln.severity == Severity.HIGH
    assert vuln.fixed_status is False


def test_enums():
    """Test enum values."""
    assert Ecosystem.PYTHON.value == "python"
    assert DependencyType.DIRECT.value == "direct"
    assert AvailabilityStatus.AVAILABLE.value == "available"
    assert HealthStatus.HEALTHY.value == "healthy"
    assert Severity.CRITICAL.value == "critical"


def test_version_info():
    """Test VersionInfo model."""
    field = MetadataField(value="1.0.0", source="pypi", checked_at=datetime.now())
    version_info = VersionInfo(
        latest_version=field,
        installed_version="0.9.0",
        available_versions=["1.0.0", "0.9.0", "0.8.0"],
    )
    assert version_info.latest_version.value == "1.0.0"
    assert version_info.installed_version == "0.9.0"
    assert len(version_info.available_versions) == 3
"""Universal data models for pkg-inspect."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class AvailabilityStatus(str, Enum):
    """Status of data availability from a source."""

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"
    STALE = "stale"


class HealthStatus(str, Enum):
    """Package/repository health status."""

    HEALTHY = "healthy"
    ACTIVE = "active"
    LOW_ACTIVITY = "low_activity"
    POTENTIALLY_ABANDONED = "potentially_abandoned"
    ARCHIVED = "archived"
    DEPRECATED = "deprecated"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    """Vulnerability severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"


class DependencyType(str, Enum):
    """Type of dependency."""

    DIRECT = "direct"
    TRANSITIVE = "transitive"
    DEVELOPMENT = "development"
    OPTIONAL = "optional"
    PEER = "peer"
    RUNTIME = "runtime"
    BUILD = "build"


class Ecosystem(str, Enum):
    """Supported ecosystems."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    PHP = "php"
    JAVA = "java"
    KOTLIN = "kotlin"
    DOTNET = "dotnet"
    RUST = "rust"
    GO = "go"
    RUBY = "ruby"
    DART = "dart"
    SWIFT = "swift"
    R = "r"
    PERL = "perl"
    DOCKER = "docker"
    GENERIC = "generic"


@dataclass
class MetadataField:
    """A single metadata field with provenance."""

    value: Any
    source: str
    checked_at: datetime
    status: AvailabilityStatus = AvailabilityStatus.AVAILABLE
    expires_at: datetime | None = None

    def is_fresh(self, max_age_seconds: int = 3600) -> bool:
        """Check if the data is still fresh."""
        if self.expires_at:
            return datetime.now() < self.expires_at
        return (datetime.now() - self.checked_at).total_seconds() < max_age_seconds


@dataclass
class PackageIdentity:
    """Unique identity of a package across ecosystems."""

    ecosystem: Ecosystem
    package_name: str
    namespace: str | None = None
    canonical_name: str | None = None
    registry_url: str | None = None
    repository_url: str | None = None

    def __post_init__(self):
        if self.canonical_name is None:
            if self.namespace:
                self.canonical_name = f"{self.namespace}/{self.package_name}"
            else:
                self.canonical_name = self.package_name

    def __str__(self) -> str:
        return self.canonical_name or self.package_name


@dataclass
class VersionInfo:
    """Version information for a package."""

    latest_version: MetadataField
    installed_version: str | None = None
    available_versions: list[str] = field(default_factory=list)
    release_date: MetadataField | None = None
    published_at: MetadataField | None = None
    prerelease: MetadataField | None = None
    yanked: MetadataField | None = None
    deprecated: MetadataField | None = None


@dataclass
class PackageMetadata:
    """Complete package metadata from registry."""

    identity: PackageIdentity
    description: MetadataField
    author: MetadataField
    maintainers: MetadataField
    homepage: MetadataField
    documentation_url: MetadataField
    license: MetadataField
    keywords: MetadataField
    classifiers: MetadataField
    programming_language: MetadataField


@dataclass
class DependencyInfo:
    """Dependency information for a package."""

    dependencies: dict[str, str] = field(default_factory=dict)
    dev_dependencies: dict[str, str] = field(default_factory=dict)
    optional_dependencies: dict[str, str] = field(default_factory=dict)
    peer_dependencies: dict[str, str] = field(default_factory=dict)
    runtime_requirements: dict[str, str] = field(default_factory=dict)
    platform_requirements: dict[str, str] = field(default_factory=dict)
    dependency_version_constraints: dict[str, str] = field(default_factory=dict)


@dataclass
class PopularityMetrics:
    """Popularity metrics with provenance."""

    downloads: MetadataField | None = None
    stars: MetadataField | None = None
    forks: MetadataField | None = None
    watchers: MetadataField | None = None
    dependents: MetadataField | None = None
    reverse_dependencies: MetadataField | None = None
    popularity_history: list[MetadataField] = field(default_factory=list)


@dataclass
class RepositoryHealth:
    """Repository health indicators."""

    last_commit: MetadataField | None = None
    last_release: MetadataField | None = None
    release_frequency: MetadataField | None = None
    contributor_activity: MetadataField | None = None
    archived: MetadataField | None = None
    open_issues: MetadataField | None = None
    issue_activity: MetadataField | None = None
    maintenance_status: MetadataField | None = None
    status: HealthStatus = HealthStatus.UNKNOWN


@dataclass
class Vulnerability:
    """Security vulnerability information."""

    vulnerability_id: str
    severity: Severity
    affected_versions: list[str]
    patched_versions: list[str]
    advisory_url: str
    source: str
    detected_at: datetime
    fixed_status: bool = False
    description: str = ""
    cvss_score: float | None = None
    cwe_ids: list[str] = field(default_factory=list)


@dataclass
class IntegrityInfo:
    """Package integrity verification."""

    checksum: MetadataField | None = None
    signature: MetadataField | None = None
    provenance: MetadataField | None = None
    publisher_identity: MetadataField | None = None
    artifact_url: MetadataField | None = None


@dataclass
class ChangeEvent:
    """A detected change in package metadata."""

    event_type: str
    field_name: str
    old_value: Any
    new_value: Any
    detected_at: datetime
    source: str
    severity: str = "info"


@dataclass
class Project:
    """A registered project to monitor."""

    id: str
    name: str
    path: str
    ecosystems: list[Ecosystem] = field(default_factory=list)
    last_scan: datetime | None = None
    last_check: datetime | None = None
    dependency_count: int = 0
    status: str = "active"
    path_available: bool = True
    monitor_env_prefix: str | None = None  # Custom prefix for .env variables (e.g., "PROJECT1_")
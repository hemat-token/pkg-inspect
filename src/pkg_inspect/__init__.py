"""pkg-inspect - Universal Developer Ecosystem & Dependency Intelligence Monitor."""

from __future__ import annotations

__version__ = "0.1.0"
__author__ = "pkg-inspect contributors"
__license__ = "MIT"

# Main exports for convenience
from .cli import main
from .core import AppContext, Config
from .models import (
    Ecosystem,
    DependencyType,
    AvailabilityStatus,
    HealthStatus,
    Severity,
    PackageIdentity,
    Project,
    Vulnerability,
)
from .storage import Storage
from .scanners import ManifestScanner, scan_project
from .connectors import ConnectorRegistry, PyPIConnector, NpmConnector, OSVConnector, GitHubConnector
from .analyzers import VersionComparator, SecurityAnalyzer, HealthAnalyzer, ChangeDetector
from .reporting import ReportGenerator
from .notifications import (
    Notification,
    NotificationManager,
    WebhookChannel,
    DiscordChannel,
    TelegramChannel,
    EmailChannel,
)
from .security import IntegrityVerifier, SigstoreVerifier, SBOMGenerator

__all__ = [
    # Version
    "__version__",
    # CLI
    "main",
    # Core
    "AppContext",
    "Config",
    # Models
    "Ecosystem",
    "DependencyType",
    "AvailabilityStatus",
    "HealthStatus",
    "Severity",
    "PackageIdentity",
    "Project",
    "Vulnerability",
    # Storage
    "Storage",
    # Scanners
    "ManifestScanner",
    "scan_project",
    # Connectors
    "ConnectorRegistry",
    "PyPIConnector",
    "NpmConnector",
    "OSVConnector",
    "GitHubConnector",
    # Analyzers
    "VersionComparator",
    "SecurityAnalyzer",
    "HealthAnalyzer",
    "ChangeDetector",
    # Reporting
    "ReportGenerator",
    # Notifications
    "Notification",
    "NotificationManager",
    "WebhookChannel",
    "DiscordChannel",
    "TelegramChannel",
    "EmailChannel",
    # Security
    "IntegrityVerifier",
    "SigstoreVerifier",
    "SBOMGenerator",
]
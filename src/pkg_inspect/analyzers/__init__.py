"""Analysis engines for version comparison, security, health, and changes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from typing import Any

from ..models import (
    Ecosystem, Severity, HealthStatus, DependencyType,
    Vulnerability, PackageIdentity, VersionInfo, MetadataField
)


class UpdateType(str, Enum):
    """Type of version update."""

    MAJOR = "major"
    MINOR = "minor"
    PATCH = "patch"
    PRERELEASE = "prerelease"
    NONE = "none"
    UNKNOWN = "unknown"


@dataclass
class VersionComparison:
    """Result of comparing two versions."""

    current: str
    latest: str
    update_type: UpdateType
    is_outdated: bool
    is_prerelease: bool
    is_yanked: bool
    is_deprecated: bool
    details: str = ""


class VersionComparator:
    """Compare versions according to ecosystem-specific rules."""

    @staticmethod
    def compare(current: str, latest: str, ecosystem: Ecosystem) -> VersionComparison:
        """Compare two versions."""
        if not current or not latest:
            return VersionComparison(
                current=current or "",
                latest=latest or "",
                update_type=UpdateType.UNKNOWN,
                is_outdated=False,
                is_prerelease=False,
                is_yanked=False,
                is_deprecated=False,
                details="Missing version information",
            )

        if ecosystem == Ecosystem.PYTHON:
            return VersionComparator._compare_pep440(current, latest)
        elif ecosystem in (Ecosystem.JAVASCRIPT, Ecosystem.TYPESCRIPT):
            return VersionComparator._compare_semver(current, latest)
        elif ecosystem == Ecosystem.RUST:
            return VersionComparator._compare_semver(current, latest)  # Cargo uses semver
        elif ecosystem == Ecosystem.GO:
            return VersionComparator._compare_go(current, latest)
        elif ecosystem in (Ecosystem.JAVA, Ecosystem.KOTLIN):
            return VersionComparator._compare_maven(current, latest)
        elif ecosystem == Ecosystem.DOTNET:
            return VersionComparator._compare_nuget(current, latest)
        elif ecosystem == Ecosystem.PHP:
            return VersionComparator._compare_semver(current, latest)  # Composer uses semver
        elif ecosystem == Ecosystem.RUBY:
            return VersionComparator._compare_rubygems(current, latest)
        elif ecosystem == Ecosystem.DART:
            return VersionComparator._compare_semver(current, latest)  # Pub uses semver
        elif ecosystem == Ecosystem.SWIFT:
            return VersionComparator._compare_semver(current, latest)  # Swift uses semver
        else:
            return VersionComparator._compare_generic(current, latest)

    @staticmethod
    def _compare_pep440(current: str, latest: str) -> VersionComparison:
        """PEP 440 version comparison (Python)."""
        try:
            from packaging import version
            v_current = version.parse(current)
            v_latest = version.parse(latest)

            is_outdated = v_current < v_latest
            is_prerelease = v_latest.is_prerelease
            is_yanked = False  # Would need PyPI data

            # Determine update type
            if v_current.epoch != v_latest.epoch:
                update_type = UpdateType.MAJOR
            elif v_current.release and v_latest.release:
                if len(v_current.release) >= 1 and len(v_latest.release) >= 1:
                    if v_current.release[0] != v_latest.release[0]:
                        update_type = UpdateType.MAJOR
                    elif len(v_current.release) >= 2 and len(v_latest.release) >= 2:
                        if v_current.release[1] != v_latest.release[1]:
                            update_type = UpdateType.MINOR
                        else:
                            update_type = UpdateType.PATCH
                    else:
                        update_type = UpdateType.PATCH
                else:
                    update_type = UpdateType.PATCH
            else:
                update_type = UpdateType.UNKNOWN

            if is_prerelease:
                update_type = UpdateType.PRERELEASE

            return VersionComparison(
                current=current,
                latest=latest,
                update_type=update_type,
                is_outdated=is_outdated,
                is_prerelease=is_prerelease,
                is_yanked=is_yanked,
                is_deprecated=False,
                details=f"PEP 440 comparison: {current} -> {latest}",
            )
        except Exception:
            return VersionComparator._compare_generic(current, latest)

    @staticmethod
    def _compare_semver(current: str, latest: str) -> VersionComparison:
        """Semantic version comparison."""
        # Strip leading 'v' if present
        current = current.lstrip('v')
        latest = latest.lstrip('v')

        # Parse semver: major.minor.patch[-prerelease][+build]
        def parse_semver(v: str):
            match = re.match(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z\-\.]+))?(?:\+([0-9A-Za-z\-\.]+))?$", v)
            if match:
                return {
                    "major": int(match.group(1)),
                    "minor": int(match.group(2)),
                    "patch": int(match.group(3)),
                    "prerelease": match.group(4),
                    "build": match.group(5),
                }
            return None

        c = parse_semver(current)
        l = parse_semver(latest)

        if not c or not l:
            return VersionComparator._compare_generic(current, latest)

        is_outdated = (c["major"], c["minor"], c["patch"]) < (l["major"], l["minor"], l["patch"])
        is_prerelease = bool(l["prerelease"])
        is_yanked = False

        if c["major"] != l["major"]:
            update_type = UpdateType.MAJOR
        elif c["minor"] != l["minor"]:
            update_type = UpdateType.MINOR
        else:
            update_type = UpdateType.PATCH

        if is_prerelease:
            update_type = UpdateType.PRERELEASE

        return VersionComparison(
            current=current,
            latest=latest,
            update_type=update_type,
            is_outdated=is_outdated,
            is_prerelease=is_prerelease,
            is_yanked=is_yanked,
            is_deprecated=False,
            details=f"SemVer comparison: {current} -> {latest}",
        )

    @staticmethod
    def _compare_go(current: str, latest: str) -> VersionComparison:
        """Go module version comparison (pseudo-versions)."""
        # Go versions: v1.2.3, v0.0.0-20230101000000-abc123
        # For simplicity, use semver logic for tagged versions
        if current.startswith("v0.0.0-") or latest.startswith("v0.0.0-"):
            # Pseudo-version: compare timestamp
            return VersionComparator._compare_generic(current, latest)
        return VersionComparator._compare_semver(current.lstrip('v'), latest.lstrip('v'))

    @staticmethod
    def _compare_maven(current: str, latest: str) -> VersionComparison:
        """Maven version comparison (can have qualifiers like SNAPSHOT, alpha, beta)."""
        # Maven versions can be complex: 1.0.0, 1.0.0-SNAPSHOT, 1.0.0-alpha-1
        # Use semver-like logic
        return VersionComparator._compare_semver(current, latest)

    @staticmethod
    def _compare_nuget(current: str, latest: str) -> VersionComparison:
        """NuGet version comparison."""
        # NuGet uses SemVer 2.0
        return VersionComparator._compare_semver(current, latest)

    @staticmethod
    def _compare_rubygems(current: str, latest: str) -> VersionComparison:
        """RubyGems version comparison (similar to semver)."""
        return VersionComparator._compare_semver(current, latest)

    @staticmethod
    def _compare_generic(current: str, latest: str) -> VersionComparison:
        """Generic string comparison fallback."""
        is_outdated = current != latest
        return VersionComparison(
            current=current,
            latest=latest,
            update_type=UpdateType.UNKNOWN,
            is_outdated=is_outdated,
            is_prerelease=False,
            is_yanked=False,
            is_deprecated=False,
            details=f"Generic comparison: {current} -> {latest}",
        )


class SecurityAnalyzer:
    """Analyze security vulnerabilities."""

    def __init__(self, ctx=None):
        self.ctx = ctx

    def analyze(self, vulnerabilities: list[Vulnerability], package_identity: PackageIdentity) -> dict[str, Any]:
        """Analyze vulnerabilities for a package."""
        if not vulnerabilities:
            return {
                "has_vulnerabilities": False,
                "max_severity": Severity.NONE,
                "vulnerability_count": 0,
                "vulnerabilities": [],
                "recommendations": [],
            }

        # Group by severity
        by_severity = {}
        for v in vulnerabilities:
            by_severity.setdefault(v.severity, []).append(v)

        # Find max severity
        severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.UNKNOWN, Severity.NONE]
        max_severity = Severity.NONE
        for s in severity_order:
            if s in by_severity:
                max_severity = s
                break

        # Generate recommendations
        recommendations = []
        if Severity.CRITICAL in by_severity:
            recommendations.append("URGENT: Critical vulnerabilities found. Update immediately.")
        elif Severity.HIGH in by_severity:
            recommendations.append("High severity vulnerabilities found. Update as soon as possible.")
        elif Severity.MEDIUM in by_severity:
            recommendations.append("Medium severity vulnerabilities found. Plan update soon.")

        # Check for fixed versions
        fixed_available = any(v.patched_versions for v in vulnerabilities)
        if fixed_available:
            recommendations.append("Fixed versions are available for some vulnerabilities.")

        return {
            "has_vulnerabilities": True,
            "max_severity": max_severity,
            "vulnerability_count": len(vulnerabilities),
            "by_severity": {s.value: len(v) for s, v in by_severity.items()},
            "vulnerabilities": [
                {
                    "id": v.vulnerability_id,
                    "severity": v.severity.value,
                    "affected_versions": v.affected_versions,
                    "patched_versions": v.patched_versions,
                    "advisory_url": v.advisory_url,
                    "source": v.source,
                    "description": v.description,
                }
                for v in vulnerabilities
            ],
            "recommendations": recommendations,
        }


class HealthAnalyzer:
    """Analyze package/repository health."""

    def __init__(self, ctx=None):
        self.ctx = ctx

    def analyze_repository(self, repo_data: dict) -> dict[str, Any]:
        """Analyze repository health from GitHub/GitLab data."""
        if not repo_data:
            return {
                "status": HealthStatus.UNKNOWN,
                "score": 0,
                "factors": {},
                "recommendations": ["No repository data available"],
            }

        factors = {}
        score = 0
        max_score = 0

        # Activity (last push)
        max_score += 20
        pushed_at = repo_data.get("pushed_at")
        if pushed_at:
            try:
                pushed = datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
                days_since_push = (datetime.now(pushed.tzinfo) - pushed).days
                if days_since_push <= 7:
                    score += 20
                    factors["recent_activity"] = "Very active (pushed within 7 days)"
                elif days_since_push <= 30:
                    score += 15
                    factors["recent_activity"] = "Active (pushed within 30 days)"
                elif days_since_push <= 90:
                    score += 10
                    factors["recent_activity"] = "Low activity (pushed within 90 days)"
                elif days_since_push <= 365:
                    score += 5
                    factors["recent_activity"] = "Stale (pushed within 1 year)"
                else:
                    factors["recent_activity"] = f"Inactive (last push {days_since_push} days ago)"
            except Exception:
                factors["recent_activity"] = "Unknown"

        # Archived status
        max_score += 15
        if repo_data.get("archived"):
            factors["archived"] = "Repository is archived"
            score += 0
        else:
            factors["archived"] = "Repository is active"
            score += 15

        # Stars/popularity
        max_score += 15
        stars = repo_data.get("stars", 0)
        if stars >= 10000:
            score += 15
            factors["popularity"] = f"Very popular ({stars} stars)"
        elif stars >= 1000:
            score += 12
            factors["popularity"] = f"Popular ({stars} stars)"
        elif stars >= 100:
            score += 8
            factors["popularity"] = f"Moderate ({stars} stars)"
        elif stars >= 10:
            score += 4
            factors["popularity"] = f"Low popularity ({stars} stars)"
        else:
            factors["popularity"] = f"Very low popularity ({stars} stars)"

        # Issues
        max_score += 15
        open_issues = repo_data.get("open_issues", 0)
        if open_issues == 0:
            score += 15
            factors["issues"] = "No open issues"
        elif open_issues <= 10:
            score += 12
            factors["issues"] = f"Few open issues ({open_issues})"
        elif open_issues <= 50:
            score += 8
            factors["issues"] = f"Moderate open issues ({open_issues})"
        else:
            factors["issues"] = f"Many open issues ({open_issues})"

        # License
        max_score += 10
        license_spdx = repo_data.get("license")
        if license_spdx:
            score += 10
            factors["license"] = f"Licensed: {license_spdx}"
        else:
            factors["license"] = "No license detected"

        # Contributors (would need additional API call)
        max_score += 10
        factors["contributors"] = "Data not available"

        # Releases
        max_score += 15
        # Would need releases API

        # Calculate status
        pct = score / max_score if max_score > 0 else 0
        if pct >= 0.8:
            status = HealthStatus.HEALTHY
        elif pct >= 0.6:
            status = HealthStatus.ACTIVE
        elif pct >= 0.4:
            status = HealthStatus.LOW_ACTIVITY
        elif pct >= 0.2:
            status = HealthStatus.POTENTIALLY_ABANDONED
        else:
            status = HealthStatus.UNKNOWN

        if repo_data.get("archived"):
            status = HealthStatus.ARCHIVED

        recommendations = []
        if pct < 0.4:
            recommendations.append("Repository shows signs of low maintenance")
        if repo_data.get("archived"):
            recommendations.append("Repository is archived - no further updates expected")
        if open_issues > 50:
            recommendations.append("High number of open issues may indicate maintenance burden")

        return {
            "status": status,
            "score": score,
            "max_score": max_score,
            "percentage": round(pct * 100, 1),
            "factors": factors,
            "recommendations": recommendations,
        }

    def analyze_package(self, metadata: dict, version_info: dict) -> dict[str, Any]:
        """Analyze package health from registry data."""
        factors = {}
        score = 0
        max_score = 0

        # Has recent release
        max_score += 25
        latest_version = version_info.get("latest")
        if latest_version:
            score += 25
            factors["recent_release"] = f"Latest version: {latest_version}"
        else:
            factors["recent_release"] = "No version data"

        # Deprecated/yanked
        max_score += 20
        if version_info.get("deprecated"):
            factors["deprecated"] = "Package is deprecated"
        elif version_info.get("yanked"):
            factors["yanked"] = "Package version is yanked"
        else:
            score += 20
            factors["deprecated"] = "Not deprecated"

        # License
        max_score += 15
        license_info = metadata.get("license")
        if license_info:
            score += 15
            factors["license"] = f"License: {license_info}"
        else:
            factors["license"] = "No license info"

        # Description/docs
        max_score += 10
        if metadata.get("description") or metadata.get("homepage") or metadata.get("documentation_url"):
            score += 10
            factors["documentation"] = "Has description or links"
        else:
            factors["documentation"] = "Minimal documentation"

        # Maintainers
        max_score += 15
        maintainers = metadata.get("maintainers", [])
        if maintainers:
            score += 15
            factors["maintainers"] = f"{len(maintainers)} maintainer(s)"
        else:
            factors["maintainers"] = "No maintainer info"

        # Age (first release)
        max_score += 15
        # Would need release history

        pct = score / max_score if max_score > 0 else 0
        if pct >= 0.8:
            status = HealthStatus.HEALTHY
        elif pct >= 0.6:
            status = HealthStatus.ACTIVE
        elif pct >= 0.4:
            status = HealthStatus.LOW_ACTIVITY
        else:
            status = HealthStatus.POTENTIALLY_ABANDONED

        if version_info.get("deprecated"):
            status = HealthStatus.DEPRECATED

        recommendations = []
        if pct < 0.5:
            recommendations.append("Package health is below average")
        if not license_info:
            recommendations.append("No license information - verify before use")
        if not maintainers:
            recommendations.append("No maintainer information available")

        return {
            "status": status,
            "score": score,
            "max_score": max_score,
            "percentage": round(pct * 100, 1),
            "factors": factors,
            "recommendations": recommendations,
        }


class ChangeDetector:
    """Detect changes between scans."""

    def detect_changes(self, old_scan: dict, new_scan: dict) -> list[dict]:
        """Detect changes between two scans."""
        changes = []

        # Compare dependencies
        old_deps = {f"{d['ecosystem']}:{d['name']}": d for d in old_scan.get("dependencies", [])}
        new_deps = {f"{d['ecosystem']}:{d['name']}": d for d in new_scan.get("dependencies", [])}

        # Added dependencies
        for key, dep in new_deps.items():
            if key not in old_deps:
                changes.append({
                    "type": "dependency_added",
                    "ecosystem": dep["ecosystem"],
                    "name": dep["name"],
                    "version": dep.get("version") or dep.get("version_constraint"),
                    "details": f"New dependency added: {dep['name']}",
                })

        # Removed dependencies
        for key, dep in old_deps.items():
            if key not in new_deps:
                changes.append({
                    "type": "dependency_removed",
                    "ecosystem": dep["ecosystem"],
                    "name": dep["name"],
                    "details": f"Dependency removed: {dep['name']}",
                })

        # Changed dependencies
        for key, new_dep in new_deps.items():
            if key in old_deps:
                old_dep = old_deps[key]
                old_ver = old_dep.get("version") or old_dep.get("version_constraint")
                new_ver = new_dep.get("version") or new_dep.get("version_constraint")
                if old_ver != new_ver:
                    changes.append({
                        "type": "dependency_changed",
                        "ecosystem": new_dep["ecosystem"],
                        "name": new_dep["name"],
                        "old_version": old_ver,
                        "new_version": new_ver,
                        "details": f"Version changed: {old_ver} -> {new_ver}",
                    })

        return changes
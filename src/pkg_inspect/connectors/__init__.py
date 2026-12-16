"""Connectors for fetching data from registries and intelligence sources."""

from __future__ import annotations

import abc
import hashlib
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import requests
from requests.exceptions import HTTPError, RequestException, Timeout

from ..models import Ecosystem, PackageIdentity, AvailabilityStatus, Severity, Vulnerability
from ..core import AppContext


@dataclass
class ConnectorResult:
    """Result from a connector operation."""

    success: bool
    data: Any = None
    error: str | None = None
    status: AvailabilityStatus = AvailabilityStatus.AVAILABLE
    source: str = ""
    checked_at: datetime = None

    def __post_init__(self):
        if self.checked_at is None:
            self.checked_at = datetime.now()


class BaseConnector(abc.ABC):
    """Base class for all connectors."""

    def __init__(self, ctx: AppContext):
        self.ctx = ctx
        self._session = requests.Session()

    @property
    @abc.abstractmethod
    def source_id(self) -> str:
        """Unique identifier for this connector."""

    @property
    @abc.abstractmethod
    def supported_ecosystems(self) -> list[Ecosystem]:
        """Ecosystems this connector supports."""

    @abc.abstractmethod
    def fetch_metadata(self, identity: PackageIdentity) -> ConnectorResult:
        """Fetch package metadata."""

    @abc.abstractmethod
    def fetch_versions(self, identity: PackageIdentity) -> ConnectorResult:
        """Fetch available versions."""

    def fetch_vulnerabilities(self, identity: PackageIdentity) -> ConnectorResult:
        """Fetch vulnerabilities (optional)."""
        return ConnectorResult(
            success=False,
            error="Not implemented",
            status=AvailabilityStatus.UNSUPPORTED,
            source=self.source_id,
        )

    def health_check(self) -> ConnectorResult:
        """Check if the connector is working."""
        return ConnectorResult(
            success=True,
            data={"status": "ok"},
            source=self.source_id,
        )

    # --- HTTP utilities ---

    def _http_get(self, url: str, headers: dict | None = None, timeout: int = 30) -> tuple[int, str]:
        """Perform HTTP GET request with retries and caching."""
        cache_key = hashlib.sha256(url.encode()).hexdigest()
        cached = self.ctx.storage.cache_get(cache_key, self.ctx.config.get("cache_ttl_seconds", 3600))
        if cached:
            return 200, cached

        req_headers = {
            "User-Agent": self.ctx.config.get("user_agent", "pkg-inspect/0.1.0"),
            "Accept": "application/json",
        }
        if headers:
            req_headers.update(headers)

        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = self._session.get(url, headers=req_headers, timeout=timeout)
                if response.status_code == 404:
                    return 404, ""
                if response.status_code == 429:  # Rate limited
                    retry_after = int(response.headers.get("Retry-After", "60"))
                    time.sleep(min(retry_after, 300))
                    continue
                if response.status_code >= 500:
                    time.sleep(2 ** attempt)
                    continue
                response.raise_for_status()
                data = response.text
                self.ctx.storage.cache_set(cache_key, data)
                return response.status_code, data
            except HTTPError as e:
                if e.response is not None and e.response.status_code == 404:
                    return 404, ""
                if attempt == max_retries - 1:
                    return 0, str(e)
                time.sleep(2 ** attempt)
            except Timeout:
                if attempt == max_retries - 1:
                    return 0, "Request timeout"
                time.sleep(2 ** attempt)
            except RequestException as e:
                if attempt == max_retries - 1:
                    return 0, str(e)
                time.sleep(2 ** attempt)

        return 0, "Max retries exceeded"

    def _http_post(self, url: str, data: str, headers: dict | None = None, timeout: int = 30) -> tuple[int, str]:
        """Perform HTTP POST request with retries."""
        req_headers = {
            "User-Agent": self.ctx.config.get("user_agent", "pkg-inspect/0.1.0"),
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if headers:
            req_headers.update(headers)

        max_retries = 3
        for attempt in range(max_retries):
            try:
                response = self._session.post(url, data=data, headers=req_headers, timeout=timeout)
                response.raise_for_status()
                return response.status_code, response.text
            except HTTPError as e:
                if attempt == max_retries - 1:
                    return 0, str(e)
                time.sleep(2 ** attempt)
            except Timeout:
                if attempt == max_retries - 1:
                    return 0, "Request timeout"
                time.sleep(2 ** attempt)
            except RequestException as e:
                if attempt == max_retries - 1:
                    return 0, str(e)
                time.sleep(2 ** attempt)

        return 0, "Max retries exceeded"


# --- PyPI Connector ---

class PyPIConnector(BaseConnector):
    """PyPI package registry connector."""

    @property
    def source_id(self) -> str:
        return "pypi"

    @property
    def supported_ecosystems(self) -> list[Ecosystem]:
        return [Ecosystem.PYTHON]

    def fetch_metadata(self, identity: PackageIdentity) -> ConnectorResult:
        if identity.ecosystem != Ecosystem.PYTHON:
            return ConnectorResult(
                success=False,
                error="Not a Python package",
                status=AvailabilityStatus.UNSUPPORTED,
                source=self.source_id,
            )

        url = f"https://pypi.org/pypi/{identity.package_name}/json"
        status, data = self._http_get(url)

        if status == 404:
            return ConnectorResult(
                success=False,
                error="Package not found",
                status=AvailabilityStatus.UNAVAILABLE,
                source=self.source_id,
            )
        if status != 200:
            return ConnectorResult(
                success=False,
                error=f"HTTP {status}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        try:
            pkg_data = json.loads(data)
            info = pkg_data.get("info", {})
            return ConnectorResult(
                success=True,
                data={
                    "name": info.get("name"),
                    "description": info.get("summary"),
                    "author": info.get("author"),
                    "author_email": info.get("author_email"),
                    "maintainers": info.get("maintainers", []),
                    "homepage": info.get("home_page"),
                    "documentation_url": info.get("docs_url"),
                    "license": info.get("license"),
                    "keywords": info.get("keywords", "").split(",") if info.get("keywords") else [],
                    "classifiers": info.get("classifiers", []),
                    "requires_python": info.get("requires_python"),
                    "project_urls": info.get("project_urls", {}),
                    "version": info.get("version"),
                    "release_urls": pkg_data.get("urls", []),
                },
                source=self.source_id,
            )
        except json.JSONDecodeError as e:
            return ConnectorResult(
                success=False,
                error=f"Invalid JSON: {e}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

    def fetch_versions(self, identity: PackageIdentity) -> ConnectorResult:
        if identity.ecosystem != Ecosystem.PYTHON:
            return ConnectorResult(
                success=False,
                error="Not a Python package",
                status=AvailabilityStatus.UNSUPPORTED,
                source=self.source_id,
            )

        url = f"https://pypi.org/pypi/{identity.package_name}/json"
        status, data = self._http_get(url)

        if status == 404:
            return ConnectorResult(
                success=False,
                error="Package not found",
                status=AvailabilityStatus.UNAVAILABLE,
                source=self.source_id,
            )
        if status != 200:
            return ConnectorResult(
                success=False,
                error=f"HTTP {status}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        try:
            pkg_data = json.loads(data)
            releases = pkg_data.get("releases", {})
            versions = sorted(releases.keys(), reverse=True)
            return ConnectorResult(
                success=True,
                data={
                    "versions": versions,
                    "latest": versions[0] if versions else None,
                },
                source=self.source_id,
            )
        except json.JSONDecodeError as e:
            return ConnectorResult(
                success=False,
                error=f"Invalid JSON: {e}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )


# --- npm Connector ---

class NpmConnector(BaseConnector):
    """npm package registry connector."""

    @property
    def source_id(self) -> str:
        return "npm"

    @property
    def supported_ecosystems(self) -> list[Ecosystem]:
        return [Ecosystem.JAVASCRIPT, Ecosystem.TYPESCRIPT]

    def fetch_metadata(self, identity: PackageIdentity) -> ConnectorResult:
        if identity.ecosystem not in [Ecosystem.JAVASCRIPT, Ecosystem.TYPESCRIPT]:
            return ConnectorResult(
                success=False,
                error="Not a JavaScript/TypeScript package",
                status=AvailabilityStatus.UNSUPPORTED,
                source=self.source_id,
            )

        url = f"https://registry.npmjs.org/{identity.package_name}"
        status, data = self._http_get(url)

        if status == 404:
            return ConnectorResult(
                success=False,
                error="Package not found",
                status=AvailabilityStatus.UNAVAILABLE,
                source=self.source_id,
            )
        if status != 200:
            return ConnectorResult(
                success=False,
                error=f"HTTP {status}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        try:
            pkg_data = json.loads(data)
            return ConnectorResult(
                success=True,
                data={
                    "name": pkg_data.get("name"),
                    "description": pkg_data.get("description"),
                    "author": pkg_data.get("author"),
                    "maintainers": pkg_data.get("maintainers", []),
                    "homepage": pkg_data.get("homepage"),
                    "repository": pkg_data.get("repository"),
                    "license": pkg_data.get("license"),
                    "keywords": pkg_data.get("keywords", []),
                    "version": pkg_data.get("version"),
                    "dist_tags": pkg_data.get("dist-tags", {}),
                    "versions": pkg_data.get("versions", {}),
                    "time": pkg_data.get("time", {}),
                },
                source=self.source_id,
            )
        except json.JSONDecodeError as e:
            return ConnectorResult(
                success=False,
                error=f"Invalid JSON: {e}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

    def fetch_versions(self, identity: PackageIdentity) -> ConnectorResult:
        # Reuse metadata fetch
        result = self.fetch_metadata(identity)
        if result.success and result.data:
            versions = list(result.data.get("versions", {}).keys())
            versions.sort(key=lambda v: tuple(map(int, v.split(".")[:3])) if all(c.isdigit() or c == "." for c in v) else (0,))
            return ConnectorResult(
                success=True,
                data={
                    "versions": versions[::-1],
                    "latest": result.data.get("dist_tags", {}).get("latest"),
                },
                source=self.source_id,
            )
        return result


# --- OSV.dev Connector (Vulnerabilities) ---

class OSVConnector(BaseConnector):
    """OSV.dev vulnerability database connector."""

    @property
    def source_id(self) -> str:
        return "osv"

    @property
    def supported_ecosystems(self) -> list[Ecosystem]:
        return [Ecosystem.PYTHON, Ecosystem.JAVASCRIPT, Ecosystem.TYPESCRIPT,
                Ecosystem.GO, Ecosystem.RUST, Ecosystem.JAVA, Ecosystem.PHP,
                Ecosystem.RUBY, Ecosystem.DART, Ecosystem.SWIFT]

    def fetch_metadata(self, identity: PackageIdentity) -> ConnectorResult:
        return ConnectorResult(
            success=False,
            error="OSV does not provide package metadata",
            status=AvailabilityStatus.UNSUPPORTED,
            source=self.source_id,
        )

    def fetch_versions(self, identity: PackageIdentity) -> ConnectorResult:
        return ConnectorResult(
            success=False,
            error="OSV does not provide version information",
            status=AvailabilityStatus.UNSUPPORTED,
            source=self.source_id,
        )

    def fetch_vulnerabilities(self, identity: PackageIdentity) -> ConnectorResult:
        if identity.ecosystem not in self.supported_ecosystems:
            return ConnectorResult(
                success=False,
                error="Ecosystem not supported by OSV",
                status=AvailabilityStatus.UNSUPPORTED,
                source=self.source_id,
            )

        # Map our ecosystem to OSV ecosystem
        osv_ecosystem = {
            Ecosystem.PYTHON: "PyPI",
            Ecosystem.JAVASCRIPT: "npm",
            Ecosystem.TYPESCRIPT: "npm",
            Ecosystem.GO: "Go",
            Ecosystem.RUST: "crates.io",
            Ecosystem.JAVA: "Maven",
            Ecosystem.PHP: "Packagist",
            Ecosystem.RUBY: "RubyGems",
            Ecosystem.DART: "Pub",
            Ecosystem.SWIFT: "Swift",
        }.get(identity.ecosystem, identity.ecosystem.value)

        query = {
            "package": {
                "name": identity.package_name,
                "ecosystem": osv_ecosystem,
            }
        }
        if identity.namespace:
            query["package"]["namespace"] = identity.namespace

        url = "https://api.osv.dev/v1/query"
        status, data = self._http_post(url, json.dumps(query))

        if status == 404:
            return ConnectorResult(
                success=True,
                data={"vulnerabilities": []},
                source=self.source_id,
            )
        if status != 200:
            return ConnectorResult(
                success=False,
                error=f"HTTP {status}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        try:
            result = json.loads(data)
            vulns = []
            for v in result.get("vulns", []):
                # Parse affected versions
                affected = []
                for a in v.get("affected", []):
                    for r in a.get("ranges", []):
                        for event in r.get("events", []):
                            if "introduced" in event:
                                affected.append(f">={event['introduced']}")
                            if "fixed" in event:
                                affected.append(f"<{event['fixed']}")

                vulns.append(Vulnerability(
                    vulnerability_id=v.get("id", ""),
                    severity=self._parse_severity(v.get("severity", [])),
                    affected_versions=affected,
                    patched_versions=[],  # Would need more parsing
                    advisory_url=v.get("references", [{}])[0].get("url", "") if v.get("references") else "",
                    source=self.source_id,
                    detected_at=datetime.now(),
                    description=v.get("summary", ""),
                ))

            return ConnectorResult(
                success=True,
                data={"vulnerabilities": vulns},
                source=self.source_id,
            )
        except json.JSONDecodeError as e:
            return ConnectorResult(
                success=False,
                error=f"Invalid JSON: {e}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

    def _parse_severity(self, severity_list: list) -> Severity:
        """Parse OSV severity to our enum."""
        for s in severity_list:
            if isinstance(s, dict):
                score = s.get("score", "").upper()
                if score == "CRITICAL":
                    return Severity.CRITICAL
                elif score == "HIGH":
                    return Severity.HIGH
                elif score == "MEDIUM":
                    return Severity.MEDIUM
                elif score == "LOW":
                    return Severity.LOW
        return Severity.UNKNOWN


# --- GitHub Connector (Repository info + Advisories) ---

class GitHubConnector(BaseConnector):
    """GitHub API connector for repository info and security advisories."""

    @property
    def source_id(self) -> str:
        return "github"

    @property
    def supported_ecosystems(self) -> list[Ecosystem]:
        return list(Ecosystem)

    def fetch_metadata(self, identity: PackageIdentity) -> ConnectorResult:
        if not identity.repository_url or "github.com" not in identity.repository_url:
            return ConnectorResult(
                success=False,
                error="Not a GitHub repository",
                status=AvailabilityStatus.UNSUPPORTED,
                source=self.source_id,
            )

        # Extract owner/repo from URL
        # https://github.com/owner/repo or git@github.com:owner/repo.git
        match = re.search(r"github\.com[:/]([^/]+)/([^/\.]+)", identity.repository_url)
        if not match:
            return ConnectorResult(
                success=False,
                error="Could not parse GitHub URL",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        owner, repo = match.groups()
        return self._fetch_repo_info(owner, repo)

    def _fetch_repo_info(self, owner: str, repo: str) -> ConnectorResult:
        token = self.ctx.config.get("github_token")
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        url = f"https://api.github.com/repos/{owner}/{repo}"
        status, data = self._http_get(url, headers)

        if status == 404:
            return ConnectorResult(
                success=False,
                error="Repository not found",
                status=AvailabilityStatus.UNAVAILABLE,
                source=self.source_id,
            )
        if status != 200:
            return ConnectorResult(
                success=False,
                error=f"HTTP {status}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        try:
            repo_data = json.loads(data)
            return ConnectorResult(
                success=True,
                data={
                    "name": repo_data.get("name"),
                    "full_name": repo_data.get("full_name"),
                    "description": repo_data.get("description"),
                    "owner": repo_data.get("owner", {}).get("login"),
                    "stars": repo_data.get("stargazers_count"),
                    "forks": repo_data.get("forks_count"),
                    "watchers": repo_data.get("watchers_count"),
                    "open_issues": repo_data.get("open_issues_count"),
                    "license": repo_data.get("license", {}).get("spdx_id") if repo_data.get("license") else None,
                    "language": repo_data.get("language"),
                    "languages_url": repo_data.get("languages_url"),
                    "default_branch": repo_data.get("default_branch"),
                    "archived": repo_data.get("archived"),
                    "disabled": repo_data.get("disabled"),
                    "created_at": repo_data.get("created_at"),
                    "updated_at": repo_data.get("updated_at"),
                    "pushed_at": repo_data.get("pushed_at"),
                    "homepage": repo_data.get("homepage"),
                    "topics": repo_data.get("topics", []),
                    "visibility": repo_data.get("visibility"),
                },
                source=self.source_id,
            )
        except json.JSONDecodeError as e:
            return ConnectorResult(
                success=False,
                error=f"Invalid JSON: {e}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

    def fetch_vulnerabilities(self, identity: PackageIdentity) -> ConnectorResult:
        """Fetch GitHub security advisories for a repository."""
        if not identity.repository_url or "github.com" not in identity.repository_url:
            return ConnectorResult(
                success=False,
                error="Not a GitHub repository",
                status=AvailabilityStatus.UNSUPPORTED,
                source=self.source_id,
            )

        match = re.search(r"github\.com[:/]([^/]+)/([^/\.]+)", identity.repository_url)
        if not match:
            return ConnectorResult(
                success=False,
                error="Could not parse GitHub URL",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        owner, repo = match.groups()
        token = self.ctx.config.get("github_token")
        headers = {"Accept": "application/vnd.github+json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"

        url = f"https://api.github.com/repos/{owner}/{repo}/security-advisories"
        status, data = self._http_get(url, headers)

        if status == 404:
            return ConnectorResult(
                success=True,
                data={"vulnerabilities": []},
                source=self.source_id,
            )
        if status != 200:
            return ConnectorResult(
                success=False,
                error=f"HTTP {status}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

        try:
            advisories = json.loads(data)
            vulns = []
            for adv in advisories:
                vulns.append(Vulnerability(
                    vulnerability_id=adv.get("ghsa_id", ""),
                    severity=self._parse_github_severity(adv.get("severity")),
                    affected_versions=[],  # Would need detailed parsing
                    patched_versions=[],
                    advisory_url=adv.get("html_url", ""),
                    source=self.source_id,
                    detected_at=datetime.now(),
                    description=adv.get("summary", ""),
                ))
            return ConnectorResult(
                success=True,
                data={"vulnerabilities": vulns},
                source=self.source_id,
            )
        except json.JSONDecodeError as e:
            return ConnectorResult(
                success=False,
                error=f"Invalid JSON: {e}",
                status=AvailabilityStatus.UNKNOWN,
                source=self.source_id,
            )

    def fetch_versions(self, identity: PackageIdentity) -> ConnectorResult:
        return ConnectorResult(
            success=False,
            error="GitHub does not provide package version information",
            status=AvailabilityStatus.UNSUPPORTED,
            source=self.source_id,
        )

    def _parse_github_severity(self, severity: str) -> Severity:
        severity = (severity or "").upper()
        if severity == "CRITICAL":
            return Severity.CRITICAL
        elif severity == "HIGH":
            return Severity.HIGH
        elif severity == "MODERATE":
            return Severity.MEDIUM
        elif severity == "LOW":
            return Severity.LOW
        return Severity.UNKNOWN


# --- Connector Registry ---

class ConnectorRegistry:
    """Registry of all available connectors."""

    def __init__(self, ctx: AppContext):
        self.ctx = ctx
        self._connectors: dict[str, BaseConnector] = {}
        self._register_defaults()

    def _register_defaults(self) -> None:
        self.register(PyPIConnector(self.ctx))
        self.register(NpmConnector(self.ctx))
        self.register(OSVConnector(self.ctx))
        self.register(GitHubConnector(self.ctx))

    def register(self, connector: BaseConnector) -> None:
        self._connectors[connector.source_id] = connector

    def get(self, source_id: str) -> BaseConnector | None:
        return self._connectors.get(source_id)

    def get_for_ecosystem(self, ecosystem: Ecosystem) -> list[BaseConnector]:
        return [c for c in self._connectors.values() if ecosystem in c.supported_ecosystems]

    def get_for_package(self, identity: PackageIdentity) -> list[BaseConnector]:
        return [c for c in self._connectors.values() if identity.ecosystem in c.supported_ecosystems]

    def health_check_all(self) -> dict[str, ConnectorResult]:
        return {sid: c.health_check() for sid, c in self._connectors.items()}
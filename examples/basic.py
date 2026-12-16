"""Smallest working example: scan a project and check for updates."""

from pkg_inspect.core import AppContext
from pkg_inspect.scanners import ManifestScanner
from pkg_inspect.connectors import ConnectorRegistry
from pkg_inspect.models import Ecosystem, PackageIdentity
from pathlib import Path

# Initialize context (uses default data/config dirs)
ctx = AppContext()

# 1. Scan a project for dependencies
project_path = Path(".")  # current directory
scanner = ManifestScanner(project_path)
scan_results = scanner.scan()

print(f"Found dependencies in {len(scan_results)} ecosystems:")
for eco, deps in scan_results.items():
    print(f"  {eco.value}: {len(deps)} packages")

# 2. Check a specific package for latest version & vulnerabilities
registry = ConnectorRegistry(ctx)
identity = PackageIdentity(ecosystem=Ecosystem.PYTHON, package_name="requests")

for connector in registry.get_for_package(identity):
    # Get latest version
    version_result = connector.fetch_versions(identity)
    if version_result.success and version_result.data:
        print(f"\n{identity.package_name} latest: {version_result.data.get('latest')}")

    # Get vulnerabilities
    vuln_result = connector.fetch_vulnerabilities(identity)
    if vuln_result.success and vuln_result.data and vuln_result.data.get("vulnerabilities"):
        print(f"Vulnerabilities found: {len(vuln_result.data['vulnerabilities'])}")
        for v in vuln_result.data["vulnerabilities"][:3]:
            print(f"  - {v.vulnerability_id} ({v.severity.value})")
        break
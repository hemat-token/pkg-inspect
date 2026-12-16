"""Security and integrity verification for pkg-inspect."""

from __future__ import annotations

import hashlib
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass
class IntegrityResult:
    """Result of integrity verification."""

    verified: bool
    algorithm: str
    expected: str
    actual: str
    details: str = ""


class IntegrityVerifier:
    """Verify package integrity using checksums and signatures."""

    @staticmethod
    def verify_file(file_path: Path, expected_hash: str, algorithm: str = "sha256") -> IntegrityResult:
        """Verify a file's checksum."""
        if not file_path.exists():
            return IntegrityResult(
                verified=False,
                algorithm=algorithm,
                expected=expected_hash,
                actual="",
                details="File not found",
            )

        hash_func = hashlib.new(algorithm)
        with file_path.open("rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                hash_func.update(chunk)
        actual = hash_func.hexdigest()

        return IntegrityResult(
            verified=actual.lower() == expected_hash.lower(),
            algorithm=algorithm,
            expected=expected_hash,
            actual=actual,
            details="Match" if actual.lower() == expected_hash.lower() else "Mismatch",
        )

    @staticmethod
    def verify_directory(dir_path: Path, manifest: dict[str, str], algorithm: str = "sha256") -> dict[str, IntegrityResult]:
        """Verify all files in a directory against a manifest."""
        results = {}
        for rel_path, expected_hash in manifest.items():
            file_path = dir_path / rel_path
            results[rel_path] = IntegrityVerifier.verify_file(file_path, expected_hash, algorithm)
        return results

    @staticmethod
    def generate_manifest(dir_path: Path, algorithm: str = "sha256") -> dict[str, str]:
        """Generate a manifest of all files in a directory."""
        manifest = {}
        for file_path in dir_path.rglob("*"):
            if file_path.is_file():
                rel_path = file_path.relative_to(dir_path)
                hash_func = hashlib.new(algorithm)
                with file_path.open("rb") as f:
                    for chunk in iter(lambda: f.read(8192), b""):
                        hash_func.update(chunk)
                manifest[str(rel_path)] = hash_func.hexdigest()
        return manifest


class SigstoreVerifier:
    """Verify sigstore signatures (cosign)."""

    @staticmethod
    def verify_cosign(image: str, public_key: str | None = None, certificate: str | None = None) -> bool:
        """Verify a container image signature using cosign."""
        try:
            cmd = ["cosign", "verify", image]
            if public_key:
                cmd.extend(["--key", public_key])
            if certificate:
                cmd.extend(["--certificate", certificate])
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return result.returncode == 0
        except Exception:
            return False

    @staticmethod
    def verify_blob(blob_path: Path, signature_path: Path, public_key_path: Path) -> bool:
        """Verify a blob signature using cosign."""
        try:
            cmd = [
                "cosign", "verify-blob",
                "--signature", str(signature_path),
                "--key", str(public_key_path),
                str(blob_path),
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            return result.returncode == 0
        except Exception:
            return False


class SBOMGenerator:
    """Generate Software Bill of Materials."""

    @staticmethod
    def generate_cyclonedx(project_path: Path, dependencies: list[dict]) -> dict[str, Any]:
        """Generate CycloneDX SBOM."""
        import uuid
        from datetime import datetime

        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "tools": [{
                    "vendor": "pkg-inspect",
                    "name": "pkg-inspect",
                    "version": "0.1.0",
                }],
            },
            "components": [],
        }

        for dep in dependencies:
            component = {
                "type": "library",
                "name": dep.get("name", "unknown"),
                "version": dep.get("version") or dep.get("version_constraint", "unknown"),
                "description": f"Ecosystem: {dep.get('ecosystem', 'unknown')}",
                "licenses": [],
                "purl": SBOMGenerator._make_purl(dep),
            }
            bom["components"].append(component)

        return bom

    @staticmethod
    def _make_purl(dep: dict) -> str:
        """Create a package URL (purl) for a dependency."""
        ecosystem = dep.get("ecosystem", "").lower()
        name = dep.get("name", "unknown")
        version = dep.get("version") or dep.get("version_constraint", "unknown")

        type_map = {
            "python": "pypi",
            "javascript": "npm",
            "typescript": "npm",
            "php": "packagist",
            "java": "maven",
            "kotlin": "maven",
            "dotnet": "nuget",
            "rust": "cargo",
            "go": "golang",
            "ruby": "gem",
            "dart": "pub",
            "swift": "swift",
        }

        purl_type = type_map.get(ecosystem, "generic")
        return f"pkg:{purl_type}/{name}@{version}"

    @staticmethod
    def generate_spdx(project_path: Path, dependencies: list[dict]) -> dict[str, Any]:
        """Generate SPDX SBOM (basic)."""
        import uuid
        from datetime import datetime

        spdx = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": f"pkg-inspect-{project_path.name}",
            "documentNamespace": f"https://pkg-inspect.example.org/{uuid.uuid4()}",
            "creationInfo": {
                "created": datetime.utcnow().isoformat() + "Z",
                "creators": ["Tool: pkg-inspect-0.1.0"],
            },
            "packages": [],
        }

        for dep in dependencies:
            pkg = {
                "SPDXID": f"SPDXRef-{dep.get('name', 'unknown').replace('-', '').replace('.', '')}",
                "name": dep.get("name", "unknown"),
                "versionInfo": dep.get("version") or dep.get("version_constraint", "unknown"),
                "downloadLocation": "NOASSERTION",
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
            spdx["packages"].append(pkg)

        return spdx
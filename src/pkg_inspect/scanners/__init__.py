"""Project scanners for detecting ecosystems and extracting dependencies."""

from __future__ import annotations

import json
import re
import subprocess
import tomllib
from pathlib import Path
from typing import Any

from ..models import Ecosystem, DependencyType, Project


class ScannerError(Exception):
    """Scanner-related errors."""

    pass


class ManifestScanner:
    """Scans a project directory for manifest files and extracts dependencies."""

    # Manifest patterns per ecosystem
    MANIFEST_PATTERNS = {
        Ecosystem.PYTHON: [
            "requirements.txt",
            "requirements-*.txt",
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "poetry.lock",
            "uv.lock",
            "Pipfile",
            "Pipfile.lock",
        ],
        Ecosystem.JAVASCRIPT: [
            "package.json",
            "package-lock.json",
            "npm-shrinkwrap.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        ],
        Ecosystem.TYPESCRIPT: [
            "package.json",
            "package-lock.json",
            "yarn.lock",
            "pnpm-lock.yaml",
        ],
        Ecosystem.PHP: [
            "composer.json",
            "composer.lock",
        ],
        Ecosystem.JAVA: [
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "gradle/libs.versions.toml",
            "gradle.lockfile",
        ],
        Ecosystem.KOTLIN: [
            "build.gradle.kts",
            "build.gradle",
            "gradle/libs.versions.toml",
            "gradle.lockfile",
        ],
        Ecosystem.DOTNET: [
            "*.csproj",
            "*.fsproj",
            "packages.config",
            "packages.lock.json",
        ],
        Ecosystem.RUST: [
            "Cargo.toml",
            "Cargo.lock",
        ],
        Ecosystem.GO: [
            "go.mod",
            "go.sum",
        ],
        Ecosystem.RUBY: [
            "Gemfile",
            "Gemfile.lock",
            "*.gemspec",
        ],
        Ecosystem.DART: [
            "pubspec.yaml",
            "pubspec.lock",
        ],
        Ecosystem.SWIFT: [
            "Package.swift",
            "Package.resolved",
        ],
    }

    def __init__(self, project_path: Path):
        self.project_path = project_path.resolve()

    def detect_ecosystems(self) -> list[Ecosystem]:
        """Detect ecosystems present in the project."""
        detected = []
        for ecosystem, patterns in self.MANIFEST_PATTERNS.items():
            if self._has_manifest(patterns):
                detected.append(ecosystem)
        return detected

    def _has_manifest(self, patterns: list[str]) -> bool:
        for pattern in patterns:
            if "*" in pattern:
                if list(self.project_path.glob(pattern)):
                    return True
            else:
                if (self.project_path / pattern).exists():
                    return True
        return False

    def scan(self) -> dict[Ecosystem, list[dict]]:
        """Scan all detected ecosystems and extract dependencies."""
        results = {}
        for ecosystem in self.detect_ecosystems():
            try:
                deps = self._scan_ecosystem(ecosystem)
                if deps:
                    results[ecosystem] = deps
            except Exception as e:
                # Log but continue with other ecosystems
                print(f"Warning: Failed to scan {ecosystem.value}: {e}")
        return results

    def _scan_ecosystem(self, ecosystem: Ecosystem) -> list[dict]:
        """Scan a specific ecosystem."""
        scanner_method = getattr(self, f"_scan_{ecosystem.value}", None)
        if scanner_method:
            return scanner_method()
        return []

    # --- Python scanners ---

    def _scan_python(self) -> list[dict]:
        """Scan Python dependencies from all manifest formats."""
        deps = []

        # requirements.txt
        for req_file in self.project_path.glob("requirements*.txt"):
            deps.extend(self._parse_requirements(req_file))

        # pyproject.toml
        pyproject = self.project_path / "pyproject.toml"
        if pyproject.exists():
            deps.extend(self._parse_pyproject_toml(pyproject))

        # setup.py / setup.cfg
        setup_py = self.project_path / "setup.py"
        if setup_py.exists():
            deps.extend(self._parse_setup_py(setup_py))

        setup_cfg = self.project_path / "setup.cfg"
        if setup_cfg.exists():
            deps.extend(self._parse_setup_cfg(setup_cfg))

        # poetry.lock
        poetry_lock = self.project_path / "poetry.lock"
        if poetry_lock.exists():
            deps.extend(self._parse_poetry_lock(poetry_lock))

        # uv.lock
        uv_lock = self.project_path / "uv.lock"
        if uv_lock.exists():
            deps.extend(self._parse_uv_lock(uv_lock))

        # Pipfile / Pipfile.lock
        pipfile = self.project_path / "Pipfile"
        if pipfile.exists():
            deps.extend(self._parse_pipfile(pipfile))

        pipfile_lock = self.project_path / "Pipfile.lock"
        if pipfile_lock.exists():
            deps.extend(self._parse_pipfile_lock(pipfile_lock))

        return deps

    def _parse_requirements(self, path: Path) -> list[dict]:
        """Parse requirements.txt format."""
        deps = []
        with path.open() as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                # Handle: package==1.0.0, package>=1.0, package[extra]==1.0
                match = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]+\])?\s*([=<>!~]+.*)?$", line)
                if match:
                    name = match.group(1)
                    extras = match.group(2) or ""
                    version = match.group(3) or ""
                    deps.append({
                        "name": name + extras,
                        "version_constraint": version,
                        "type": DependencyType.DIRECT.value,
                        "source_file": str(path.relative_to(self.project_path)),
                        "ecosystem": Ecosystem.PYTHON.value,
                    })
        return deps

    def _parse_pyproject_toml(self, path: Path) -> list[dict]:
        """Parse pyproject.toml for dependencies."""
        deps = []
        try:
            with path.open("rb") as f:
                data = tomllib.load(f)

            # PEP 621 dependencies
            project = data.get("project", {})
            for dep in project.get("dependencies", []):
                deps.append({
                    "name": dep.split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip(),
                    "version_constraint": dep,
                    "type": DependencyType.DIRECT.value,
                    "source_file": "pyproject.toml",
                    "ecosystem": Ecosystem.PYTHON.value,
                })

            # Optional dependencies
            for extra_name, extra_deps in project.get("optional-dependencies", {}).items():
                for dep in extra_deps:
                    deps.append({
                        "name": dep.split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip(),
                        "version_constraint": dep,
                        "type": DependencyType.OPTIONAL.value,
                        "source_file": f"pyproject.toml (extra: {extra_name})",
                        "ecosystem": Ecosystem.PYTHON.value,
                    })

            # Poetry dependencies
            tool_poetry = data.get("tool", {}).get("poetry", {})
            for dep_name, dep_spec in tool_poetry.get("dependencies", {}).items():
                if dep_name != "python":
                    deps.append({
                        "name": dep_name,
                        "version_constraint": str(dep_spec) if not isinstance(dep_spec, str) else dep_spec,
                        "type": DependencyType.DIRECT.value,
                        "source_file": "pyproject.toml (poetry)",
                        "ecosystem": Ecosystem.PYTHON.value,
                    })

            for dep_name, dep_spec in tool_poetry.get("group", {}).get("dev", {}).get("dependencies", {}).items():
                deps.append({
                    "name": dep_name,
                    "version_constraint": str(dep_spec) if not isinstance(dep_spec, str) else dep_spec,
                    "type": DependencyType.DEVELOPMENT.value,
                    "source_file": "pyproject.toml (poetry dev)",
                    "ecosystem": Ecosystem.PYTHON.value,
                })

        except Exception:
            pass
        return deps

    def _parse_setup_py(self, path: Path) -> list[dict]:
        """Parse setup.py (best effort)."""
        deps = []
        try:
            content = path.read_text()
            # Look for install_requires
            match = re.search(r"install_requires\s*=\s*\[([^\]]+)\]", content, re.DOTALL)
            if match:
                for dep in match.group(1).split(","):
                    dep = dep.strip().strip("\"'")
                    if dep:
                        deps.append({
                            "name": dep.split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip(),
                            "version_constraint": dep,
                            "type": DependencyType.DIRECT.value,
                            "source_file": "setup.py",
                            "ecosystem": Ecosystem.PYTHON.value,
                        })
        except Exception:
            pass
        return deps

    def _parse_setup_cfg(self, path: Path) -> list[dict]:
        """Parse setup.cfg."""
        deps = []
        try:
            content = path.read_text()
            # Find [options] install_requires
            in_options = False
            for line in content.splitlines():
                if line.strip() == "[options]":
                    in_options = True
                    continue
                if line.strip().startswith("[") and in_options:
                    in_options = False
                if in_options and line.strip().startswith("install_requires"):
                    deps_part = line.split("=", 1)[1].strip()
                    # Could be multi-line
                    for dep in deps_part.split(","):
                        dep = dep.strip().strip("\"'")
                        if dep:
                            deps.append({
                                "name": dep.split("[")[0].split("=")[0].split(">")[0].split("<")[0].strip(),
                                "version_constraint": dep,
                                "type": DependencyType.DIRECT.value,
                                "source_file": "setup.cfg",
                                "ecosystem": Ecosystem.PYTHON.value,
                            })
        except Exception:
            pass
        return deps

    def _parse_poetry_lock(self, path: Path) -> list[dict]:
        """Parse poetry.lock for exact versions."""
        deps = []
        try:
            with path.open("rb") as f:
                data = tomllib.load(f)
            for pkg in data.get("package", []):
                deps.append({
                    "name": pkg["name"],
                    "version": pkg["version"],
                    "version_constraint": f"=={pkg['version']}",
                    "type": DependencyType.DIRECT.value,
                    "source_file": "poetry.lock",
                    "ecosystem": Ecosystem.PYTHON.value,
                    "locked": True,
                })
        except Exception:
            pass
        return deps

    def _parse_uv_lock(self, path: Path) -> list[dict]:
        """Parse uv.lock for exact versions."""
        deps = []
        try:
            with path.open("rb") as f:
                data = tomllib.load(f)
            for pkg in data.get("package", []):
                deps.append({
                    "name": pkg["name"],
                    "version": pkg["version"],
                    "version_constraint": f"=={pkg['version']}",
                    "type": DependencyType.DIRECT.value,
                    "source_file": "uv.lock",
                    "ecosystem": Ecosystem.PYTHON.value,
                    "locked": True,
                })
        except Exception:
            pass
        return deps

    def _parse_pipfile(self, path: Path) -> list[dict]:
        """Parse Pipfile."""
        deps = []
        try:
            with path.open("rb") as f:
                data = tomllib.load(f)
            for section in ["packages", "dev-packages"]:
                for name, spec in data.get(section, {}).items():
                    deps.append({
                        "name": name,
                        "version_constraint": str(spec) if spec != "*" else "",
                        "type": DependencyType.DEVELOPMENT.value if section == "dev-packages" else DependencyType.DIRECT.value,
                        "source_file": "Pipfile",
                        "ecosystem": Ecosystem.PYTHON.value,
                    })
        except Exception:
            pass
        return deps

    def _parse_pipfile_lock(self, path: Path) -> list[dict]:
        """Parse Pipfile.lock for exact versions."""
        deps = []
        try:
            with path.open() as f:
                data = json.load(f)
            for section in ["default", "develop"]:
                for name, info in data.get(section, {}).items():
                    deps.append({
                        "name": name,
                        "version": info.get("version", "").lstrip("=="),
                        "version_constraint": info.get("version", ""),
                        "type": DependencyType.DEVELOPMENT.value if section == "develop" else DependencyType.DIRECT.value,
                        "source_file": "Pipfile.lock",
                        "ecosystem": Ecosystem.PYTHON.value,
                        "locked": True,
                    })
        except Exception:
            pass
        return deps

    # --- JavaScript/TypeScript scanners ---

    def _scan_javascript(self) -> list[dict]:
        return self._scan_npm()

    def _scan_typescript(self) -> list[dict]:
        return self._scan_npm()

    def _scan_npm(self) -> list[dict]:
        """Scan npm/yarn/pnpm dependencies."""
        deps = []

        # package.json
        pkg_json = self.project_path / "package.json"
        if pkg_json.exists():
            try:
                with pkg_json.open() as f:
                    data = json.load(f)

                for dep_name, version in data.get("dependencies", {}).items():
                    deps.append({
                        "name": dep_name,
                        "version_constraint": version,
                        "type": DependencyType.DIRECT.value,
                        "source_file": "package.json",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                    })

                for dep_name, version in data.get("devDependencies", {}).items():
                    deps.append({
                        "name": dep_name,
                        "version_constraint": version,
                        "type": DependencyType.DEVELOPMENT.value,
                        "source_file": "package.json",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                    })

                for dep_name, version in data.get("peerDependencies", {}).items():
                    deps.append({
                        "name": dep_name,
                        "version_constraint": version,
                        "type": DependencyType.PEER.value,
                        "source_file": "package.json",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                    })

                for dep_name, version in data.get("optionalDependencies", {}).items():
                    deps.append({
                        "name": dep_name,
                        "version_constraint": version,
                        "type": DependencyType.OPTIONAL.value,
                        "source_file": "package.json",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                    })
            except Exception:
                pass

        # package-lock.json (v2+)
        pkg_lock = self.project_path / "package-lock.json"
        if pkg_lock.exists():
            deps.extend(self._parse_package_lock(pkg_lock))

        # yarn.lock
        yarn_lock = self.project_path / "yarn.lock"
        if yarn_lock.exists():
            deps.extend(self._parse_yarn_lock(yarn_lock))

        # pnpm-lock.yaml
        pnpm_lock = self.project_path / "pnpm-lock.yaml"
        if pnpm_lock.exists():
            deps.extend(self._parse_pnpm_lock(pnpm_lock))

        return deps

    def _parse_package_lock(self, path: Path) -> list[dict]:
        """Parse package-lock.json for exact versions."""
        deps = []
        try:
            with path.open() as f:
                data = json.load(f)

            def extract_deps(obj: dict, dep_type: str = DependencyType.DIRECT.value):
                for name, info in obj.get("dependencies", {}).items():
                    version = info.get("version", "")
                    deps.append({
                        "name": name,
                        "version": version,
                        "version_constraint": version,
                        "type": dep_type,
                        "source_file": "package-lock.json",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                        "locked": True,
                    })
                    if "dependencies" in info:
                        extract_deps(info, DependencyType.TRANSITIVE.value)

            if "packages" in data:  # v2+
                for name, info in data["packages"].items():
                    if name == "":
                        continue
                    # name format: "node_modules/pkg" or "node_modules/@scope/pkg"
                    pkg_name = name.replace("node_modules/", "")
                    deps.append({
                        "name": pkg_name,
                        "version": info.get("version", ""),
                        "version_constraint": info.get("version", ""),
                        "type": DependencyType.TRANSITIVE.value if "dev" in info.get("dev", False) else DependencyType.DIRECT.value,
                        "source_file": "package-lock.json",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                        "locked": True,
                    })
            else:  # v1
                extract_deps(data)
        except Exception:
            pass
        return deps

    def _parse_yarn_lock(self, path: Path) -> list[dict]:
        """Parse yarn.lock (basic)."""
        deps = []
        try:
            content = path.read_text()
            # yarn.lock v1 format
            for match in re.finditer(r'^"([^"]+)"\s*:', content, re.MULTILINE):
                pkg_name = match.group(1)
                # Find version for this package
                version_match = re.search(
                    rf'^"{re.escape(pkg_name)}"[^:]*:\s*\n\s*version\s+"([^"]+)"',
                    content[match.end():match.end()+500],
                    re.MULTILINE
                )
                if version_match:
                    deps.append({
                        "name": pkg_name.split("@")[0] if "@" in pkg_name.split("@")[-1] else pkg_name,
                        "version": version_match.group(1),
                        "version_constraint": version_match.group(1),
                        "type": DependencyType.TRANSITIVE.value,
                        "source_file": "yarn.lock",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                        "locked": True,
                    })
        except Exception:
            pass
        return deps

    def _parse_pnpm_lock(self, path: Path) -> list[dict]:
        """Parse pnpm-lock.yaml (basic)."""
        deps = []
        try:
            import yaml
            with path.open() as f:
                data = yaml.safe_load(f)
            for importer in data.get("importers", {}).values():
                for dep_name, dep_info in importer.get("dependencies", {}).items():
                    deps.append({
                        "name": dep_name,
                        "version": dep_info.get("version", ""),
                        "version_constraint": dep_info.get("version", ""),
                        "type": DependencyType.DIRECT.value,
                        "source_file": "pnpm-lock.yaml",
                        "ecosystem": Ecosystem.JAVASCRIPT.value,
                        "locked": True,
                    })
        except Exception:
            pass
        return deps

    # --- PHP scanner ---

    def _scan_php(self) -> list[dict]:
        """Scan PHP/Composer dependencies."""
        deps = []

        composer_json = self.project_path / "composer.json"
        if composer_json.exists():
            try:
                with composer_json.open() as f:
                    data = json.load(f)

                for dep_name, version in data.get("require", {}).items():
                    deps.append({
                        "name": dep_name,
                        "version_constraint": version,
                        "type": DependencyType.DIRECT.value,
                        "source_file": "composer.json",
                        "ecosystem": Ecosystem.PHP.value,
                    })

                for dep_name, version in data.get("require-dev", {}).items():
                    deps.append({
                        "name": dep_name,
                        "version_constraint": version,
                        "type": DependencyType.DEVELOPMENT.value,
                        "source_file": "composer.json",
                        "ecosystem": Ecosystem.PHP.value,
                    })
            except Exception:
                pass

        composer_lock = self.project_path / "composer.lock"
        if composer_lock.exists():
            try:
                with composer_lock.open() as f:
                    data = json.load(f)
                for pkg in data.get("packages", []):
                    deps.append({
                        "name": pkg["name"],
                        "version": pkg["version"],
                        "version_constraint": pkg["version"],
                        "type": DependencyType.DIRECT.value,
                        "source_file": "composer.lock",
                        "ecosystem": Ecosystem.PHP.value,
                        "locked": True,
                    })
            except Exception:
                pass

        return deps

    # --- Rust scanner ---

    def _scan_rust(self) -> list[dict]:
        """Scan Rust/Cargo dependencies."""
        deps = []

        cargo_toml = self.project_path / "Cargo.toml"
        if cargo_toml.exists():
            try:
                with cargo_toml.open("rb") as f:
                    data = tomllib.load(f)

                for section in ["dependencies", "dev-dependencies", "build-dependencies"]:
                    for name, spec in data.get(section, {}).items():
                        if isinstance(spec, str):
                            version = spec
                        elif isinstance(spec, dict):
                            version = spec.get("version", "")
                        else:
                            version = ""
                        deps.append({
                            "name": name,
                            "version_constraint": version,
                            "type": DependencyType.DEVELOPMENT.value if "dev" in section else DependencyType.DIRECT.value,
                            "source_file": "Cargo.toml",
                            "ecosystem": Ecosystem.RUST.value,
                        })
            except Exception:
                pass

        cargo_lock = self.project_path / "Cargo.lock"
        if cargo_lock.exists():
            try:
                with cargo_lock.open("rb") as f:
                    data = tomllib.load(f)
                for pkg in data.get("package", []):
                    deps.append({
                        "name": pkg["name"],
                        "version": pkg["version"],
                        "version_constraint": pkg["version"],
                        "type": DependencyType.TRANSITIVE.value,
                        "source_file": "Cargo.lock",
                        "ecosystem": Ecosystem.RUST.value,
                        "locked": True,
                    })
            except Exception:
                pass

        return deps

    # --- Go scanner ---

    def _scan_go(self) -> list[dict]:
        """Scan Go modules."""
        deps = []

        go_mod = self.project_path / "go.mod"
        if go_mod.exists():
            try:
                content = go_mod.read_text()
                in_require = False
                for line in content.splitlines():
                    line = line.strip()
                    if line == "require (":
                        in_require = True
                        continue
                    if in_require and line == ")":
                        in_require = False
                        continue
                    if in_require and line:
                        parts = line.split()
                        if len(parts) >= 2:
                            deps.append({
                                "name": parts[0],
                                "version": parts[1],
                                "version_constraint": parts[1],
                                "type": DependencyType.DIRECT.value,
                                "source_file": "go.mod",
                                "ecosystem": Ecosystem.GO.value,
                            })
                    elif not in_require and line.startswith("require "):
                        parts = line.split()
                        if len(parts) >= 3:
                            deps.append({
                                "name": parts[1],
                                "version": parts[2],
                                "version_constraint": parts[2],
                                "type": DependencyType.DIRECT.value,
                                "source_file": "go.mod",
                                "ecosystem": Ecosystem.GO.value,
                            })
            except Exception:
                pass

        # go.sum for exact versions (transitive)
        go_sum = self.project_path / "go.sum"
        if go_sum.exists():
            try:
                for line in go_sum.read_text().splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        deps.append({
                            "name": parts[0],
                            "version": parts[1],
                            "version_constraint": parts[1],
                            "type": DependencyType.TRANSITIVE.value,
                            "source_file": "go.sum",
                            "ecosystem": Ecosystem.GO.value,
                            "locked": True,
                        })
            except Exception:
                pass

        return deps

    # --- Ruby scanner ---

    def _scan_ruby(self) -> list[dict]:
        """Scan Ruby gems."""
        deps = []

        gemfile = self.project_path / "Gemfile"
        if gemfile.exists():
            try:
                content = gemfile.read_text()
                for line in content.splitlines():
                    line = line.strip()
                    if line.startswith("gem "):
                        # gem 'name', 'version'
                        match = re.match(r"gem\s+['\"]([^'\"]+)['\"](?:,\s*['\"]([^'\"]+)['\"])?", line)
                        if match:
                            deps.append({
                                "name": match.group(1),
                                "version_constraint": match.group(2) or "",
                                "type": DependencyType.DIRECT.value,
                                "source_file": "Gemfile",
                                "ecosystem": Ecosystem.RUBY.value,
                            })
            except Exception:
                pass

        gemfile_lock = self.project_path / "Gemfile.lock"
        if gemfile_lock.exists():
            try:
                content = gemfile_lock.read_text()
                in_specs = False
                for line in content.splitlines():
                    if line.strip() == "specs:":
                        in_specs = True
                        continue
                    if in_specs and line.strip() and not line.startswith(" "):
                        in_specs = False
                    if in_specs and line.strip().startswith("- "):
                        # - name (version)
                        match = re.match(r"-\s+([^\(]+)\s+\(([^\)]+)\)", line.strip())
                        if match:
                            deps.append({
                                "name": match.group(1).strip(),
                                "version": match.group(2),
                                "version_constraint": match.group(2),
                                "type": DependencyType.TRANSITIVE.value,
                                "source_file": "Gemfile.lock",
                                "ecosystem": Ecosystem.RUBY.value,
                                "locked": True,
                            })
            except Exception:
                pass

        return deps

    # --- Dart scanner ---

    def _scan_dart(self) -> list[dict]:
        """Scan Dart/Flutter dependencies."""
        deps = []

        pubspec_yaml = self.project_path / "pubspec.yaml"
        if pubspec_yaml.exists():
            try:
                import yaml
                with pubspec_yaml.open() as f:
                    data = yaml.safe_load(f)

                for section in ["dependencies", "dev_dependencies"]:
                    for name, spec in data.get(section, {}).items():
                        if name == "flutter" or name == "sdk":
                            continue
                        deps.append({
                            "name": name,
                            "version_constraint": str(spec) if spec else "",
                            "type": DependencyType.DEVELOPMENT.value if section == "dev_dependencies" else DependencyType.DIRECT.value,
                            "source_file": "pubspec.yaml",
                            "ecosystem": Ecosystem.DART.value,
                        })
            except Exception:
                pass

        pubspec_lock = self.project_path / "pubspec.lock"
        if pubspec_lock.exists():
            try:
                import yaml
                with pubspec_lock.open() as f:
                    data = yaml.safe_load(f)
                for pkg in data.get("packages", {}).values():
                    deps.append({
                        "name": pkg.get("name", ""),
                        "version": pkg.get("version", ""),
                        "version_constraint": pkg.get("version", ""),
                        "type": DependencyType.TRANSITIVE.value,
                        "source_file": "pubspec.lock",
                        "ecosystem": Ecosystem.DART.value,
                        "locked": True,
                    })
            except Exception:
                pass

        return deps

    # --- Swift scanner ---

    def _scan_swift(self) -> list[dict]:
        """Scan Swift packages."""
        deps = []

        package_swift = self.project_path / "Package.swift"
        if package_swift.exists():
            try:
                content = package_swift.read_text()
                # Basic parsing of .package(url: ..., from: ...)
                for match in re.finditer(r'\.package\s*\(\s*url:\s*"([^"]+)"[^)]*\)', content):
                    url = match.group(1)
                    name = url.split("/")[-1].replace(".git", "")
                    deps.append({
                        "name": name,
                        "version_constraint": "",
                        "type": DependencyType.DIRECT.value,
                        "source_file": "Package.swift",
                        "ecosystem": Ecosystem.SWIFT.value,
                        "repository_url": url,
                    })
            except Exception:
                pass

        return deps

    # --- Java/Kotlin scanner (basic) ---

    def _scan_java(self) -> list[dict]:
        return self._scan_gradle_or_maven()

    def _scan_kotlin(self) -> list[dict]:
        return self._scan_gradle_or_maven()

    def _scan_gradle_or_maven(self) -> list[dict]:
        deps = []

        # Maven pom.xml
        pom_xml = self.project_path / "pom.xml"
        if pom_xml.exists():
            try:
                import xml.etree.ElementTree as ET
                tree = ET.parse(pom_xml)
                root = tree.getroot()
                ns = {"m": "http://maven.apache.org/POM/4.0.0"}
                for dep in root.findall(".//m:dependency", ns):
                    group_id = dep.find("m:groupId", ns)
                    artifact_id = dep.find("m:artifactId", ns)
                    version = dep.find("m:version", ns)
                    scope = dep.find("m:scope", ns)
                    if group_id is not None and artifact_id is not None:
                        name = f"{group_id.text}:{artifact_id.text}"
                        deps.append({
                            "name": name,
                            "version_constraint": version.text if version is not None else "",
                            "type": DependencyType.DEVELOPMENT.value if scope is not None and scope.text == "test" else DependencyType.DIRECT.value,
                            "source_file": "pom.xml",
                            "ecosystem": Ecosystem.JAVA.value,
                        })
            except Exception:
                pass

        # Gradle (basic)
        for gradle_file in ["build.gradle", "build.gradle.kts"]:
            gradle = self.project_path / gradle_file
            if gradle.exists():
                try:
                    content = gradle.read_text()
                    # Very basic: implementation "group:artifact:version"
                    for match in re.finditer(r'(implementation|api|compile|testImplementation|testCompile)\s+["\']([^:]+:[^:]+:[^"\']+)["\']', content):
                        dep_type = DependencyType.DEVELOPMENT.value if "test" in match.group(1) else DependencyType.DIRECT.value
                        coord = match.group(2)
                        deps.append({
                            "name": coord,
                            "version_constraint": coord.split(":")[-1],
                            "type": dep_type,
                            "source_file": gradle_file,
                            "ecosystem": Ecosystem.JAVA.value,
                        })
                except Exception:
                    pass

        return deps

    # --- .NET scanner (basic) ---

    def _scan_dotnet(self) -> list[dict]:
        deps = []

        for csproj in self.project_path.glob("*.csproj"):
            try:
                import xml.etree.ElementTree as ET
                tree = ET.parse(csproj)
                root = tree.getroot()
                for pkg in root.findall(".//PackageReference"):
                    name = pkg.get("Include")
                    version = pkg.get("Version")
                    if name:
                        deps.append({
                            "name": name,
                            "version_constraint": version or "",
                            "type": DependencyType.DIRECT.value,
                            "source_file": csproj.name,
                            "ecosystem": Ecosystem.DOTNET.value,
                        })
            except Exception:
                pass

        packages_lock = self.project_path / "packages.lock.json"
        if packages_lock.exists():
            try:
                with packages_lock.open() as f:
                    data = json.load(f)
                for pkg in data.get("libraries", {}).values():
                    deps.append({
                        "name": pkg.get("name", ""),
                        "version": pkg.get("version", ""),
                        "version_constraint": pkg.get("version", ""),
                        "type": DependencyType.TRANSITIVE.value,
                        "source_file": "packages.lock.json",
                        "ecosystem": Ecosystem.DOTNET.value,
                        "locked": True,
                    })
            except Exception:
                pass

        return deps


def scan_project(project: Project) -> dict[Ecosystem, list[dict]]:
    """Convenience function to scan a project."""
    scanner = ManifestScanner(Path(project.path))
    return scanner.scan()
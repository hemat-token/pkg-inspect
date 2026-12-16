"""Command-line interface for pkg-inspect."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from ..core import AppContext, Config
from ..models import Ecosystem, Project, AvailabilityStatus, PackageIdentity, DependencyType, Severity, HealthStatus
from ..storage import Storage
from ..scanners import ManifestScanner, scan_project
from ..connectors import ConnectorRegistry
from ..analyzers import VersionComparator, SecurityAnalyzer, HealthAnalyzer, ChangeDetector, UpdateType
from ..reporting import ReportGenerator


class CLI:
    """Main CLI handler."""

    def __init__(self, ctx: AppContext):
        self.ctx = ctx
        self.parser = self._create_parser()

    def _get_target_projects(self, args) -> list[Project]:
        """Get target projects based on args, supporting monitor mode."""
        projects = self.ctx.storage.load_projects()
        
        if args.all:
            return projects
        elif args.project_id:
            project = self.ctx.storage.get_project(args.project_id)
            if not project:
                self.ctx.logger.error(f"Project not found: {args.project_id}")
                return []
            return [project]
        else:
            # No explicit project_id provided
            # In monitor mode, use monitor_project_name if provided
            if self.ctx.monitor_root and self.ctx.monitor_project_name:
                project = self.ctx.storage.get_project(self.ctx.monitor_project_name)
                if project:
                    return [project]
                else:
                    self.ctx.logger.error(f"Project not found in monitor registry: {self.ctx.monitor_project_name}")
                    return []
            else:
                # Try to find project by current directory
                cwd = Path.cwd()
                project = self.ctx.storage.get_project_by_path(str(cwd))
                if not project:
                    self.ctx.logger.error("No project specified and current directory not registered. Use --all or specify project_id.")
                    return []
                return [project]

    def _create_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(
            prog="pkg-inspect",
            description="Universal Developer Ecosystem & Dependency Intelligence Monitor",
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        parser.add_argument(
            "--version", action="version", version="%(prog)s 0.1.0"
        )
        parser.add_argument(
            "-v", "--verbose", action="store_true", help="Verbose output"
        )
        parser.add_argument(
            "-q", "--quiet", action="store_true", help="Quiet mode (errors only)"
        )
        parser.add_argument(
            "--data-dir", type=Path, help="Custom data directory"
        )
        parser.add_argument(
            "--config-dir", type=Path, help="Custom config directory"
        )
        parser.add_argument(
            "--project-dir", type=Path, help="Project directory (for project-local mode)"
        )
        parser.add_argument(
            "--project-local", action="store_true", help="Store data in project folder (.pkg-inspect/)"
        )
        parser.add_argument(
            "--monitor-root", type=Path, help="Centralized monitoring root directory (e.g., doc/pantau/)"
        )
        parser.add_argument(
            "--monitor-project", help="Project name under monitor-root (default: project dir name)"
        )
        parser.add_argument(
            "--json", action="store_true", help="Output as JSON"
        )

        subparsers = parser.add_subparsers(dest="command", required=True)

        # Info commands
        subparsers.add_parser("info", help="Show system information")
        subparsers.add_parser("sources", help="List available data sources")

        # Project commands
        add_parser = subparsers.add_parser("add", help="Register a project")
        add_parser.add_argument("path", type=Path, help="Path to project directory")
        add_parser.add_argument("--name", help="Custom project name")
        add_parser.add_argument("--monitor-env-prefix", help="Custom prefix for .env variables (e.g., PROJECT1_)")

        subparsers.add_parser("projects", help="List registered projects")

        remove_parser = subparsers.add_parser("remove", help="Remove a project")
        remove_parser.add_argument("project_id", help="Project ID to remove")

        project_parser = subparsers.add_parser("project", help="Show project details")
        project_parser.add_argument("project_id", help="Project ID")

        # Scan commands
        scan_parser = subparsers.add_parser("scan", help="Scan project dependencies")
        scan_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")
        scan_parser.add_argument("--all", action="store_true", help="Scan all projects")
        scan_parser.add_argument("--ecosystem", choices=[e.value for e in Ecosystem], help="Filter by ecosystem")

        # Check commands
        check_parser = subparsers.add_parser("check", help="Check for updates and issues")
        check_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")
        check_parser.add_argument("--all", action="store_true", help="Check all projects")

        outdated_parser = subparsers.add_parser("outdated", help="Show outdated dependencies")
        outdated_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")

        security_parser = subparsers.add_parser("security", help="Show security vulnerabilities")
        security_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")

        health_parser = subparsers.add_parser("health", help="Show package health status")
        health_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")

        changes_parser = subparsers.add_parser("changes", help="Show detected changes")
        changes_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")

        # Package inspection
        pkg_parser = subparsers.add_parser("package", help="Inspect a specific package")
        pkg_parser.add_argument("package", help="Package name")
        pkg_parser.add_argument("--ecosystem", choices=[e.value for e in Ecosystem], help="Package ecosystem")
        pkg_parser.add_argument("--version", help="Specific version to inspect")

        # Reports
        report_parser = subparsers.add_parser("report", help="Generate report")
        report_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")
        report_parser.add_argument("--format", choices=["markdown", "json", "html"], default="markdown")
        report_parser.add_argument("--output", type=Path, help="Output file path")

        # History
        history_parser = subparsers.add_parser("history", help="Show scan history")
        history_parser.add_argument("project_id", nargs="?", help="Project ID (default: current)")
        history_parser.add_argument("--type", help="Filter by event type")
        history_parser.add_argument("--json", action="store_true", help="Output as JSON")

        # Cache
        cache_parser = subparsers.add_parser("cache", help="Cache management")
        cache_sub = cache_parser.add_subparsers(dest="cache_command", required=True)
        cache_sub.add_parser("info", help="Show cache statistics")
        cache_sub.add_parser("clear", help="Clear cache")

        # Config
        config_parser = subparsers.add_parser("config", help="Configuration management")
        config_sub = config_parser.add_subparsers(dest="config_command", required=True)
        config_sub.add_parser("show", help="Show current configuration")
        set_parser = config_sub.add_parser("set", help="Set configuration value")
        set_parser.add_argument("key", help="Configuration key")
        set_parser.add_argument("value", help="Configuration value")

        # Maintenance
        subparsers.add_parser("backup", help="Create backup")
        restore_parser = subparsers.add_parser("restore", help="Restore from backup")
        restore_parser.add_argument("backup_path", type=Path)
        subparsers.add_parser("doctor", help="Run diagnostics")

        return parser

    def run(self, args: list[str] | None = None) -> int:
        """Run the CLI."""
        parsed = self.parser.parse_args(args)

        # Set log level
        if parsed.verbose:
            self.ctx.logger.setLevel("DEBUG")
        elif parsed.quiet:
            self.ctx.logger.setLevel("ERROR")

        # Recreate context with custom dirs if provided
        if parsed.data_dir or parsed.config_dir or parsed.project_dir or parsed.project_local or parsed.monitor_root:
            project_dir = parsed.project_dir
            if parsed.project_local and not project_dir:
                project_dir = Path.cwd()
            
            monitor_root = parsed.monitor_root
            monitor_project = parsed.monitor_project
            if monitor_root and not monitor_project:
                # Default to project directory name
                monitor_project = (project_dir or Path.cwd()).name
            
            self.ctx = AppContext(
                parsed.data_dir, parsed.config_dir, project_dir,
                monitor_root, monitor_project
            )
            if parsed.verbose:
                self.ctx.logger.setLevel("DEBUG")
            elif parsed.quiet:
                self.ctx.logger.setLevel("ERROR")

            # Set project_local in config
            if parsed.project_local:
                self.ctx.config.set("project_local", True)

        # Dispatch command
        try:
            handler = getattr(self, f"cmd_{parsed.command.replace('-', '_')}")
            return handler(parsed)
        except AttributeError:
            self.parser.print_help()
            return 1
        except KeyboardInterrupt:
            print("\nInterrupted", file=sys.stderr)
            return 130
        except Exception as e:
            if parsed.verbose:
                self.ctx.logger.exception("Command failed")
            else:
                self.ctx.logger.error(f"{type(e).__name__}: {e}")
            return 1

    def _output(self, data: Any, json_format: bool = False) -> None:
        """Output data in requested format."""
        if json_format:
            print(json.dumps(data, indent=2, default=str))
        else:
            if isinstance(data, (dict, list)):
                print(json.dumps(data, indent=2, default=str))
            else:
                print(data)

    # --- Command implementations ---

    def cmd_info(self, args) -> int:
        """Show system information."""
        data = {
            "version": "0.1.0",
            "data_dir": str(self.ctx.storage.data_dir),
            "config_dir": str(self.ctx.storage.config_dir),
            "projects_count": len(self.ctx.storage.load_projects()),
            "cache_size": self._cache_size(),
            "python_version": sys.version.split()[0],
        }
        self._output(data, args.json)
        return 0

    def cmd_sources(self, args) -> int:
        """List available data sources."""
        sources = [
            {"name": "GitHub", "type": "repository", "status": "planned"},
            {"name": "GitLab", "type": "repository", "status": "planned"},
            {"name": "Codeberg", "type": "repository", "status": "planned"},
            {"name": "PyPI", "type": "registry", "ecosystem": "python", "status": "planned"},
            {"name": "npm", "type": "registry", "ecosystem": "javascript", "status": "planned"},
            {"name": "Packagist", "type": "registry", "ecosystem": "php", "status": "planned"},
            {"name": "Maven Central", "type": "registry", "ecosystem": "java", "status": "planned"},
            {"name": "NuGet", "type": "registry", "ecosystem": "dotnet", "status": "planned"},
            {"name": "crates.io", "type": "registry", "ecosystem": "rust", "status": "planned"},
            {"name": "RubyGems", "type": "registry", "ecosystem": "ruby", "status": "planned"},
            {"name": "Go Modules", "type": "registry", "ecosystem": "go", "status": "planned"},
            {"name": "pub.dev", "type": "registry", "ecosystem": "dart", "status": "planned"},
            {"name": "OSV.dev", "type": "intelligence", "status": "planned"},
            {"name": "deps.dev", "type": "intelligence", "status": "planned"},
            {"name": "GitHub Advisory", "type": "intelligence", "status": "planned"},
        ]
        self._output(sources, args.json)
        return 0

    def _cache_size(self) -> int:
        """Calculate cache size in bytes."""
        cache_dir = self.ctx.storage.data_dir / "cache"
        if not cache_dir.exists():
            return 0
        return sum(f.stat().st_size for f in cache_dir.rglob("*.json"))

    def cmd_add(self, args) -> int:
        """Register a project."""
        path = args.path.resolve()
        if not path.exists():
            self.ctx.logger.error(f"Path does not exist: {path}")
            return 1
        if not path.is_dir():
            self.ctx.logger.error(f"Path is not a directory: {path}")
            return 1

        # In monitor mode, we need to use the correct monitor project name for storage
        monitor_project_name = args.name or path.name
        if self.ctx.monitor_root:
            # Recreate storage with the correct monitor project name
            self.ctx.storage = Storage(
                data_dir=self.ctx.storage.data_dir,
                config_dir=self.ctx.storage.config_dir,
                project_dir=self.ctx.project_dir,
                project_local=self.ctx.storage.project_local,
                monitor_root=self.ctx.monitor_root,
                monitor_project_name=monitor_project_name,
            )
            # Also update config with new storage
            self.ctx.config = Config(self.ctx.storage, self.ctx.project_dir, self.ctx.monitor_root, monitor_project_name)

        # Check if already registered
        existing = self.ctx.storage.get_project_by_path(str(path))
        if existing:
            self.ctx.logger.error(f"Project already registered: {existing.id} ({existing.name})")
            return 1

        name = args.name or path.name
        # Use name as ID (normalized) for consistency with --monitor-project
        project_id = name.lower().replace(" ", "-")
        project = Project(
            id=project_id,
            name=name,
            path=str(path),
            monitor_env_prefix=args.monitor_env_prefix,
        )

        # TODO: Detect ecosystems from manifest files
        self.ctx.storage.add_project(project)
        self.ctx.logger.info(f"Registered project: {project.id} ({project.name}) at {path}")
        if args.monitor_env_prefix:
            self.ctx.logger.info(f"  Monitor env prefix: {args.monitor_env_prefix}")
        return 0

    def cmd_projects(self, args) -> int:
        """List registered projects."""
        projects = self.ctx.storage.load_projects()
        data = []
        for p in projects:
            data.append({
                "id": p.id,
                "name": p.name,
                "path": p.path,
                "ecosystems": [e.value for e in p.ecosystems],
                "last_scan": p.last_scan.isoformat() if p.last_scan else None,
                "last_check": p.last_check.isoformat() if p.last_check else None,
                "dependency_count": p.dependency_count,
                "status": p.status,
                "path_available": p.path_available,
            })
        self._output(data, args.json)
        return 0

    def cmd_remove(self, args) -> int:
        """Remove a project."""
        if self.ctx.storage.remove_project(args.project_id):
            self.ctx.logger.info(f"Removed project: {args.project_id}")
            return 0
        else:
            self.ctx.logger.error(f"Project not found: {args.project_id}")
            return 1

    def cmd_project(self, args) -> int:
        """Show project details."""
        project = self.ctx.storage.get_project(args.project_id)
        if not project:
            self.ctx.logger.error(f"Project not found: {args.project_id}")
            return 1
        data = {
            "id": project.id,
            "name": project.name,
            "path": project.path,
            "ecosystems": [e.value for e in project.ecosystems],
            "last_scan": project.last_scan.isoformat() if project.last_scan else None,
            "last_check": project.last_check.isoformat() if project.last_check else None,
            "dependency_count": project.dependency_count,
            "status": project.status,
            "path_available": project.path_available,
        }
        self._output(data, args.json)
        return 0

    def cmd_scan(self, args) -> int:
        """Scan project dependencies."""
        # Support scanning a directory directly (without registering)
        scan_path = None
        if hasattr(args, 'project_id') and args.project_id and not args.all:
            # Check if project_id is actually a path
            potential_path = Path(args.project_id)
            if potential_path.exists() and potential_path.is_dir():
                scan_path = potential_path
        
        if scan_path:
            # Direct directory scan - no project registration needed
            return self._scan_directory(scan_path, args)
        
        target_projects = self._get_target_projects(args)
        if not target_projects:
            return 1
        
        # Handle auto-registration for project-local mode (not monitor mode)
        if not self.ctx.monitor_root and not target_projects and (self.ctx.project_dir or self.ctx.monitor_root):
            cwd = Path.cwd()
            from ..models import Project
            project_id = self.ctx.monitor_project_name or cwd.name
            project = Project(
                id=project_id,
                name=project_id,
                path=str(cwd),
                ecosystems=[],
            )
            self.ctx.storage.add_project(project)
            self.ctx.logger.info(f"Auto-registered project: {project.name} ({project.id})")
            target_projects = [project]

        for project in target_projects:
            self.ctx.logger.info(f"Scanning project: {project.name} ({project.id})")
            
            scanner = ManifestScanner(Path(project.path))
            scan_results = scanner.scan()
            
            # Filter by ecosystem if specified
            if args.ecosystem:
                eco = Ecosystem(args.ecosystem)
                scan_results = {eco: scan_results.get(eco, [])} if eco in scan_results else {}
            
            # Count total dependencies
            total_deps = sum(len(deps) for deps in scan_results.values())
            
            # Update project
            project.last_scan = datetime.now()
            project.dependency_count = total_deps
            project.ecosystems = list(scan_results.keys())
            self.ctx.storage.update_project(project)
            
            # Save scan results
            scan_data = {
                "project_id": project.id,
                "scanned_at": datetime.now().isoformat(),
                "ecosystems": [e.value for e in scan_results.keys()],
                "dependencies": [],
            }
            for eco, deps in scan_results.items():
                for dep in deps:
                    dep_copy = dep.copy()
                    dep_copy["ecosystem"] = eco.value
                    scan_data["dependencies"].append(dep_copy)
            
            # Only save if there are actual changes
            saved = self.ctx.storage.save_project_scan(project.id, scan_data)
            if saved:
                self.ctx.storage.save_history_event(project.id, "scan", scan_data)
                self.ctx.logger.info(f"  Scan saved (changes detected)")
            else:
                self.ctx.logger.info(f"  Scan unchanged, not saved")
            
            # Output summary
            if args.json:
                self._output(scan_data, True)
            else:
                self.ctx.logger.info(f"  Found {total_deps} dependencies across {len(scan_results)} ecosystems")
                for eco, deps in scan_results.items():
                    self.ctx.logger.info(f"  {eco.value}: {len(deps)} dependencies")
        
        return 0

    def _scan_directory(self, path: Path, args) -> int:
        """Scan a directory directly without project registration."""
        self.ctx.logger.info(f"Scanning directory: {path}")
        
        scanner = ManifestScanner(path)
        scan_results = scanner.scan()
        
        # Filter by ecosystem if specified
        if args.ecosystem:
            eco = Ecosystem(args.ecosystem)
            scan_results = {eco: scan_results.get(eco, [])} if eco in scan_results else {}
        
        # Count total dependencies
        total_deps = sum(len(deps) for deps in scan_results.values())
        
        # Save scan results to project-local storage if enabled
        project_id = path.name
        scan_data = {
            "project_id": project_id,
            "scanned_at": datetime.now().isoformat(),
            "ecosystems": [e.value for e in scan_results.keys()],
            "dependencies": [],
        }
        for eco, deps in scan_results.items():
            for dep in deps:
                dep_copy = dep.copy()
                dep_copy["ecosystem"] = eco.value
                scan_data["dependencies"].append(dep_copy)
        
        # Only save if there are actual changes
        saved = self.ctx.storage.save_project_scan(project_id, scan_data)
        if saved:
            self.ctx.storage.save_history_event(project_id, "scan", scan_data)
            self.ctx.logger.info(f"  Scan saved (changes detected)")
        else:
            self.ctx.logger.info(f"  Scan unchanged, not saved")
        
        # Output summary
        if args.json:
            self._output(scan_data, True)
        else:
            self.ctx.logger.info(f"  Found {total_deps} dependencies across {len(scan_results)} ecosystems")
            for eco, deps in scan_results.items():
                self.ctx.logger.info(f"  {eco.value}: {len(deps)} dependencies")
        
        return 0

    def cmd_check(self, args) -> int:
        """Check for updates and issues."""
        target_projects = self._get_target_projects(args)
        if not target_projects:
            return 1

        for project in target_projects:
            self.ctx.logger.info(f"Checking project: {project.name} ({project.id})")
            
            # Load latest scan
            scan_data = self.ctx.storage.load_latest_scan(project.id)
            if not scan_data:
                self.ctx.logger.warning(f"  No scan data found for {project.id}. Run 'scan' first.")
                continue
            
            # Get connectors
            registry = ConnectorRegistry(self.ctx)
            
            check_results = {
                "project_id": project.id,
                "checked_at": datetime.now().isoformat(),
                "outdated": [],
                "vulnerabilities": [],
                "health": {},
            }
            
            # Analyze each dependency
            for dep in scan_data.get("dependencies", []):
                eco = Ecosystem(dep["ecosystem"])
                identity = PackageIdentity(
                    ecosystem=eco,
                    package_name=dep["name"],
                )
                
                # Get connectors for this ecosystem
                connectors = registry.get_for_package(identity)
                
                for connector in connectors:
                    # Fetch metadata
                    meta_result = connector.fetch_metadata(identity)
                    if not meta_result.success:
                        continue
                    
                    # Fetch versions
                    version_result = connector.fetch_versions(identity)
                    if not version_result.success:
                        continue
                    
                    installed_version = dep.get("version") or dep.get("version_constraint")
                    if installed_version and version_result.data and version_result.data.get("latest"):
                        latest = version_result.data["latest"]
                        comparison = VersionComparator.compare(installed_version, latest, eco)
                        if comparison.is_outdated:
                            check_results["outdated"].append({
                                "name": dep["name"],
                                "ecosystem": eco.value,
                                "current": installed_version,
                                "latest": latest,
                                "update_type": comparison.update_type.value,
                            })
                    
                    # Fetch vulnerabilities
                    vuln_result = connector.fetch_vulnerabilities(identity)
                    if vuln_result.success and vuln_result.data and vuln_result.data.get("vulnerabilities"):
                        for vuln in vuln_result.data["vulnerabilities"]:
                            check_results["vulnerabilities"].append({
                                "id": vuln.vulnerability_id,
                                "package": dep["name"],
                                "ecosystem": eco.value,
                                "severity": vuln.severity.value,
                                "affected_versions": vuln.affected_versions,
                                "patched_versions": vuln.patched_versions,
                                "advisory_url": vuln.advisory_url,
                                "source": vuln.source,
                                "description": vuln.description,
                            })
            
            # Analyze health for each ecosystem
            for eco in project.ecosystems:
                connectors = registry.get_for_ecosystem(eco)
                for connector in connectors:
                    # We'd need repo URL for this - skip for now
                    pass
            
            # Save check results
            project.last_check = datetime.now()
            self.ctx.storage.update_project(project)
            self.ctx.storage.save_history_event(project.id, "check", check_results)
            
            # Output summary
            if args.json:
                self._output(check_results, True)
            else:
                self.ctx.logger.info(f"  Outdated: {len(check_results['outdated'])}")
                self.ctx.logger.info(f"  Vulnerabilities: {len(check_results['vulnerabilities'])}")
        
        return 0

    def _load_check_results(self, project_id: str) -> dict | None:
        """Load latest check results for a project."""
        history = self.ctx.storage.load_history(project_id, "check")
        if not history:
            return None
        return history[-1]

    def cmd_outdated(self, args) -> int:
        """Show outdated dependencies."""
        project = self._resolve_project(args.project_id)
        if not project:
            return 1
        
        check_data = self._load_check_results(project.id)
        if not check_data:
            self.ctx.logger.warning("No check data found. Run 'check' first.")
            return 0
        
        outdated = check_data.get("outdated", [])
        if args.json:
            self._output(outdated, True)
        else:
            if not outdated:
                self.ctx.logger.info("All dependencies are up to date!")
            else:
                for item in outdated:
                    self.ctx.logger.info(f"  {item['name']} ({item['ecosystem']}): {item['current']} -> {item['latest']} ({item['update_type']})")
        return 0

    def cmd_security(self, args) -> int:
        """Show security vulnerabilities."""
        project = self._resolve_project(args.project_id)
        if not project:
            return 1
        
        check_data = self._load_check_results(project.id)
        if not check_data:
            self.ctx.logger.warning("No check data found. Run 'check' first.")
            return 0
        
        vulns = check_data.get("vulnerabilities", [])
        if args.json:
            self._output(vulns, True)
        else:
            if not vulns:
                self.ctx.logger.info("No vulnerabilities found!")
            else:
                for v in vulns:
                    severity = v.get("severity", "unknown").upper()
                    self.ctx.logger.warning(f"  [{severity}] {v['id']} - {v['package']} ({v['ecosystem']})")
                    if v.get("advisory_url"):
                        self.ctx.logger.warning(f"    Advisory: {v['advisory_url']}")
        return 0

    def cmd_health(self, args) -> int:
        """Show package health status."""
        project = self._resolve_project(args.project_id)
        if not project:
            return 1
        
        check_data = self._load_check_results(project.id)
        if not check_data:
            self.ctx.logger.warning("No check data found. Run 'check' first.")
            return 0
        
        health = check_data.get("health", {})
        if args.json:
            self._output(health, True)
        else:
            if not health:
                self.ctx.logger.info("No health data available.")
            else:
                for eco, h in health.items():
                    status = h.get("status", "unknown")
                    self.ctx.logger.info(f"  {eco}: {status} ({h.get('percentage', 0)}%)")
        return 0

    def cmd_changes(self, args) -> int:
        """Show detected changes."""
        project = self._resolve_project(args.project_id)
        if not project:
            return 1
        
        scans = self.ctx.storage.list_scans(project.id)
        if len(scans) < 2:
            self.ctx.logger.info("Not enough scan history to detect changes. Need at least 2 scans.")
            return 0
        
        old_scan = self.ctx.storage._read_json(scans[-2])
        new_scan = self.ctx.storage._read_json(scans[-1])
        
        detector = ChangeDetector()
        changes = detector.detect_changes(old_scan, new_scan)
        
        if args.json:
            self._output(changes, True)
        else:
            if not changes:
                self.ctx.logger.info("No changes detected.")
            else:
                for c in changes:
                    self.ctx.logger.info(f"  [{c['type']}] {c['details']}")
        return 0

    def _resolve_project(self, project_id: str | None) -> Project | None:
        """Resolve project from ID, monitor-project, or current directory."""
        if project_id:
            return self.ctx.storage.get_project(project_id)
        # Check monitor mode
        if self.ctx.monitor_root and self.ctx.monitor_project_name:
            return self.ctx.storage.get_project(self.ctx.monitor_project_name)
        cwd = Path.cwd()
        return self.ctx.storage.get_project_by_path(str(cwd))

    def cmd_package(self, args) -> int:
        """Inspect a specific package."""
        eco = Ecosystem(args.ecosystem) if args.ecosystem else None
        
        # Try to detect ecosystem from project if not specified
        if not eco:
            project = self._resolve_project(None)
            if project and project.ecosystems:
                eco = project.ecosystems[0]
            else:
                self.ctx.logger.error("Ecosystem must be specified (--ecosystem)")
                return 1
        
        identity = PackageIdentity(
            ecosystem=eco,
            package_name=args.package,
        )
        
        registry = ConnectorRegistry(self.ctx)
        connectors = registry.get_for_package(identity)
        
        if not connectors:
            self.ctx.logger.error(f"No connectors available for {eco.value}")
            return 1
        
        result_data = {
            "package": args.package,
            "ecosystem": eco.value,
            "metadata": None,
            "versions": None,
            "vulnerabilities": [],
        }
        
        for connector in connectors:
            # Fetch metadata
            meta_result = connector.fetch_metadata(identity)
            if meta_result.success and meta_result.data:
                result_data["metadata"] = meta_result.data
                result_data["metadata"]["source"] = connector.source_id
            
            # Fetch versions
            version_result = connector.fetch_versions(identity)
            if version_result.success and version_result.data:
                result_data["versions"] = version_result.data
                result_data["versions"]["source"] = connector.source_id
            
            # Fetch vulnerabilities
            vuln_result = connector.fetch_vulnerabilities(identity)
            if vuln_result.success and vuln_result.data and vuln_result.data.get("vulnerabilities"):
                for vuln in vuln_result.data["vulnerabilities"]:
                    result_data["vulnerabilities"].append({
                        "id": vuln.vulnerability_id,
                        "severity": vuln.severity.value,
                        "affected_versions": vuln.affected_versions,
                        "patched_versions": vuln.patched_versions,
                        "advisory_url": vuln.advisory_url,
                        "source": vuln.source,
                        "description": vuln.description,
                    })
        
        if args.json:
            self._output(result_data, True)
        else:
            self.ctx.logger.info(f"Package: {args.package} ({eco.value})")
            if result_data["metadata"]:
                meta = result_data["metadata"]
                self.ctx.logger.info(f"  Description: {meta.get('description', 'N/A')}")
                self.ctx.logger.info(f"  License: {meta.get('license', 'N/A')}")
                self.ctx.logger.info(f"  Homepage: {meta.get('homepage', 'N/A')}")
            if result_data["versions"]:
                self.ctx.logger.info(f"  Latest version: {result_data['versions'].get('latest', 'N/A')}")
                versions = result_data["versions"].get("versions", [])
                if versions:
                    self.ctx.logger.info(f"  Total versions: {len(versions)}")
            if result_data["vulnerabilities"]:
                self.ctx.logger.warning(f"  Vulnerabilities: {len(result_data['vulnerabilities'])}")
                for v in result_data["vulnerabilities"]:
                    self.ctx.logger.warning(f"    [{v['severity'].upper()}] {v['id']}")
        
        return 0

    def cmd_report(self, args) -> int:
        """Generate report."""
        project = self._resolve_project(args.project_id)
        if not project:
            return 1
        
        scan_data = self.ctx.storage.load_latest_scan(project.id)
        check_data = self._load_check_results(project.id)
        
        if not scan_data:
            self.ctx.logger.error("No scan data found. Run 'scan' first.")
            return 1
        
        generator = ReportGenerator()
        
        if args.format == "markdown":
            content = generator.generate_markdown(project, scan_data, check_data)
        elif args.format == "json":
            content = generator.generate_json(project, scan_data, check_data)
        elif args.format == "html":
            content = generator.generate_html(project, scan_data, check_data)
        else:
            self.ctx.logger.error(f"Unknown format: {args.format}")
            return 1
        
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(content)
            self.ctx.logger.info(f"Report saved to: {args.output}")
        else:
            print(content)
        
        return 0

    def cmd_history(self, args) -> int:
        """Show scan history."""
        project = self._resolve_project(args.project_id)
        if not project:
            return 1
        
        event_type = args.type
        history = self.ctx.storage.load_history(project.id, event_type)
        
        if args.json:
            self._output(history, True)
        else:
            if not history:
                self.ctx.logger.info("No history found.")
            else:
                for event in history:
                    event_type = event.get("type", "unknown")
                    timestamp = event.get("timestamp", "unknown")
                    self.ctx.logger.info(f"  [{timestamp}] {event_type}")
        
        return 0

    def cmd_cache(self, args) -> int:
        """Cache management."""
        if args.cache_command == "info":
            cache_dir = self.ctx.storage.data_dir / "cache"
            count = 0
            size = 0
            if cache_dir.exists():
                for f in cache_dir.rglob("*.json"):
                    count += 1
                    size += f.stat().st_size
            self._output({
                "entries": count,
                "size_bytes": size,
                "size_human": self._human_size(size),
                "cache_dir": str(cache_dir),
            }, args.json)
        elif args.cache_command == "clear":
            count = self.ctx.storage.cache_clear()
            self.ctx.logger.info(f"Cleared {count} cache entries")
        return 0

    def _human_size(self, size: int) -> str:
        for unit in ["B", "KB", "MB", "GB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"

    def cmd_config(self, args) -> int:
        """Configuration management."""
        if args.config_command == "show":
            self._output(self.ctx.config._config, args.json)
        elif args.config_command == "set":
            self.ctx.config.set(args.key, args.value)
            self.ctx.logger.info(f"Set {args.key} = {args.value}")
        return 0

    def cmd_backup(self, args) -> int:
        """Create backup."""
        backup_dir = self.ctx.storage.data_dir / "backups"
        backup_path = self.ctx.storage.backup(backup_dir)
        self.ctx.logger.info(f"Backup created: {backup_path}")
        return 0

    def cmd_restore(self, args) -> int:
        """Restore from backup."""
        self.ctx.storage.restore(args.backup_path)
        self.ctx.logger.info(f"Restored from: {args.backup_path}")
        return 0

    def cmd_doctor(self, args) -> int:
        """Run diagnostics."""
        issues = []

        # Check data directory
        if not self.ctx.storage.data_dir.exists():
            issues.append(f"Data directory missing: {self.ctx.storage.data_dir}")
        elif not os.access(self.ctx.storage.data_dir, os.W_OK):
            issues.append(f"Data directory not writable: {self.ctx.storage.data_dir}")

        # Check config directory
        if not self.ctx.storage.config_dir.exists():
            issues.append(f"Config directory missing: {self.ctx.storage.config_dir}")

        # Check projects
        projects = self.ctx.storage.load_projects()
        for p in projects:
            if not Path(p.path).exists():
                issues.append(f"Project path not found: {p.id} -> {p.path}")

        if issues:
            self.ctx.logger.warning("Issues found:")
            for issue in issues:
                self.ctx.logger.warning(f"  - {issue}")
        else:
            self.ctx.logger.info("All checks passed")

        self._output({"issues": issues, "passed": len(issues) == 0}, args.json)
        return 0 if not issues else 1


def main() -> int:
    """Main entry point."""
    import os
    import sys

    # Pre-parse for project-local/monitor flags before full CLI parsing
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--config-dir", type=Path)
    parser.add_argument("--project-dir", type=Path)
    parser.add_argument("--project-local", action="store_true")
    parser.add_argument("--monitor-root", type=Path)
    parser.add_argument("--monitor-project", type=str)
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-q", "--quiet", action="store_true")
    pre_args, _ = parser.parse_known_args()

    # Determine project directory
    project_dir = pre_args.project_dir
    if pre_args.project_local and not project_dir:
        project_dir = Path.cwd()

    # Determine monitor settings
    monitor_root = pre_args.monitor_root
    monitor_project = pre_args.monitor_project
    if monitor_root and not monitor_project:
        monitor_project = (project_dir or Path.cwd()).name

    ctx = AppContext(
        data_dir=pre_args.data_dir,
        config_dir=pre_args.config_dir,
        project_dir=project_dir,
        monitor_root=monitor_root,
        monitor_project_name=monitor_project,
    )
    cli = CLI(ctx)
    return cli.run()


if __name__ == "__main__":
    sys.exit(main())
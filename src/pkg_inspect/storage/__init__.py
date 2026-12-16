"""File-based storage system for pkg-inspect."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from ..models import Project, Ecosystem


class StorageError(Exception):
    """Storage-related errors."""

    pass


class Storage:
    """Manages persistent storage for pkg-inspect."""

    def __init__(
        self,
        data_dir: Path | None = None,
        config_dir: Path | None = None,
        project_dir: Path | None = None,
        project_local: bool = False,
        monitor_root: Path | None = None,
        monitor_project_name: str | None = None,
    ):
        self.project_dir = project_dir
        self.project_local = project_local
        self.monitor_root = monitor_root
        self.monitor_project_name = monitor_project_name

        if monitor_root and monitor_project_name:
            # Centralized monitoring: doc/pantau/{project-id}/
            # Use monitor_root as base, project data in subfolder named by project ID
            monitor_dir = monitor_root / monitor_project_name
            self.data_dir = monitor_dir / ".pkg-inspect" / "data"
            self.config_dir = monitor_dir / ".pkg-inspect" / "config"
            self._is_monitor_project = True
        elif monitor_root:
            # Monitor root level - for registry operations (add, list projects)
            self.data_dir = monitor_root / ".pkg-inspect" / "data"
            self.config_dir = monitor_root / ".pkg-inspect" / "config"
            self._is_monitor_root = True
        elif project_local and project_dir:
            # Use .pkg-inspect folder in project directory
            self.data_dir = project_dir / ".pkg-inspect" / "data"
            self.config_dir = project_dir / ".pkg-inspect" / "config"
        else:
            self.data_dir = data_dir or self._default_data_dir()
            self.config_dir = config_dir or self._default_config_dir()

        self._ensure_directories()

    def _ensure_directories(self) -> None:
        """Create required directory structure."""
        if getattr(self, '_is_monitor_root', False):
            # Monitor root level: .pkg-inspect/data/ at monitor_root
            base = self.monitor_root / ".pkg-inspect" / "data"
            dirs = [
                base,
                base / "cache",
                base / "logs",
            ]
        elif getattr(self, '_is_monitor_project', False):
            # Monitor project level: {monitor_root}/{project-id}/.pkg-inspect/data/
            base = self.monitor_root / self.monitor_project_name / ".pkg-inspect" / "data"
            dirs = [
                base,
                base / "projects" / self.monitor_project_name,
                base / "history" / self.monitor_project_name,
                base / "cache",
                base / "reports" / self.monitor_project_name,
                base / "logs",
            ]
        else:
            dirs = [
                self.data_dir,
                self.data_dir / "projects",
                self.data_dir / "history",
                self.data_dir / "cache",
                self.data_dir / "reports",
                self.data_dir / "logs",
            ]
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)
        self.config_dir.mkdir(parents=True, exist_ok=True)

    def _default_data_dir(self) -> Path:
        """Get default data directory per OS."""
        if os.name == "nt":  # Windows
            base = os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")
            return Path(base) / "pkg-inspect"
        elif os.uname().sysname == "Darwin":  # macOS
            return Path.home() / "Library" / "Application Support" / "pkg-inspect"
        else:  # Linux/Unix
            base = os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")
            return Path(base) / "pkg-inspect"

    def _default_config_dir(self) -> Path:
        """Get default config directory per OS."""
        if os.name == "nt":  # Windows
            base = os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")
            return Path(base) / "pkg-inspect"
        elif os.uname().sysname == "Darwin":  # macOS
            return Path.home() / "Library" / "Application Support" / "pkg-inspect"
        else:  # Linux/Unix
            base = os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")
            return Path(base) / "pkg-inspect"

    def _ensure_directories(self) -> None:
        """Create required directory structure."""
        dirs = [
            self.data_dir,
            self.data_dir / "projects",
            self.data_dir / "history",
            self.data_dir / "cache",
            self.data_dir / "reports",
            self.data_dir / "logs",
            self.config_dir,
        ]
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)

    # --- Atomic file operations ---

    def _atomic_write(self, path: Path, content: str) -> None:
        """Write file atomically using temp file + rename."""
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", dir=path.parent, delete=False, suffix=".tmp"
        ) as tf:
            tf.write(content)
            tf.flush()
            os.fsync(tf.fileno())
            temp_path = Path(tf.name)
        try:
            temp_path.replace(path)
        except Exception:
            if temp_path.exists():
                temp_path.unlink()
            raise

    def _atomic_write_json(self, path: Path, data: Any) -> None:
        """Write JSON atomically."""
        self._atomic_write(path, json.dumps(data, indent=2, default=str))

    def _read_json(self, path: Path) -> Any:
        """Read JSON file."""
        if not path.exists():
            return None
        with path.open("r", encoding="utf-8") as f:
            return json.load(f)

    # --- Project registry ---

    def get_projects_file(self) -> Path:
        if getattr(self, '_is_monitor_root', False) or getattr(self, '_is_monitor_project', False):
            # Monitor mode: projects registry at monitor_root level
            return self.monitor_root / ".pkg-inspect" / "data" / "projects.json"
        return self.data_dir / "projects.json"

    def load_projects(self) -> list[Project]:
        """Load all registered projects."""
        data = self._read_json(self.get_projects_file())
        if not data:
            return []
        projects = []
        for item in data:
            item["ecosystems"] = [Ecosystem(e) for e in item.get("ecosystems", [])]
            if item.get("last_scan"):
                item["last_scan"] = datetime.fromisoformat(item["last_scan"])
            if item.get("last_check"):
                item["last_check"] = datetime.fromisoformat(item["last_check"])
            # Handle new field with default
            if "monitor_env_prefix" not in item:
                item["monitor_env_prefix"] = None
            projects.append(Project(**item))
        return projects

    def save_projects(self, projects: list[Project]) -> None:
        """Save all registered projects."""
        data = []
        for p in projects:
            item = {
                "id": p.id,
                "name": p.name,
                "path": p.path,
                "ecosystems": [e.value for e in p.ecosystems],
                "last_scan": p.last_scan.isoformat() if p.last_scan else None,
                "last_check": p.last_check.isoformat() if p.last_check else None,
                "dependency_count": p.dependency_count,
                "status": p.status,
                "path_available": p.path_available,
                "monitor_env_prefix": p.monitor_env_prefix,
            }
            data.append(item)
        self._atomic_write_json(self.get_projects_file(), data)

    def add_project(self, project: Project) -> None:
        """Add a new project."""
        projects = self.load_projects()
        # Check for duplicate path
        for existing in projects:
            if existing.path == project.path:
                raise StorageError(f"Project already registered at {project.path}")
        projects.append(project)
        self.save_projects(projects)

    def remove_project(self, project_id: str) -> bool:
        """Remove a project by ID."""
        projects = self.load_projects()
        original_len = len(projects)
        projects = [p for p in projects if p.id != project_id]
        if len(projects) == original_len:
            return False
        self.save_projects(projects)
        # Archive project data instead of deleting
        self._archive_project_data(project_id)
        return True

    def update_project(self, project: Project) -> None:
        """Update an existing project."""
        projects = self.load_projects()
        for i, p in enumerate(projects):
            if p.id == project.id:
                projects[i] = project
                self.save_projects(projects)
                return
        raise StorageError(f"Project {project.id} not found")

    def get_project(self, project_id: str) -> Project | None:
        """Get a project by ID."""
        for p in self.load_projects():
            if p.id == project_id:
                return p
        return None

    def get_project_by_path(self, path: str) -> Project | None:
        """Get a project by absolute path."""
        abs_path = str(Path(path).resolve())
        for p in self.load_projects():
            if str(Path(p.path).resolve()) == abs_path:
                return p
        return None

    # --- Project data storage ---

    def _project_data_dir(self, project_id: str) -> Path:
        if getattr(self, '_is_monitor_root', False) or getattr(self, '_is_monitor_project', False):
            # Monitor mode: doc/pantau/{project-id}/.pkg-inspect/data/projects/{project-id}
            return self.monitor_root / project_id / ".pkg-inspect" / "data" / "projects" / project_id
        return self.data_dir / "projects" / project_id

    def _archive_project_data(self, project_id: str) -> None:
        """Move project data to archive instead of deleting."""
        src = self._project_data_dir(project_id)
        if src.exists():
            if getattr(self, '_is_monitor_root', False) or getattr(self, '_is_monitor_project', False):
                archive_dir = self.monitor_root / project_id / ".pkg-inspect" / "data" / "archive" / project_id
            else:
                archive_dir = self.data_dir / "archive" / project_id
            archive_dir.parent.mkdir(parents=True, exist_ok=True)
            if archive_dir.exists():
                shutil.rmtree(archive_dir)
            shutil.move(str(src), str(archive_dir))

    def save_project_scan(self, project_id: str, scan_data: dict) -> bool:
        """Save scan results for a project. Returns True if saved, False if no changes."""
        # Compare with latest scan
        latest = self.load_latest_scan(project_id)
        if latest and self._scans_equal(latest, scan_data):
            return False  # No changes, don't save
        
        proj_dir = self._project_data_dir(project_id)
        proj_dir.mkdir(parents=True, exist_ok=True)
        scan_file = proj_dir / f"scan_{datetime.now().isoformat()}.json"
        self._atomic_write_json(scan_file, scan_data)
        return True

    def _scans_equal(self, a: dict, b: dict) -> bool:
        """Compare two scan results for equality (ignoring timestamps)."""
        # Compare ecosystems
        if set(a.get("ecosystems", [])) != set(b.get("ecosystems", [])):
            return False
        
        # Compare dependencies (normalize for comparison)
        deps_a = self._normalize_deps(a.get("dependencies", []))
        deps_b = self._normalize_deps(b.get("dependencies", []))
        
        return deps_a == deps_b

    def _normalize_deps(self, deps: list[dict]) -> set[tuple]:
        """Normalize dependencies for comparison."""
        normalized = set()
        for d in deps:
            # Compare by name, ecosystem, version_constraint, type
            key = (
                d.get("name", ""),
                d.get("ecosystem", ""),
                d.get("version_constraint", ""),
                d.get("type", "direct"),
            )
            normalized.add(key)
        return normalized

    def load_latest_scan(self, project_id: str) -> dict | None:
        """Load the most recent scan for a project."""
        proj_dir = self._project_data_dir(project_id)
        if not proj_dir.exists():
            return None
        scans = sorted(proj_dir.glob("scan_*.json"))
        if not scans:
            return None
        return self._read_json(scans[-1])

    def list_scans(self, project_id: str) -> list[Path]:
        """List all scan files for a project."""
        proj_dir = self._project_data_dir(project_id)
        if not proj_dir.exists():
            return []
        return sorted(proj_dir.glob("scan_*.json"))

    def _history_dir(self, project_id: str) -> Path:
        """Get history directory for a project."""
        if getattr(self, '_is_monitor_root', False) or getattr(self, '_is_monitor_project', False):
            return self.monitor_root / project_id / ".pkg-inspect" / "data" / "history" / project_id
        return self.data_dir / "history" / project_id

    # --- History ---

    def save_history_event(self, project_id: str, event_type: str, data: dict) -> None:
        """Save a history event."""
        history_dir = self._history_dir(project_id)
        history_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().isoformat()
        event_file = history_dir / f"{event_type}_{timestamp}.json"
        # Add metadata to the data
        data_with_meta = {
            "type": event_type,
            "timestamp": timestamp,
            **data,
        }
        self._atomic_write_json(event_file, data_with_meta)

    def load_history(self, project_id: str, event_type: str | None = None) -> list[dict]:
        """Load history events."""
        history_dir = self._history_dir(project_id)
        if not history_dir.exists():
            return []
        pattern = f"{event_type}_*.json" if event_type else "*.json"
        events = []
        for f in sorted(history_dir.glob(pattern)):
            data = self._read_json(f)
            if data:
                events.append(data)
        return events

    def _cache_dir(self) -> Path:
        """Get cache directory."""
        if getattr(self, '_is_monitor_root', False) or getattr(self, '_is_monitor_project', False):
            return self.monitor_root / ".pkg-inspect" / "data" / "cache"
        return self.data_dir / "cache"

    # --- Cache ---

    def get_cache_file(self, key: str) -> Path:
        """Get cache file path for a key."""
        # Use first 2 chars as subdirectory to avoid too many files in one dir
        prefix = key[:2] if len(key) >= 2 else "xx"
        return self._cache_dir() / prefix / f"{key}.json"

    def cache_get(self, key: str, max_age_seconds: int = 3600) -> Any | None:
        """Get cached value if not expired."""
        path = self.get_cache_file(key)
        if not path.exists():
            return None
        data = self._read_json(path)
        if not data:
            return None
        cached_at = datetime.fromisoformat(data.get("cached_at", "1970-01-01"))
        if (datetime.now() - cached_at).total_seconds() > max_age_seconds:
            return None
        return data.get("value")

    def cache_set(self, key: str, value: Any) -> None:
        """Set cached value."""
        path = self.get_cache_file(key)
        data = {"value": value, "cached_at": datetime.now().isoformat()}
        self._atomic_write_json(path, data)

    def cache_clear(self, pattern: str | None = None) -> int:
        """Clear cache entries."""
        cache_dir = self.data_dir / "cache"
        if not cache_dir.exists():
            return 0
        count = 0
        for prefix_dir in cache_dir.iterdir():
            if not prefix_dir.is_dir():
                continue
            for f in prefix_dir.glob("*.json"):
                if pattern is None or pattern in f.name:
                    f.unlink()
                    count += 1
        return count

    def _reports_dir(self, project_id: str) -> Path:
        """Get reports directory for a project."""
        if getattr(self, '_is_monitor_root', False) or getattr(self, '_is_monitor_project', False):
            return self.monitor_root / project_id / ".pkg-inspect" / "data" / "reports" / project_id
        return self.data_dir / "reports" / project_id

    # --- Reports ---

    def save_report(self, project_id: str, format: str, content: str) -> Path:
        """Save a generated report."""
        reports_dir = self._reports_dir(project_id)
        reports_dir.mkdir(parents=True, exist_ok=True)
        report_file = reports_dir / f"report_{datetime.now().isoformat()}.{format}"
        self._atomic_write(report_file, content)
        return report_file

    # --- Config ---

    def get_config_file(self, name: str) -> Path:
        return self.config_dir / name

    def load_config(self, name: str) -> dict | None:
        """Load a config file."""
        path = self.get_config_file(name)
        if not path.exists():
            return None
        if path.suffix == ".toml":
            try:
                import tomllib
            except ImportError:
                import tomli as tomllib
            with path.open("rb") as f:
                return tomllib.load(f)
        elif path.suffix == ".json":
            return self._read_json(path)
        return None

    def save_config(self, name: str, data: dict) -> None:
        """Save a config file."""
        path = self.get_config_file(name)
        if path.suffix == ".toml":
            import tomli_w
            self._atomic_write(path, tomli_w.dumps(data))
        elif path.suffix == ".json":
            self._atomic_write_json(path, data)

    # --- Backup/Restore ---

    def backup(self, backup_dir: Path) -> Path:
        """Create a backup of all data."""
        backup_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = backup_dir / f"pkg-inspect-backup-{timestamp}"
        shutil.copytree(self.data_dir, backup_path / "data")
        shutil.copytree(self.config_dir, backup_path / "config")
        return backup_path

    def restore(self, backup_path: Path) -> None:
        """Restore from backup."""
        if not backup_path.exists():
            raise StorageError(f"Backup not found: {backup_path}")
        if (backup_path / "data").exists():
            shutil.rmtree(self.data_dir, ignore_errors=True)
            shutil.copytree(backup_path / "data", self.data_dir)
        if (backup_path / "config").exists():
            shutil.rmtree(self.config_dir, ignore_errors=True)
            shutil.copytree(backup_path / "config", self.config_dir)
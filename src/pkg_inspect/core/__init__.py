"""Core functionality for pkg-inspect."""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path
from typing import Any

from ..storage import Storage


class Config:
    """Configuration management."""

    DEFAULTS = {
        "cache_ttl_seconds": 3600,
        "request_timeout_seconds": 30,
        "max_concurrent_requests": 10,
        "user_agent": "pkg-inspect/0.1.0",
        "github_token": None,
        "gitlab_token": None,
        "notify_on_vulnerability": True,
        "notify_on_outdated": True,
        "notify_on_deprecated": True,
        "notify_on_archived": True,
        "notification_cooldown_seconds": 3600,
        "project_local": False,  # New: store data in project folder
    }

    def __init__(
        self,
        storage: Storage,
        project_dir: Path | None = None,
        monitor_root: Path | None = None,
        monitor_project_name: str | None = None,
    ):
        self.storage = storage
        self.project_dir = project_dir
        self.monitor_root = monitor_root
        self.monitor_project_name = monitor_project_name
        self._config = self._load()

    def _load(self) -> dict[str, Any]:
        config = self.storage.load_config("config.toml")
        if config:
            base = {**self.DEFAULTS, **config.get("core", {})}
        else:
            base = self.DEFAULTS.copy()

        # Load .env from project directory if project_dir is set (no prefix)
        if self.project_dir:
            self._load_env_file(self.project_dir, base, prefix="", allow_override=False)

        # Load .env from monitor root (shared for all projects, no prefix)
        if self.monitor_root:
            self._load_env_file(self.monitor_root, base, prefix="", allow_override=False)

        # Load project-specific prefixed vars from monitor root .env (OVERRIDES shared)
        if self.monitor_root and self.monitor_project_name:
            # Get project's custom prefix (from stored project config)
            projects = self.storage.load_projects()
            project = next((p for p in projects if p.id == self.monitor_project_name), None)
            custom_prefix = project.monitor_env_prefix if project else None
            
            # Try custom prefix first, then fallback to project name as prefix
            prefixes = []
            if custom_prefix:
                prefixes.append(custom_prefix)
            prefixes.append(self.monitor_project_name.upper() + "_")
            
            self._load_env_file_with_prefixes(self.monitor_root, base, prefixes)

        # Environment variables override config file
        env_overrides = {
            "github_token": os.environ.get("GITHUB_TOKEN"),
            "gitlab_token": os.environ.get("GITLAB_TOKEN"),
            "pypi_token": os.environ.get("PYPI_TOKEN"),
        }
        for key, value in env_overrides.items():
            if value:
                base[key] = value

        return base

    def _load_env_file(self, dir_path: Path, base: dict, prefix: str = "", allow_override: bool = False) -> None:
        """Load .env file from directory with optional prefix."""
        env_file = dir_path / ".env"
        if env_file.exists():
            try:
                with env_file.open() as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            key, value = line.split("=", 1)
                            key = key.strip().upper()
                            value = value.strip().strip('"\'')
                            if prefix and not key.startswith(prefix):
                                continue
                            actual_key = key[len(prefix):] if prefix else key
                            if actual_key == "GITHUB_TOKEN" and (allow_override or not base.get("github_token")):
                                base["github_token"] = value
                            elif actual_key == "GITLAB_TOKEN" and (allow_override or not base.get("gitlab_token")):
                                base["gitlab_token"] = value
                            elif actual_key == "PYPI_TOKEN" and (allow_override or not base.get("pypi_token")):
                                base["pypi_token"] = value
            except Exception:
                pass  # Silently ignore .env parse errors

    def _load_env_file_with_prefixes(self, dir_path: Path, base: dict, prefixes: list[str]) -> None:
        """Load .env file trying multiple prefixes. Prefixed vars OVERRIDE non-prefixed."""
        env_file = dir_path / ".env"
        if env_file.exists():
            try:
                with env_file.open() as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            key, value = line.split("=", 1)
                            key = key.strip().upper()
                            value = value.strip().strip('"\'')
                            for prefix in prefixes:
                                if key.startswith(prefix):
                                    actual_key = key[len(prefix):]
                                    # Prefixed vars ALWAYS override (allow_override=True)
                                    if actual_key == "GITHUB_TOKEN":
                                        base["github_token"] = value
                                    elif actual_key == "GITLAB_TOKEN":
                                        base["gitlab_token"] = value
                                    elif actual_key == "PYPI_TOKEN":
                                        base["pypi_token"] = value
                                    break  # Found matching prefix
            except Exception:
                pass  # Silently ignore .env parse errors

    def save(self) -> None:
        # Filter out None values for TOML serialization
        config_to_save = {k: v for k, v in self._config.items() if v is not None}
        self.storage.save_config("config.toml", {"core": config_to_save})

    def get(self, key: str, default: Any = None) -> Any:
        return self._config.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self._config[key] = value
        self.save()

    def __getitem__(self, key: str) -> Any:
        return self._config[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self.set(key, value)


def setup_logging(level: str = "INFO", log_file: Path | None = None) -> logging.Logger:
    """Configure logging."""
    logger = logging.getLogger("pkg_inspect")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    # Clear existing handlers
    logger.handlers.clear()

    # Console handler
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(getattr(logging, level.upper(), logging.INFO))
    console_format = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%H:%M:%S",
    )
    console_handler.setFormatter(console_format)
    logger.addHandler(console_handler)

    # File handler
    if log_file:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(logging.DEBUG)
        file_format = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(name)s:%(lineno)d | %(message)s"
        )
        file_handler.setFormatter(file_format)
        logger.addHandler(file_handler)

    return logger


class AppContext:
    """Application context holding shared resources."""

    def __init__(
        self,
        data_dir: Path | None = None,
        config_dir: Path | None = None,
        project_dir: Path | None = None,
        monitor_root: Path | None = None,
        monitor_project_name: str | None = None,
    ):
        self.project_dir = project_dir
        self.monitor_root = monitor_root
        self.monitor_project_name = monitor_project_name
        project_local = bool(project_dir)  # project_local is True when project_dir is set
        self.storage = Storage(
            data_dir, config_dir, project_dir, project_local,
            monitor_root, monitor_project_name
        )
        self.config = Config(self.storage, project_dir, monitor_root, monitor_project_name)
        self.logger = setup_logging(
            level=self.config.get("log_level", "INFO"),
            log_file=self.storage.data_dir / "logs" / "pkg-inspect.log",
        )

    def __enter__(self) -> "AppContext":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        pass
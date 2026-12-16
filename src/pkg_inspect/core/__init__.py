"""Core functionality for pkg-inspect."""

from __future__ import annotations

import logging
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
    }

    def __init__(self, storage: Storage):
        self.storage = storage
        self._config = self._load()

    def _load(self) -> dict[str, Any]:
        config = self.storage.load_config("config.toml")
        if config:
            return {**self.DEFAULTS, **config.get("core", {})}
        return self.DEFAULTS.copy()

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

    def __init__(self, data_dir: Path | None = None, config_dir: Path | None = None):
        self.storage = Storage(data_dir, config_dir)
        self.config = Config(self.storage)
        self.logger = setup_logging(
            level=self.config.get("log_level", "INFO"),
            log_file=self.storage.data_dir / "logs" / "pkg-inspect.log",
        )

    def __enter__(self) -> "AppContext":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        pass
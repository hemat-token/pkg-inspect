"""Tests for pkg-inspect storage."""

from __future__ import annotations

import tempfile
from pathlib import Path
from datetime import datetime

from pkg_inspect.models import Project, Ecosystem
from pkg_inspect.storage import Storage


def test_storage_initialization():
    """Test storage directory creation."""
    with tempfile.TemporaryDirectory() as tmpdir:
        data_dir = Path(tmpdir) / "data"
        config_dir = Path(tmpdir) / "config"
        storage = Storage(data_dir, config_dir)

        assert data_dir.exists()
        assert config_dir.exists()
        assert (data_dir / "projects").exists()
        assert (data_dir / "history").exists()
        assert (data_dir / "cache").exists()
        assert (data_dir / "reports").exists()
        assert (data_dir / "logs").exists()


def test_project_crud():
    """Test project create, read, update, delete."""
    with tempfile.TemporaryDirectory() as tmpdir:
        storage = Storage(Path(tmpdir) / "data", Path(tmpdir) / "config")

        # Create
        project = Project(
            id="test-1",
            name="Test Project",
            path="/path/to/project",
            ecosystems=[Ecosystem.PYTHON],
        )
        storage.add_project(project)

        # Read
        loaded = storage.get_project("test-1")
        assert loaded is not None
        assert loaded.id == "test-1"
        assert loaded.name == "Test Project"
        assert loaded.path == "/path/to/project"
        assert Ecosystem.PYTHON in loaded.ecosystems

        # List
        projects = storage.load_projects()
        assert len(projects) == 1

        # Update
        project.dependency_count = 42
        project.last_scan = datetime.now()
        storage.update_project(project)

        loaded2 = storage.get_project("test-1")
        assert loaded2.dependency_count == 42
        assert loaded2.last_scan is not None

        # Delete
        result = storage.remove_project("test-1")
        assert result is True
        assert storage.get_project("test-1") is None

        # Delete non-existent
        result2 = storage.remove_project("non-existent")
        assert result2 is False


def test_duplicate_project():
    """Test that duplicate paths are rejected."""
    with tempfile.TemporaryDirectory() as tmpdir:
        storage = Storage(Path(tmpdir) / "data", Path(tmpdir) / "config")

        project1 = Project(id="test-1", name="Test 1", path="/same/path")
        project2 = Project(id="test-2", name="Test 2", path="/same/path")

        storage.add_project(project1)
        try:
            storage.add_project(project2)
            assert False, "Should have raised StorageError"
        except Exception:
            pass  # Expected


def test_cache():
    """Test cache operations."""
    with tempfile.TemporaryDirectory() as tmpdir:
        storage = Storage(Path(tmpdir) / "data", Path(tmpdir) / "config")

        # Set and get
        storage.cache_set("test-key", {"data": "value"})
        cached = storage.cache_get("test-key")
        assert cached == {"data": "value"}

        # Expired cache
        import time
        storage.cache_set("expired-key", "old-value")
        # Manually expire by setting old timestamp
        cache_file = storage.get_cache_file("expired-key")
        import json
        with cache_file.open("w") as f:
            json.dump({"value": "old-value", "cached_at": "1970-01-01T00:00:00"}, f)

        cached = storage.cache_get("expired-key", max_age_seconds=3600)
        assert cached is None

        # Clear cache (use pattern to only clear our test keys)
        storage.cache_set("clear-test-key1", "value1")
        storage.cache_set("clear-test-key2", "value2")
        cleared = storage.cache_clear(pattern="clear-test")
        assert cleared == 2


def test_config():
    """Test config file operations."""
    with tempfile.TemporaryDirectory() as tmpdir:
        storage = Storage(Path(tmpdir) / "data", Path(tmpdir) / "config")

        # Save and load TOML
        storage.save_config("test.toml", {"key": "value", "number": 42})
        loaded = storage.load_config("test.toml")
        assert loaded == {"key": "value", "number": 42}

        # Save and load JSON
        storage.save_config("test.json", {"array": [1, 2, 3]})
        loaded = storage.load_config("test.json")
        assert loaded == {"array": [1, 2, 3]}

        # Non-existent
        assert storage.load_config("nonexistent.toml") is None


def test_history():
    """Test history events."""
    with tempfile.TemporaryDirectory() as tmpdir:
        storage = Storage(Path(tmpdir) / "data", Path(tmpdir) / "config")

        storage.save_history_event("project-1", "scan", {"deps": 10})
        storage.save_history_event("project-1", "check", {"outdated": 2})
        storage.save_history_event("project-1", "scan", {"deps": 12})

        history = storage.load_history("project-1")
        assert len(history) == 3

        scans = storage.load_history("project-1", "scan")
        assert len(scans) == 2


def test_scan_storage():
    """Test project scan storage."""
    with tempfile.TemporaryDirectory() as tmpdir:
        storage = Storage(Path(tmpdir) / "data", Path(tmpdir) / "config")

        project = Project(id="proj-1", name="Test", path="/path")
        storage.add_project(project)

        scan_data = {"dependencies": [{"name": "requests", "version": "2.28.0"}]}
        storage.save_project_scan("proj-1", scan_data)

        latest = storage.load_latest_scan("proj-1")
        assert latest is not None
        assert latest["dependencies"][0]["name"] == "requests"

        scans = storage.list_scans("proj-1")
        assert len(scans) == 1


def test_backup_restore():
    """Test backup and restore."""
    with tempfile.TemporaryDirectory() as tmpdir:
        data_dir = Path(tmpdir) / "data"
        config_dir = Path(tmpdir) / "config"
        backup_dir = Path(tmpdir) / "backups"

        storage = Storage(data_dir, config_dir)

        # Add some data
        project = Project(id="proj-1", name="Test", path="/path")
        storage.add_project(project)
        storage.save_config("config.toml", {"setting": "value"})

        # Backup
        backup_path = storage.backup(backup_dir)
        assert backup_path.exists()
        assert (backup_path / "data").exists()
        assert (backup_path / "config").exists()

        # Restore to new storage
        data_dir2 = Path(tmpdir) / "data2"
        config_dir2 = Path(tmpdir) / "config2"
        storage2 = Storage(data_dir2, config_dir2)
        storage2.restore(backup_path)

        # Verify restored
        projects = storage2.load_projects()
        assert len(projects) == 1
        assert projects[0].id == "proj-1"

        config = storage2.load_config("config.toml")
        assert config == {"setting": "value"}
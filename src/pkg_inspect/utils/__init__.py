"""Utility functions for pkg-inspect."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any


def find_files(root: Path, patterns: list[str]) -> list[Path]:
    """Find files matching patterns."""
    results = []
    for pattern in patterns:
        if "*" in pattern or "?" in pattern:
            # Use glob for patterns with wildcards
            results.extend(root.glob(pattern))
        else:
            path = root / pattern
            if path.exists():
                results.append(path)
    return results


def read_file_safe(path: Path, max_size: int = 10 * 1024 * 1024) -> str | None:
    """Safely read a file with size limit."""
    try:
        if path.stat().st_size > max_size:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None


def parse_version_constraint(constraint: str) -> dict[str, Any]:
    """Parse a version constraint string into components."""
    # Patterns: ==1.0.0, >=1.0.0, <=2.0.0, >1.0.0, <2.0.0, ~=1.0, !=1.0.0, ^1.0.0, ~1.0.0
    constraint = constraint.strip()
    if not constraint:
        return {"operator": "", "version": ""}

    # Match operator and version
    match = re.match(r"^(===|==|>=|<=|>|<|~=|!=|\^|~)\s*(.+)$", constraint)
    if match:
        return {"operator": match.group(1), "version": match.group(2).strip()}
    return {"operator": "", "version": constraint}


def normalize_package_name(name: str, ecosystem: str) -> str:
    """Normalize package name for ecosystem."""
    name = name.strip().lower()
    if ecosystem in ("python", "pypi"):
        # PEP 503 normalization
        return re.sub(r"[-_.]+", "-", name)
    elif ecosystem in ("javascript", "npm", "typescript"):
        # npm package names: @scope/name or name
        if name.startswith("@"):
            parts = name.split("/")
            if len(parts) == 2:
                return f"@{parts[0][1:].lower()}/{parts[1].lower()}"
        return name.lower()
    elif ecosystem in ("go", "golang"):
        # Go module paths
        return name
    return name


def is_git_repo(path: Path) -> bool:
    """Check if a path is a git repository."""
    return (path / ".git").exists() or subprocess.run(
        ["git", "-C", str(path), "rev-parse", "--git-dir"],
        capture_output=True
    ).returncode == 0


def get_git_remote_url(path: Path) -> str | None:
    """Get the remote URL of a git repository."""
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "remote", "get-url", "origin"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    return None


def get_git_branch(path: Path) -> str | None:
    """Get the current branch of a git repository."""
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "branch", "--show-current"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:
        pass
    return None


def get_git_tags(path: Path) -> list[str]:
    """Get all tags in a git repository."""
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "tag", "-l"],
            capture_output=True, text=True, timeout=5
        )
        if result.returncode == 0:
            return [t.strip() for t in result.stdout.strip().split("\n") if t.strip()]
    except Exception:
        pass
    return []


def run_command(cmd: list[str], cwd: Path | None = None, timeout: int = 30) -> tuple[int, str, str]:
    """Run a command and return (returncode, stdout, stderr)."""
    try:
        result = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "Command timed out"
    except Exception as e:
        return -1, "", str(e)


def human_size(size: int) -> str:
    """Convert bytes to human readable string."""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


def human_duration(seconds: float) -> str:
    """Convert seconds to human readable string."""
    if seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        return f"{seconds/60:.1f}m"
    elif seconds < 86400:
        return f"{seconds/3600:.1f}h"
    else:
        return f"{seconds/86400:.1f}d"


def truncate(text: str, max_length: int = 100, suffix: str = "...") -> str:
    """Truncate text to max length."""
    if len(text) <= max_length:
        return text
    return text[:max_length - len(suffix)] + suffix


def match_patterns(text: str, patterns: list[str]) -> bool:
    """Check if text matches any of the glob patterns."""
    for pattern in patterns:
        if fnmatch.fnmatch(text, pattern):
            return True
    return False


def get_python_version() -> tuple[int, int, int]:
    """Get Python version as tuple."""
    return sys.version_info[:3]


def is_ci_environment() -> bool:
    """Check if running in a CI environment."""
    ci_vars = [
        "CI", "GITHUB_ACTIONS", "GITLAB_CI", "TRAVIS", "CIRCLECI",
        "APPVEYOR", "BUILDKITE", "DRONE", "TEAMCITY_VERSION"
    ]
    return any(os.environ.get(var) for var in ci_vars)


def get_editor() -> str | None:
    """Get the user's preferred editor."""
    return os.environ.get("EDITOR") or os.environ.get("VISUAL")


def ensure_dir(path: Path) -> Path:
    """Ensure directory exists."""
    path.mkdir(parents=True, exist_ok=True)
    return path


def copy_tree(src: Path, dst: Path, ignore_patterns: list[str] | None = None) -> None:
    """Copy directory tree with optional ignore patterns."""
    ignore = shutil.ignore_patterns(*ignore_patterns) if ignore_patterns else None
    shutil.copytree(src, dst, ignore=ignore, dirs_exist_ok=True)


def atomic_write(path: Path, content: str) -> None:
    """Write file atomically."""
    import tempfile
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
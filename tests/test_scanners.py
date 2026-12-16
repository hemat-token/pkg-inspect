"""Tests for pkg-inspect scanners."""

from __future__ import annotations

import tempfile
from pathlib import Path

from pkg_inspect.scanners import ManifestScanner
from pkg_inspect.models import Ecosystem


def create_test_project(tmpdir: Path, files: dict[str, str]) -> Path:
    """Create a test project with given files."""
    project_dir = tmpdir / "test_project"
    project_dir.mkdir()
    for filename, content in files.items():
        file_path = project_dir / filename
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content)
    return project_dir


def test_detect_python_ecosystem():
    """Test Python ecosystem detection."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "requirements.txt": "requests==2.28.0\n",
            "pyproject.toml": "[project]\nname = 'test'\n",
        })
        scanner = ManifestScanner(project)
        ecosystems = scanner.detect_ecosystems()
        assert Ecosystem.PYTHON in ecosystems


def test_detect_javascript_ecosystem():
    """Test JavaScript ecosystem detection."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "package.json": '{"name": "test", "dependencies": {"express": "^4.18.0"}}',
        })
        scanner = ManifestScanner(project)
        ecosystems = scanner.detect_ecosystems()
        assert Ecosystem.JAVASCRIPT in ecosystems


def test_detect_multiple_ecosystems():
    """Test detection of multiple ecosystems."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "requirements.txt": "requests==2.28.0\n",
            "package.json": '{"name": "test", "dependencies": {"express": "^4.18.0"}}',
            "Cargo.toml": '[package]\nname = "test"\n',
        })
        scanner = ManifestScanner(project)
        ecosystems = scanner.detect_ecosystems()
        assert Ecosystem.PYTHON in ecosystems
        assert Ecosystem.JAVASCRIPT in ecosystems
        assert Ecosystem.RUST in ecosystems


def test_parse_requirements_txt():
    """Test parsing requirements.txt."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "requirements.txt": "requests==2.28.0\nnumpy>=1.20.0\nflask\n# comment\n",
        })
        scanner = ManifestScanner(project)
        deps = scanner._parse_requirements(project / "requirements.txt")
        assert len(deps) == 3
        assert deps[0]["name"] == "requests"
        assert deps[0]["version_constraint"] == "==2.28.0"
        assert deps[1]["name"] == "numpy"
        assert deps[1]["version_constraint"] == ">=1.20.0"
        assert deps[2]["name"] == "flask"
        assert deps[2]["version_constraint"] == ""


def test_parse_pyproject_toml():
    """Test parsing pyproject.toml."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "pyproject.toml": """[project]
name = "test"
dependencies = [
    "requests>=2.28.0",
    "numpy==1.24.0",
]
optional-dependencies = { dev = ["pytest>=7.0.0"] }
""",
        })
        scanner = ManifestScanner(project)
        deps = scanner._parse_pyproject_toml(project / "pyproject.toml")
        # Should find requests and numpy
        names = [d["name"] for d in deps]
        assert "requests" in names
        assert "numpy" in names


def test_parse_package_json():
    """Test parsing package.json."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "package.json": """{
    "name": "test",
    "dependencies": {
        "express": "^4.18.0",
        "lodash": "4.17.21"
    },
    "devDependencies": {
        "jest": "^29.0.0"
    }
}""",
        })
        scanner = ManifestScanner(project)
        deps = scanner._scan_npm()
        names = [d["name"] for d in deps]
        assert "express" in names
        assert "lodash" in names
        assert "jest" in names
        # Check types
        express = next(d for d in deps if d["name"] == "express")
        assert express["type"] == "direct"
        jest = next(d for d in deps if d["name"] == "jest")
        assert jest["type"] == "development"


def test_parse_cargo_toml():
    """Test parsing Cargo.toml."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "Cargo.toml": """[package]
name = "test"
version = "0.1.0"

[dependencies]
serde = "1.0"
tokio = { version = "1.0", features = ["full"] }

[dev-dependencies]
tempfile = "3.0"
""",
        })
        scanner = ManifestScanner(project)
        deps = scanner._scan_rust()
        names = [d["name"] for d in deps]
        assert "serde" in names
        assert "tokio" in names
        assert "tempfile" in names
        tempfile_dep = next(d for d in deps if d["name"] == "tempfile")
        assert tempfile_dep["type"] == "development"


def test_parse_go_mod():
    """Test parsing go.mod."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "go.mod": """module example.com/test

go 1.21

require (
    github.com/gin-gonic/gin v1.9.0
    golang.org/x/text v0.14.0
)
""",
        })
        scanner = ManifestScanner(project)
        deps = scanner._scan_go()
        names = [d["name"] for d in deps]
        assert "github.com/gin-gonic/gin" in names
        assert "golang.org/x/text" in names


def test_parse_composer_json():
    """Test parsing composer.json."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "composer.json": """{
    "name": "test/app",
    "require": {
        "monolog/monolog": "^2.0",
        "symfony/http-client": "^6.0"
    },
    "require-dev": {
        "phpunit/phpunit": "^10.0"
    }
}""",
        })
        scanner = ManifestScanner(project)
        deps = scanner._scan_php()
        names = [d["name"] for d in deps]
        assert "monolog/monolog" in names
        assert "symfony/http-client" in names
        assert "phpunit/phpunit" in names
        phpunit = next(d for d in deps if d["name"] == "phpunit/phpunit")
        assert phpunit["type"] == "development"


def test_parse_gemfile():
    """Test parsing Gemfile."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "Gemfile": """source 'https://rubygems.org'

gem 'rails', '~> 7.0'
gem 'pg', '>= 1.0'
gem 'puma', '~> 5.0'

group :development do
  gem 'pry'
end
""",
        })
        scanner = ManifestScanner(project)
        deps = scanner._scan_ruby()
        names = [d["name"] for d in deps]
        assert "rails" in names
        assert "pg" in names
        assert "puma" in names
        assert "pry" in names


def test_parse_pubspec_yaml():
    """Test parsing pubspec.yaml."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "pubspec.yaml": """name: test
dependencies:
  flutter:
    sdk: flutter
  http: ^0.13.0
  provider: ^6.0.0
dev_dependencies:
  flutter_test:
    sdk: flutter
  mockito: ^5.0.0
""",
        })
        scanner = ManifestScanner(project)
        deps = scanner._scan_dart()
        names = [d["name"] for d in deps]
        assert "http" in names
        assert "provider" in names
        assert "mockito" in names
        # flutter sdk should be skipped
        assert "flutter" not in names


def test_scan_project():
    """Test full project scan."""
    with tempfile.TemporaryDirectory() as tmpdir:
        tmpdir = Path(tmpdir)
        project = create_test_project(tmpdir, {
            "requirements.txt": "requests==2.28.0\n",
            "package.json": '{"name": "test", "dependencies": {"express": "^4.18.0"}}',
        })
        scanner = ManifestScanner(project)
        results = scanner.scan()
        assert Ecosystem.PYTHON in results
        assert Ecosystem.JAVASCRIPT in results
        assert len(results[Ecosystem.PYTHON]) == 1
        assert len(results[Ecosystem.JAVASCRIPT]) == 1
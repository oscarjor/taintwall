"""Tests validating CI, PyPI OIDC publish workflow, action.yml, and packaging metadata."""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_metadata_and_lightweight_dependencies() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data["project"]
    assert project["name"] == "taintwall"
    assert project["version"] == "0.4.0"
    assert project["requires-python"] == ">=3.11"
    # Strictly lightweight: only pydantic + stdlib
    assert project["dependencies"] == ["pydantic>=2.6,<3.0"]
    assert "mlx" in project["optional-dependencies"]
    assert any(dep.startswith("mlx") for dep in project["optional-dependencies"]["mlx"])
    assert project["scripts"]["taintwall"] == "taintwall.cli:main"
    assert project["urls"]["Repository"] == "https://github.com/oscarjor/taintwall"


def test_github_workflows_and_composite_action() -> None:
    ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "ruff check" in ci_text
    assert "ruff format --check" in ci_text
    assert "mypy src" in ci_text
    assert "pytest" in ci_text
    assert "3.11" in ci_text
    assert "3.12" in ci_text

    pub_text = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "id-token: write" in pub_text
    assert "pypa/gh-action-pypi-publish@release/v1" in pub_text
    assert "twine check --strict" in pub_text

    action_text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "using: composite" in action_text
    assert "taintwall scan" in action_text
    assert "verdict" in action_text
    assert "sarif-file" in action_text
    assert "--format sarif" in action_text

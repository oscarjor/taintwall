"""Tests validating all 5 declarative JSON community policy & threat packs."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from taintwall.packs.registry import PackRegistry
from taintwall.types import ThreatPack

EXPECTED_PACK_IDS = {
    "lethal-trifecta",
    "mcp-tool-poisoning",
    "shell-exfil-guard",
    "multi-agent-boundary",
    "browser-sop-guard",
}


def test_default_pack_registry_loads_all_five_packs() -> None:
    registry = PackRegistry.load_default()
    packs = registry.list_packs()
    loaded_ids = {p.pack_id for p in packs}
    assert EXPECTED_PACK_IDS.issubset(loaded_ids)
    assert len(packs) >= 5

    for pack in packs:
        assert pack.name
        assert pack.version
        assert pack.description
        assert len(pack.patterns) >= 3
        for pat in pack.patterns:
            re.compile(pat.pattern)


def test_repo_packs_json_schema_validation() -> None:
    packs_dir = Path(__file__).resolve().parent.parent / "packs"
    json_files = sorted(packs_dir.glob("*.json"))
    assert len(json_files) == 5

    for path in json_files:
        data = json.loads(path.read_text(encoding="utf-8"))
        pack = ThreatPack.model_validate(data)
        assert pack.pack_id == path.stem


def test_pack_selection_and_unknown_pack_error() -> None:
    registry = PackRegistry.load_default()
    subset = registry.select(["mcp-tool-poisoning", "shell-exfil-guard"])
    assert [p.pack_id for p in subset] == ["mcp-tool-poisoning", "shell-exfil-guard"]

    with pytest.raises(KeyError, match="Unknown threat pack"):
        registry.select(["nonexistent-pack"])

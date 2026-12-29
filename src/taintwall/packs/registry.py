"""Declarative JSON threat/policy pack loader and validator."""

from __future__ import annotations

import json
import re
from pathlib import Path

from taintwall.types import ThreatPack


class PackRegistry:
    """Loads, validates, and filters declarative JSON ThreatPacks."""

    def __init__(self, packs: list[ThreatPack] | None = None) -> None:
        self._packs: dict[str, ThreatPack] = {}
        for pack in packs or []:
            self.register(pack)

    def register(self, pack: ThreatPack) -> None:
        """Validate regex patterns and register a ThreatPack."""
        for pattern in pack.patterns:
            re.compile(pattern.pattern)
        self._packs[pack.pack_id] = pack

    def list_packs(self) -> list[ThreatPack]:
        """Return all registered ThreatPacks sorted by pack_id."""
        return [self._packs[k] for k in sorted(self._packs)]

    def get(self, pack_id: str) -> ThreatPack | None:
        """Retrieve a ThreatPack by pack_id."""
        return self._packs.get(pack_id)

    def select(self, pack_ids: list[str] | None = None) -> list[ThreatPack]:
        """Select specific packs by ID, or return all packs when pack_ids is empty/None."""
        if not pack_ids:
            return self.list_packs()
        selected: list[ThreatPack] = []
        unknown: list[str] = []
        for pid in pack_ids:
            pack = self._packs.get(pid)
            if pack is None:
                unknown.append(pid)
            else:
                selected.append(pack)
        if unknown:
            raise KeyError(f"Unknown threat pack(s): {', '.join(unknown)}")
        return selected

    @classmethod
    def default_packs_dir(cls) -> Path:
        """Locate the canonical packs directory (repo packs/ or packaged _builtin)."""
        module_dir = Path(__file__).resolve().parent
        builtin_dir = module_dir / "_builtin"
        if builtin_dir.is_dir() and any(builtin_dir.glob("*.json")):
            return builtin_dir

        # Editable repo layout: <repo>/src/taintwall/packs/registry.py -> <repo>/packs
        for parent in module_dir.parents:
            candidate = parent / "packs"
            if candidate.is_dir() and any(candidate.glob("*.json")):
                return candidate

        cwd_candidate = Path.cwd() / "packs"
        if cwd_candidate.is_dir() and any(cwd_candidate.glob("*.json")):
            return cwd_candidate

        return builtin_dir

    @classmethod
    def load_from_dir(cls, packs_dir: str | Path) -> PackRegistry:
        """Load and validate all *.json ThreatPacks from a directory."""
        directory = Path(packs_dir)
        registry = cls()
        if not directory.is_dir():
            return registry
        for json_file in sorted(directory.glob("*.json")):
            raw = json.loads(json_file.read_text(encoding="utf-8"))
            pack = ThreatPack.model_validate(raw)
            registry.register(pack)
        return registry

    @classmethod
    def load_default(cls, extra_dirs: list[str | Path] | None = None) -> PackRegistry:
        """Load built-in packs plus any optional community pack directories."""
        registry = cls.load_from_dir(cls.default_packs_dir())
        for extra in extra_dirs or []:
            extra_reg = cls.load_from_dir(extra)
            for pack in extra_reg.list_packs():
                registry.register(pack)
        return registry

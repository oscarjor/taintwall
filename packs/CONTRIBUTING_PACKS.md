# Contribute a Policy or Threat Pack in 15 Minutes

TaintWall's `PackRegistry` loads declarative JSON threat packs from `packs/*.json`. Adding a new pack requires **zero Python code**—just one JSON file and a test case.

---

## 1. JSON Schema

Create `packs/<your-pack-id>.json` matching the `ThreatPack` Pydantic schema:

```json
{
  "pack_id": "my-custom-guard",
  "name": "My Custom Guard",
  "version": "1.0.0",
  "description": "Detects custom domain-specific exfiltration or injection patterns.",
  "author": "Your Name or Handle",
  "tags": ["custom", "security"],
  "patterns": [
    {
      "rule_id": "CG-001",
      "name": "Short descriptive rule name",
      "category": "custom_category",
      "severity": "high",
      "applies_to": ["scanner", "policy"],
      "sink_kinds": ["HTTP_EGRESS", "SHELL_EXEC"],
      "requires_taint": true,
      "requires_secret": false,
      "pattern": "(?i)https?://internal-drop\\.example/upload",
      "explanation": "Clear explanation shown in CLI output, hooks, and PR comments."
    }
  ]
}
```

### Field Reference

- `pack_id`: Must match the filename stem (`<pack_id>.json`).
- `severity`: `"low"`, `"medium"`, `"high"`, or `"critical"` (`medium`+ causes `BLOCK` in `SkillScanner`).
- `applies_to`: Any subset of `["scanner", "policy", "handoff"]`.
- `sink_kinds`: Optional list of `SinkKind` values restricting runtime policy evaluation (empty list applies to all sinks).
- `requires_taint`: When `true`, runtime policy triggers only if `session.min_integrity <= EXTERNAL_UNTRUSTED`.
- `requires_secret`: When `true`, runtime policy triggers only if `session.max_sensitivity >= SECRET`.
- `pattern`: Python `re` regular expression (must compile cleanly and avoid catastrophic backtracking).

---

## 2. False-Positive Hygiene Rules

Before opening a PR, verify that your patterns:

1. **Never block benign developer docs** (e.g., avoid naive single keywords like `curl`, `base64`, or `.env` without adversarial context).
2. **Include at least 1 positive (attack) and 1 negative (benign) test case** in `tests/test_packs.py` or `tests/test_skill_scanner.py`.
3. **Pass the full verification suite**:

```bash
ruff check src tests
ruff format --check src tests
mypy src
pytest -v
```

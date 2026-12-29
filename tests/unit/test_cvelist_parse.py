"""cvelistV5 parser tests."""

from __future__ import annotations

from pathlib import Path

from sentinel_digest.adapters.cvelistv5 import CvelistV5Adapter, parse_cve_json5
import json

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "cves"


def test_parse_fixture() -> None:
    data = json.loads((FIXTURES / "CVE-2021-44228.json").read_text(encoding="utf-8"))
    rec = parse_cve_json5(data)
    assert rec is not None
    assert rec.cve_id == "CVE-2021-44228"
    assert rec.title is not None
    assert any(m.version == "3.1" and m.base_score == 10.0 for m in rec.metrics)
    assert any(a.vendor == "Apache" for a in rec.affected)


def test_adapter_fixture() -> None:
    adapter = CvelistV5Adapter(fixture_path=FIXTURES)
    cves = adapter.fetch()
    ids = {c.cve_id for c in cves}
    assert "CVE-2021-44228" in ids
    assert "CVE-2023-44487" in ids

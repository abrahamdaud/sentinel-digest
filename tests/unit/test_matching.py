"""Matching engine tests (offline)."""

from __future__ import annotations

from pathlib import Path

from sentinel_digest.adapters.cvelistv5 import CvelistV5Adapter
from sentinel_digest.matching.engine import match_cves
from sentinel_digest.models.watchlist import AssetCriticality, Watchlist, WatchlistItem

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "cves"


def test_match_log4j() -> None:
    adapter = CvelistV5Adapter(fixture_path=FIXTURES)
    cves = adapter.fetch()
    assert len(cves) >= 1

    wl = Watchlist(
        name="test",
        items=[
            WatchlistItem(
                vendor="Apache",
                product="Log4j",
                versions=["2.14.1"],
                criticality=AssetCriticality.CRITICAL,
                internet_facing=True,
            )
        ],
    )
    matches = match_cves(cves, wl, include_unmatched_kev=False)
    assert any(m.cve.cve_id == "CVE-2021-44228" for m in matches)
    m = next(m for m in matches if m.cve.cve_id == "CVE-2021-44228")
    assert m.confidence in ("pasti", "mungkin")
    assert m.internet_facing is True


def test_no_match() -> None:
    adapter = CvelistV5Adapter(fixture_path=FIXTURES)
    cves = adapter.fetch()
    wl = Watchlist(
        name="test",
        items=[
            WatchlistItem(
                vendor="NonexistentVendorXYZ",
                product="Nothing",
                criticality=AssetCriticality.LOW,
            )
        ],
    )
    matches = match_cves(cves, wl, include_unmatched_kev=False)
    assert matches == []

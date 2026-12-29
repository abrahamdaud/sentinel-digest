"""Scoring engine tests (offline)."""

from __future__ import annotations

from datetime import datetime, timezone

from sentinel_digest.matching.engine import MatchResult
from sentinel_digest.models.cve import CVSSMetric, NormalizedCVE
from sentinel_digest.models.scoring import RiskLevel
from sentinel_digest.models.watchlist import AssetCriticality, WatchlistItem
from sentinel_digest.scoring.config import ScoringConfig
from sentinel_digest.scoring.engine import score_one


def _base_cve(**kwargs: object) -> NormalizedCVE:
    defaults = dict(
        cve_id="CVE-2021-44228",
        title="Log4Shell",
        description="test",
        cvss_v31=CVSSMetric(version="3.1", base_score=10.0, base_severity="CRITICAL"),
        in_kev=True,
        kev_ransomware=True,
        epss_score=0.97,
        epss_percentile=0.99,
        epss_model_version="v2024.01",
    )
    defaults.update(kwargs)
    return NormalizedCVE(**defaults)  # type: ignore[arg-type]


def test_kev_plus_asset_at_least_p1() -> None:
    cve = _base_cve()
    item = WatchlistItem(
        vendor="Apache",
        product="Log4j",
        criticality=AssetCriticality.CRITICAL,
        internet_facing=True,
    )
    match = MatchResult(
        cve=cve,
        matched_items=[item],
        confidence="pasti",
        labels=["Apache/Log4j"],
        internet_facing=True,
        highest_criticality="critical",
    )
    scored = score_one(match, ScoringConfig())
    assert scored.risk_level in (RiskLevel.P0, RiskLevel.P1)
    assert scored.score >= 65
    assert any(r.factor == "KEV" for r in scored.reasons)


def test_empty_data_not_zero() -> None:
    cve = NormalizedCVE(cve_id="CVE-2099-0001", title="unknown")
    match = MatchResult(cve=cve, matched_items=[], confidence="none", labels=["(KEV)"])
    cve.in_kev = True
    scored = score_one(match, ScoringConfig())
    epss_reason = next(r for r in scored.reasons if r.factor == "EPSS")
    assert "belum ada" in epss_reason.detail
    cvss_reason = next(r for r in scored.reasons if r.factor == "CVSS")
    assert "belum ada" in cvss_reason.detail


def test_deadline_from_kev() -> None:
    due = datetime(2026, 1, 15, tzinfo=timezone.utc)
    cve = _base_cve(kev_due_date=due)
    match = MatchResult(
        cve=cve,
        matched_items=[
            WatchlistItem(vendor="Apache", product="Log4j", criticality=AssetCriticality.HIGH)
        ],
        confidence="mungkin",
        labels=["Apache/Log4j"],
        internet_facing=False,
        highest_criticality="high",
    )
    scored = score_one(match, ScoringConfig())
    assert scored.deadline == due

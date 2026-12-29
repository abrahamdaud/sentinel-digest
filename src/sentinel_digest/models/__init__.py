"""Shared Pydantic models."""

from sentinel_digest.models.cve import (
    AffectedProduct,
    CVERecord,
    CVSSMetric,
    NormalizedCVE,
    Reference,
)
from sentinel_digest.models.epss import EPSSScore
from sentinel_digest.models.kev import KEVEntry
from sentinel_digest.models.scoring import RiskLevel, ScoredCVE
from sentinel_digest.models.watchlist import AssetCriticality, Watchlist, WatchlistItem

__all__ = [
    "AffectedProduct",
    "CVERecord",
    "CVSSMetric",
    "NormalizedCVE",
    "Reference",
    "EPSSScore",
    "KEVEntry",
    "RiskLevel",
    "ScoredCVE",
    "AssetCriticality",
    "Watchlist",
    "WatchlistItem",
]

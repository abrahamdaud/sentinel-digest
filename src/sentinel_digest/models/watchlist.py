"""Watchlist configuration models."""

from __future__ import annotations

from enum import StrEnum
from typing import Optional

from pydantic import BaseModel, Field


class AssetCriticality(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class WatchlistItem(BaseModel):
    vendor: str
    product: str
    versions: list[str] = Field(default_factory=list)
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    internet_facing: bool = False
    notes: Optional[str] = None
    cpes: list[str] = Field(default_factory=list)
    purls: list[str] = Field(default_factory=list)


class Watchlist(BaseModel):
    name: str = "default"
    items: list[WatchlistItem] = Field(default_factory=list)
    default_criticality: AssetCriticality = AssetCriticality.MEDIUM
    include_unmatched_kev: bool = True

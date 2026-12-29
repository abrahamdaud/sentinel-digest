"""Risk scoring models."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Optional

from pydantic import BaseModel, Field

from sentinel_digest.models.cve import NormalizedCVE


class RiskLevel(StrEnum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class Action(StrEnum):
    PATCH_NOW = "Patch sekarang"
    SCHEDULE = "Jadwalkan"
    MONITOR = "Pantau"
    INFO = "Informasional"


class ScoreReason(BaseModel):
    factor: str
    detail: str
    weight: float = 0.0
    contribution: float = 0.0


class ScoredCVE(BaseModel):
    cve: NormalizedCVE
    risk_level: RiskLevel
    action: Action
    deadline: Optional[datetime] = None
    score: float = 0.0
    reasons: list[ScoreReason] = Field(default_factory=list)
    matched_assets: list[str] = Field(default_factory=list)
    match_confidence: str = "none"
    internet_facing_match: bool = False
    asset_criticality: Optional[str] = None

    def summary_id(self) -> str:
        return f"{self.cve.cve_id} [{self.risk_level}]"

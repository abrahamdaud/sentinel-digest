"""Load scoring weights from scoring.yaml."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel


class ScoringConfig(BaseModel):
    kev_base: float = 40.0
    kev_ransomware_bonus: float = 15.0
    epss_weight: float = 25.0
    epss_spike_bonus: float = 10.0
    cvss_weight: float = 20.0
    internet_facing_bonus: float = 15.0
    critical_asset_bonus: float = 15.0
    high_asset_bonus: float = 8.0
    public_poc_bonus: float = 10.0
    match_pasti_bonus: float = 5.0
    p0_threshold: float = 85.0
    p1_threshold: float = 65.0
    p2_threshold: float = 45.0
    p3_threshold: float = 25.0
    kev_plus_asset_min_level: str = "P1"


def load_scoring_config(path: Optional[Path] = None) -> ScoringConfig:
    if path is None:
        candidates = [
            Path("config/scoring.yaml"),
            Path(__file__).resolve().parents[3] / "config" / "scoring.yaml",
        ]
        for c in candidates:
            if c.exists():
                path = c
                break
    if path is None or not path.exists():
        return ScoringConfig()

    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return ScoringConfig(**{k: v for k, v in data.items() if k in ScoringConfig.model_fields})

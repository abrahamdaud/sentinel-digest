"""FIRST EPSS models."""

from __future__ import annotations

from datetime import date, datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class EPSSScore(BaseModel):
    cve_id: str
    epss: float = Field(ge=0.0, le=1.0)
    percentile: float = Field(ge=0.0, le=1.0)
    score_date: Optional[date] = None
    model_version: Optional[str] = None  # always store; never compare across versions
    fetched_at: Optional[datetime] = None

    @field_validator("cve_id")
    @classmethod
    def normalize_cve_id(cls, v: str) -> str:
        return v.strip().upper()

"""CISA KEV models."""

from __future__ import annotations

from datetime import date, datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class KEVEntry(BaseModel):
    cve_id: str
    vendor_project: Optional[str] = None
    product: Optional[str] = None
    vulnerability_name: Optional[str] = None
    date_added: Optional[date] = None
    short_description: Optional[str] = None
    required_action: Optional[str] = None
    due_date: Optional[date] = None
    known_ransomware_campaign_use: Optional[str] = None
    notes: Optional[str] = None
    cwes: list[str] = Field(default_factory=list)

    @field_validator("cve_id")
    @classmethod
    def normalize_cve_id(cls, v: str) -> str:
        return v.strip().upper()

    @property
    def is_ransomware(self) -> bool:
        return (self.known_ransomware_campaign_use or "").lower() == "known"

    def due_datetime(self) -> Optional[datetime]:
        if self.due_date is None:
            return None
        return datetime.combine(self.due_date, datetime.min.time())

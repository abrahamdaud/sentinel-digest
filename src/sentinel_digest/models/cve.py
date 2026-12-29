"""CVE data models (normalized from cvelistV5 / NVD)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class Reference(BaseModel):
    url: str
    name: Optional[str] = None
    tags: list[str] = Field(default_factory=list)


class CVSSMetric(BaseModel):
    version: str
    vector: Optional[str] = None
    base_score: Optional[float] = None
    base_severity: Optional[str] = None
    source: Optional[str] = None


class AffectedProduct(BaseModel):
    vendor: Optional[str] = None
    product: Optional[str] = None
    versions: list[str] = Field(default_factory=list)
    cpes: list[str] = Field(default_factory=list)
    purls: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    status: Optional[str] = None


class CVERecord(BaseModel):
    cve_id: str
    state: Optional[str] = None
    date_published: Optional[datetime] = None
    date_updated: Optional[datetime] = None
    title: Optional[str] = None
    descriptions: dict[str, str] = Field(default_factory=dict)
    affected: list[AffectedProduct] = Field(default_factory=list)
    metrics: list[CVSSMetric] = Field(default_factory=list)
    references: list[Reference] = Field(default_factory=list)
    cna: Optional[str] = None
    containers_raw: dict[str, Any] = Field(default_factory=dict)

    @field_validator("cve_id")
    @classmethod
    def normalize_cve_id(cls, v: str) -> str:
        return v.strip().upper()


class NormalizedCVE(BaseModel):
    cve_id: str
    title: Optional[str] = None
    description: Optional[str] = None
    state: Optional[str] = None
    date_published: Optional[datetime] = None
    date_updated: Optional[datetime] = None
    vendors: list[str] = Field(default_factory=list)
    products: list[str] = Field(default_factory=list)
    affected: list[AffectedProduct] = Field(default_factory=list)
    cvss_v31: Optional[CVSSMetric] = None
    cvss_v40: Optional[CVSSMetric] = None
    cvss_v2: Optional[CVSSMetric] = None
    references: list[Reference] = Field(default_factory=list)
    cna: Optional[str] = None
    source: str = "cvelistV5"
    fetched_at: Optional[datetime] = None
    in_kev: bool = False
    kev_due_date: Optional[datetime] = None
    kev_ransomware: Optional[bool] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    epss_model_version: Optional[str] = None
    has_public_poc: Optional[bool] = None
    poc_references: list[str] = Field(default_factory=list)

    @field_validator("cve_id")
    @classmethod
    def normalize_cve_id(cls, v: str) -> str:
        return v.strip().upper()

    @property
    def primary_cvss(self) -> Optional[CVSSMetric]:
        return self.cvss_v40 or self.cvss_v31 or self.cvss_v2

    @property
    def primary_score(self) -> Optional[float]:
        m = self.primary_cvss
        return m.base_score if m else None

    @property
    def primary_severity(self) -> Optional[str]:
        m = self.primary_cvss
        return m.base_severity if m else None

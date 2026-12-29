"""Base adapter interface with health tracking."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Generic, Optional, TypeVar

from pydantic import BaseModel

T = TypeVar("T")


class HealthStatus(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    STALE = "stale"
    FAILED = "failed"
    UNKNOWN = "unknown"


class AdapterHealth(BaseModel):
    name: str
    status: HealthStatus = HealthStatus.UNKNOWN
    last_success: Optional[datetime] = None
    last_attempt: Optional[datetime] = None
    message: Optional[str] = None
    records: int = 0
    latency_ms: Optional[float] = None

    def mark_success(self, records: int = 0, latency_ms: Optional[float] = None) -> None:
        now = datetime.now(timezone.utc)
        self.status = HealthStatus.HEALTHY
        self.last_success = now
        self.last_attempt = now
        self.records = records
        self.latency_ms = latency_ms
        self.message = None

    def mark_failed(self, message: str) -> None:
        self.status = HealthStatus.FAILED
        self.last_attempt = datetime.now(timezone.utc)
        self.message = message

    def mark_stale(self, message: str = "data basi") -> None:
        self.status = HealthStatus.STALE
        self.message = message


class BaseAdapter(ABC, Generic[T]):
    """Abstract adapter: one source, incremental-friendly, never crashes the pipeline."""

    name: str = "base"

    def __init__(self) -> None:
        self.health = AdapterHealth(name=self.name)

    @abstractmethod
    def fetch(self, **kwargs: Any) -> list[T]:
        """Fetch and return normalized records. Must not raise on soft failures."""
        ...

    def safe_fetch(self, **kwargs: Any) -> list[T]:
        """Wrapper that never propagates exceptions; updates health instead."""
        import time

        start = time.perf_counter()
        try:
            result = self.fetch(**kwargs)
            latency = (time.perf_counter() - start) * 1000
            self.health.mark_success(records=len(result), latency_ms=latency)
            return result
        except Exception as exc:  # noqa: BLE001 — intentional isolation
            self.health.mark_failed(str(exc))
            return []

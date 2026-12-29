"""FIRST EPSS adapter (API v1). Always stores model version; never compare across versions."""

from __future__ import annotations

import logging
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sentinel_digest.adapters.base import BaseAdapter
from sentinel_digest.models.epss import EPSSScore
from sentinel_digest.utils.http import get_json

logger = logging.getLogger(__name__)

EPSS_API = "https://api.first.org/data/v1/epss"


class EPSSAdapter(BaseAdapter[EPSSScore]):
    name = "first_epss"

    def __init__(self, cache_dir: Optional[Path] = None) -> None:
        super().__init__()
        self.cache_dir = cache_dir or Path(".cache/epss")
        self.cache_dir.mkdir(parents=True, exist_ok=True)

    def fetch_for_cves(self, cve_ids: list[str], *, batch_size: int = 100) -> list[EPSSScore]:
        """Fetch EPSS for a list of CVE IDs (preferred path for matching pipeline)."""
        results: list[EPSSScore] = []
        now = datetime.now(timezone.utc)

        for i in range(0, len(cve_ids), batch_size):
            batch = cve_ids[i : i + batch_size]
            if not batch:
                continue
            params = {"cve": ",".join(batch)}
            try:
                body, _, _ = get_json(EPSS_API, params=params)
            except Exception as exc:  # noqa: BLE001
                logger.warning("EPSS batch failed: %s", exc)
                continue

            if not body or body.get("status") != "OK":
                continue

            model_version = None
            if isinstance(body.get("version"), str):
                model_version = body.get("version")
            data = body.get("data") or []
            for item in data:
                try:
                    cve = item.get("cve")
                    if not cve:
                        continue
                    epss_val = float(item.get("epss", 0))
                    pct = float(item.get("percentile", 0))
                    d = item.get("date")
                    score_date = date.fromisoformat(d[:10]) if d else None
                    results.append(
                        EPSSScore(
                            cve_id=cve,
                            epss=epss_val,
                            percentile=pct,
                            score_date=score_date,
                            model_version=model_version or item.get("model_version"),
                            fetched_at=now,
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Skipping bad EPSS row: %s", exc)

        return results

    def fetch(self, **kwargs: Any) -> list[EPSSScore]:
        """Default fetch: if cve_ids provided use them; otherwise return empty."""
        cve_ids: list[str] = kwargs.get("cve_ids") or []
        if not cve_ids:
            logger.info("EPSS fetch called without cve_ids — returning empty (driven by pipeline)")
            return []
        return self.fetch_for_cves(cve_ids)

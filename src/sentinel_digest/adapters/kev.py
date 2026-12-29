"""CISA Known Exploited Vulnerabilities (KEV) adapter."""

from __future__ import annotations

import logging
from datetime import date
from pathlib import Path
from typing import Any, Optional

from sentinel_digest.adapters.base import BaseAdapter
from sentinel_digest.models.kev import KEVEntry
from sentinel_digest.utils.http import get_json

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = (
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/"
    "known_exploited_vulnerabilities.json"
)


def _parse_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    try:
        return date.fromisoformat(value[:10])
    except ValueError:
        return None


class KEVAdapter(BaseAdapter[KEVEntry]):
    name = "cisa_kev"

    def __init__(self, cache_dir: Optional[Path] = None) -> None:
        super().__init__()
        self.cache_dir = cache_dir or Path(".cache/kev")
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._etag_path = self.cache_dir / "etag.txt"
        self._data_path = self.cache_dir / "kev.json"

    def _load_etag(self) -> Optional[str]:
        if self._etag_path.exists():
            return self._etag_path.read_text(encoding="utf-8").strip() or None
        return None

    def _save_etag(self, etag: Optional[str]) -> None:
        if etag:
            self._etag_path.write_text(etag, encoding="utf-8")

    def _parse_entries(self, payload: dict[str, Any]) -> list[KEVEntry]:
        vulnerabilities = payload.get("vulnerabilities") or []
        entries: list[KEVEntry] = []
        for item in vulnerabilities:
            try:
                cve_id = item.get("cveID") or item.get("cve_id")
                if not cve_id:
                    continue
                entries.append(
                    KEVEntry(
                        cve_id=cve_id,
                        vendor_project=item.get("vendorProject") or item.get("vendor_project"),
                        product=item.get("product"),
                        vulnerability_name=item.get("vulnerabilityName")
                        or item.get("vulnerability_name"),
                        date_added=_parse_date(item.get("dateAdded") or item.get("date_added")),
                        short_description=item.get("shortDescription")
                        or item.get("short_description"),
                        required_action=item.get("requiredAction") or item.get("required_action"),
                        due_date=_parse_date(item.get("dueDate") or item.get("due_date")),
                        known_ransomware_campaign_use=item.get("knownRansomwareCampaignUse")
                        or item.get("known_ransomware_campaign_use"),
                        notes=item.get("notes"),
                        cwes=item.get("cwes") or [],
                    )
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("Skipping malformed KEV entry: %s", exc)
        return entries

    def fetch(self, **kwargs: Any) -> list[KEVEntry]:
        etag = self._load_etag()
        payload: Optional[dict[str, Any]] = None
        new_etag: Optional[str] = None

        for url in (KEV_URL, KEV_MIRROR):
            try:
                body, new_etag, status = get_json(url, etag=etag)
                if status == 304:
                    logger.info("KEV not modified (304), using cache")
                    if self._data_path.exists():
                        import json

                        payload = json.loads(self._data_path.read_text(encoding="utf-8"))
                    break
                if body is not None:
                    payload = body
                    import json

                    self._data_path.write_text(
                        json.dumps(payload, ensure_ascii=False), encoding="utf-8"
                    )
                    self._save_etag(new_etag)
                    break
            except Exception as exc:  # noqa: BLE001
                logger.warning("KEV fetch from %s failed: %s", url, exc)
                continue

        if payload is None:
            if self._data_path.exists():
                import json

                logger.warning("Using stale KEV cache")
                self.health.mark_stale("menggunakan cache lokal (sumber gagal)")
                payload = json.loads(self._data_path.read_text(encoding="utf-8"))
            else:
                raise RuntimeError("KEV fetch failed and no cache available")

        return self._parse_entries(payload)

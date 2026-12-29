"""cvelistV5 adapter — official CVE List in JSON 5 format."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sentinel_digest.adapters.base import BaseAdapter
from sentinel_digest.models.cve import (
    AffectedProduct,
    CVERecord,
    CVSSMetric,
    NormalizedCVE,
    Reference,
)

logger = logging.getLogger(__name__)
CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        v = value.replace("Z", "+00:00")
        return datetime.fromisoformat(v)
    except ValueError:
        try:
            return datetime.strptime(value[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            return None


def _extract_metrics(containers: dict[str, Any]) -> list[CVSSMetric]:
    metrics: list[CVSSMetric] = []
    for container_name, container in containers.items():
        if not isinstance(container, dict):
            continue
        for m in container.get("metrics") or []:
            if not isinstance(m, dict):
                continue
            if "cvssV3_1" in m:
                cv = m["cvssV3_1"]
                metrics.append(
                    CVSSMetric(
                        version="3.1",
                        vector=cv.get("vectorString"),
                        base_score=cv.get("baseScore"),
                        base_severity=cv.get("baseSeverity"),
                        source=container_name,
                    )
                )
            if "cvssV4_0" in m:
                cv = m["cvssV4_0"]
                metrics.append(
                    CVSSMetric(
                        version="4.0",
                        vector=cv.get("vectorString"),
                        base_score=cv.get("baseScore"),
                        base_severity=cv.get("baseSeverity"),
                        source=container_name,
                    )
                )
    return metrics


def _extract_affected(containers: dict[str, Any]) -> list[AffectedProduct]:
    affected: list[AffectedProduct] = []
    for container in containers.values():
        if not isinstance(container, dict):
            continue
        for a in container.get("affected") or []:
            if not isinstance(a, dict):
                continue
            versions: list[str] = []
            for v in a.get("versions") or []:
                if isinstance(v, dict):
                    ver = v.get("version") or v.get("lessThan") or v.get("lessThanOrEqual")
                    if ver and ver != "n/a":
                        versions.append(str(ver))
                elif isinstance(v, str):
                    versions.append(v)
            cpes = [c for c in (a.get("cpes") or []) if isinstance(c, str)]
            affected.append(
                AffectedProduct(
                    vendor=a.get("vendor"),
                    product=a.get("product"),
                    versions=versions,
                    cpes=cpes,
                    platforms=a.get("platforms") or [],
                    status=a.get("defaultStatus") or a.get("status"),
                )
            )
    return affected


def _extract_references(containers: dict[str, Any]) -> list[Reference]:
    refs: list[Reference] = []
    seen: set[str] = set()
    for container in containers.values():
        if not isinstance(container, dict):
            continue
        for r in container.get("references") or []:
            if not isinstance(r, dict):
                continue
            url = r.get("url")
            if not url or url in seen:
                continue
            seen.add(url)
            refs.append(Reference(url=url, name=r.get("name"), tags=r.get("tags") or []))
    return refs


def parse_cve_json5(data: dict[str, Any]) -> Optional[CVERecord]:
    cve_meta = data.get("cveMetadata") or {}
    cve_id = cve_meta.get("cveId")
    if not cve_id or not CVE_ID_RE.match(cve_id):
        return None
    containers = data.get("containers") or {}
    descriptions: dict[str, str] = {}
    title = None
    cna_name = None
    cna = containers.get("cna") or {}
    if isinstance(cna, dict):
        cna_name = (cna.get("providerMetadata") or {}).get("shortName")
        for d in cna.get("descriptions") or []:
            if isinstance(d, dict) and d.get("lang") and d.get("value"):
                descriptions[d["lang"]] = d["value"]
        title = cna.get("title")
    return CVERecord(
        cve_id=cve_id,
        state=cve_meta.get("state"),
        date_published=_parse_dt(cve_meta.get("datePublished")),
        date_updated=_parse_dt(cve_meta.get("dateUpdated")),
        title=title,
        descriptions=descriptions,
        affected=_extract_affected(containers),
        metrics=_extract_metrics(containers),
        references=_extract_references(containers),
        cna=cna_name,
        containers_raw={k: "present" for k in containers},
    )


def to_normalized(rec: CVERecord) -> NormalizedCVE:
    vendors: list[str] = []
    products: list[str] = []
    for a in rec.affected:
        if a.vendor and a.vendor.lower() not in ("n/a", "unknown"):
            vendors.append(a.vendor)
        if a.product and a.product.lower() not in ("n/a", "unknown"):
            products.append(a.product)
    cvss_v31 = next((m for m in rec.metrics if m.version == "3.1"), None)
    cvss_v40 = next((m for m in rec.metrics if m.version == "4.0"), None)
    cvss_v2 = next((m for m in rec.metrics if m.version == "2.0"), None)
    desc = rec.descriptions.get("en") or next(iter(rec.descriptions.values()), None)
    return NormalizedCVE(
        cve_id=rec.cve_id,
        title=rec.title,
        description=desc,
        state=rec.state,
        date_published=rec.date_published,
        date_updated=rec.date_updated,
        vendors=list(dict.fromkeys(vendors)),
        products=list(dict.fromkeys(products)),
        affected=rec.affected,
        cvss_v31=cvss_v31,
        cvss_v40=cvss_v40,
        cvss_v2=cvss_v2,
        references=rec.references,
        cna=rec.cna,
        source="cvelistV5",
        fetched_at=datetime.now(timezone.utc),
    )


class CvelistV5Adapter(BaseAdapter[NormalizedCVE]):
    name = "cvelistV5"

    def __init__(
        self,
        local_path: Optional[Path] = None,
        fixture_path: Optional[Path] = None,
    ) -> None:
        super().__init__()
        self.local_path = local_path
        self.fixture_path = fixture_path

    def _iter_json_files(self, root: Path, *, years: Optional[list[int]] = None) -> list[Path]:
        files: list[Path] = []
        cves_dir = root / "cves" if (root / "cves").exists() else root
        if not cves_dir.exists():
            return files
        for yd in sorted(cves_dir.iterdir(), reverse=True):
            if not yd.is_dir():
                continue
            if years and yd.name.isdigit() and int(yd.name) not in years:
                continue
            files.extend(yd.rglob("CVE-*.json"))
        return files

    def fetch(self, **kwargs: Any) -> list[NormalizedCVE]:
        years: Optional[list[int]] = kwargs.get("years")
        limit: Optional[int] = kwargs.get("limit")
        records: list[NormalizedCVE] = []

        if self.fixture_path and self.fixture_path.exists():
            paths = (
                list(self.fixture_path.rglob("*.json"))
                if self.fixture_path.is_dir()
                else [self.fixture_path]
            )
            for p in paths:
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    rec = parse_cve_json5(data)
                    if rec:
                        records.append(to_normalized(rec))
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Fixture parse error %s: %s", p, exc)
            return records

        if self.local_path and self.local_path.exists():
            paths = self._iter_json_files(self.local_path, years=years)
            if limit:
                paths = paths[:limit]
            for p in paths:
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    rec = parse_cve_json5(data)
                    if rec and (rec.state or "").upper() != "REJECTED":
                        records.append(to_normalized(rec))
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Skip %s: %s", p, exc)
            return records

        logger.warning(
            "cvelistV5: no local_path or fixture. Clone CVEProject/cvelistV5 or use fixtures."
        )
        raise RuntimeError(
            "cvelistV5 requires local_path to a clone of CVEProject/cvelistV5 "
            "or fixture_path for offline/testing"
        )

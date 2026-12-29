"""End-to-end pipeline: ingest → normalize → correlate → score → publish."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from sentinel_digest.adapters.base import AdapterHealth
from sentinel_digest.adapters.cvelistv5 import CvelistV5Adapter
from sentinel_digest.adapters.epss import EPSSAdapter
from sentinel_digest.adapters.kev import KEVAdapter
from sentinel_digest.digest.generator import generate_digest
from sentinel_digest.matching.engine import match_cves
from sentinel_digest.models.cve import NormalizedCVE
from sentinel_digest.models.scoring import ScoredCVE
from sentinel_digest.models.watchlist import Watchlist
from sentinel_digest.scoring.config import load_scoring_config
from sentinel_digest.scoring.engine import score_matches

logger = logging.getLogger(__name__)


def load_watchlist(path: Optional[Path] = None, yaml_text: Optional[str] = None) -> Watchlist:
    if yaml_text:
        data = yaml.safe_load(yaml_text) or {}
        return Watchlist(**data)
    if path is None:
        for c in [Path("config/watchlist.yaml"), Path("config/watchlist.example.yaml")]:
            if c.exists():
                path = c
                break
    if path is None or not path.exists():
        logger.warning("No watchlist found — using empty list")
        return Watchlist(name="empty", items=[])
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return Watchlist(**data)


def enrich_with_kev(cves: list[NormalizedCVE], kev_adapter: KEVAdapter) -> list[NormalizedCVE]:
    kev_entries = kev_adapter.safe_fetch()
    kev_map = {e.cve_id: e for e in kev_entries}
    for cve in cves:
        entry = kev_map.get(cve.cve_id)
        if entry:
            cve.in_kev = True
            cve.kev_due_date = entry.due_datetime()
            cve.kev_ransomware = entry.is_ransomware
    return cves


def enrich_with_epss(cves: list[NormalizedCVE], epss_adapter: EPSSAdapter) -> list[NormalizedCVE]:
    ids = [c.cve_id for c in cves]
    if not ids:
        return cves
    scores = epss_adapter.safe_fetch(cve_ids=ids)
    score_map = {s.cve_id: s for s in scores}
    for cve in cves:
        s = score_map.get(cve.cve_id)
        if s:
            cve.epss_score = s.epss
            cve.epss_percentile = s.percentile
            cve.epss_model_version = s.model_version
    return cves


def run_pipeline(
    *,
    watchlist_path: Optional[Path] = None,
    watchlist_yaml: Optional[str] = None,
    cvelist_path: Optional[Path] = None,
    fixture_path: Optional[Path] = None,
    years: Optional[list[int]] = None,
    limit: Optional[int] = None,
    output_dir: Optional[Path] = None,
    scoring_path: Optional[Path] = None,
) -> dict[str, Any]:
    health: list[AdapterHealth] = []
    output_dir = output_dir or Path("output")
    output_dir.mkdir(parents=True, exist_ok=True)

    watchlist = load_watchlist(watchlist_path, watchlist_yaml)

    cve_adapter = CvelistV5Adapter(local_path=cvelist_path, fixture_path=fixture_path)
    cves = cve_adapter.safe_fetch(years=years, limit=limit)
    health.append(cve_adapter.health)

    kev_adapter = KEVAdapter()
    cves = enrich_with_kev(cves, kev_adapter)
    health.append(kev_adapter.health)

    matches = match_cves(cves, watchlist, include_unmatched_kev=watchlist.include_unmatched_kev)
    matched_ids = {m.cve.cve_id for m in matches}
    relevant = [c for c in cves if c.cve_id in matched_ids or c.in_kev]

    epss_adapter = EPSSAdapter()
    relevant = enrich_with_epss(relevant, epss_adapter)
    health.append(epss_adapter.health)

    enrich_map = {c.cve_id: c for c in relevant}
    for m in matches:
        if m.cve.cve_id in enrich_map:
            m.cve = enrich_map[m.cve.cve_id]

    cfg = load_scoring_config(scoring_path)
    scored: list[ScoredCVE] = score_matches(matches, cfg)

    md, html = generate_digest(scored, health=health)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d")
    md_path = output_dir / f"digest_{ts}.md"
    html_path = output_dir / f"digest_{ts}.html"
    md_path.write_text(md, encoding="utf-8")
    html_path.write_text(html, encoding="utf-8")
    (output_dir / "digest_latest.md").write_text(md, encoding="utf-8")
    (output_dir / "digest_latest.html").write_text(html, encoding="utf-8")

    return {
        "scored": scored,
        "health": health,
        "markdown_path": md_path,
        "html_path": html_path,
        "total_cves_ingested": len(cves),
        "matched": len(matches),
        "scored_count": len(scored),
        "watchlist_items": len(watchlist.items),
    }

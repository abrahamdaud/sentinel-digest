"""Simple but explainable matching of CVEs against watchlist items."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from packaging.version import InvalidVersion, Version

from sentinel_digest.models.cve import NormalizedCVE
from sentinel_digest.models.watchlist import Watchlist, WatchlistItem


def _norm(s: Optional[str]) -> str:
    if not s:
        return ""
    return re.sub(r"[^a-z0-9]+", "", s.lower())


def _version_in_range(asset_versions: list[str], affected_versions: list[str]) -> bool:
    if not asset_versions or not affected_versions:
        return True
    for av in asset_versions:
        try:
            av_v = Version(av.lstrip("vV"))
        except InvalidVersion:
            if any(av in ev or ev in av for ev in affected_versions):
                return True
            continue
        for ev in affected_versions:
            try:
                if av_v == Version(ev.lstrip("vV")):
                    return True
            except InvalidVersion:
                if av in ev or ev in av:
                    return True
    return False


@dataclass
class MatchResult:
    cve: NormalizedCVE
    matched_items: list[WatchlistItem] = field(default_factory=list)
    confidence: str = "none"
    labels: list[str] = field(default_factory=list)
    internet_facing: bool = False
    highest_criticality: Optional[str] = None


def _match_item(cve: NormalizedCVE, item: WatchlistItem) -> tuple[bool, str]:
    nv = _norm(item.vendor)
    np = _norm(item.product)

    vendor_hit = any(nv and (nv in _norm(v) or _norm(v) in nv) for v in cve.vendors) if nv else False
    product_hit = any(np and (np in _norm(p) or _norm(p) in np) for p in cve.products) if np else False

    if not vendor_hit or not product_hit:
        for a in cve.affected:
            if nv and _norm(a.vendor) and (nv in _norm(a.vendor) or _norm(a.vendor) in nv):
                vendor_hit = True
            if np and _norm(a.product) and (np in _norm(a.product) or _norm(a.product) in np):
                product_hit = True

    cpe_hit = False
    if item.cpes:
        for wanted in item.cpes:
            wn = _norm(wanted)
            for a in cve.affected:
                for c in a.cpes:
                    if wn and wn in _norm(c):
                        cpe_hit = True
                        break

    if not (vendor_hit and product_hit) and not cpe_hit:
        return False, "none"

    affected_versions: list[str] = []
    for a in cve.affected:
        affected_versions.extend(a.versions)

    if not item.versions:
        conf = "pasti" if cpe_hit else "mungkin"
        return True, conf

    if _version_in_range(item.versions, affected_versions):
        return True, "pasti" if (cpe_hit or affected_versions) else "mungkin"

    return True, "mungkin"


def match_cves(
    cves: list[NormalizedCVE],
    watchlist: Watchlist,
    *,
    include_unmatched_kev: bool = True,
) -> list[MatchResult]:
    results: list[MatchResult] = []

    for cve in cves:
        matched_items: list[WatchlistItem] = []
        labels: list[str] = []
        confidences: list[str] = []
        internet = False
        crits: list[str] = []

        for item in watchlist.items:
            ok, conf = _match_item(cve, item)
            if ok:
                matched_items.append(item)
                confidences.append(conf)
                labels.append(f"{item.vendor}/{item.product}")
                if item.internet_facing:
                    internet = True
                crits.append(item.criticality.value)

        if not matched_items and include_unmatched_kev and cve.in_kev:
            results.append(
                MatchResult(
                    cve=cve,
                    matched_items=[],
                    confidence="none",
                    labels=["(KEV — tidak di watchlist)"],
                    internet_facing=False,
                    highest_criticality=None,
                )
            )
            continue

        if not matched_items:
            continue

        if "pasti" in confidences:
            best = "pasti"
        elif "mungkin" in confidences:
            best = "mungkin"
        else:
            best = "none"

        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        highest = min(crits, key=lambda c: order.get(c, 9)) if crits else None

        results.append(
            MatchResult(
                cve=cve,
                matched_items=matched_items,
                confidence=best,
                labels=labels,
                internet_facing=internet,
                highest_criticality=highest,
            )
        )

    return results

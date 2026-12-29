"""Generate Markdown + HTML daily digest in Indonesian."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from sentinel_digest.adapters.base import AdapterHealth
from sentinel_digest.models.scoring import RiskLevel, ScoredCVE

TEMPLATES_DIR = Path(__file__).resolve().parents[3] / "templates"


def _env() -> Environment:
    search = [str(TEMPLATES_DIR)]
    pkg = Path(__file__).parent / "templates"
    if pkg.exists():
        search.insert(0, str(pkg))
    return Environment(
        loader=FileSystemLoader(search),
        autoescape=select_autoescape(["html", "xml"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def generate_digest(
    scored: list[ScoredCVE],
    *,
    health: Optional[list[AdapterHealth]] = None,
    title: str = "Sentinel Digest Harian",
    generated_at: Optional[datetime] = None,
) -> tuple[str, str]:
    """Return (markdown, html)."""
    generated_at = generated_at or datetime.now(timezone.utc)
    health = health or []

    by_level: dict[str, list[ScoredCVE]] = {lv.value: [] for lv in RiskLevel}
    for s in scored:
        by_level[s.risk_level.value].append(s)

    counts = {lv: len(items) for lv, items in by_level.items()}

    env = _env()
    md_tmpl = env.get_template("digest.md.j2")
    html_tmpl = env.get_template("digest.html.j2")

    ctx = {
        "title": title,
        "generated_at": generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        "scored": scored,
        "by_level": by_level,
        "counts": counts,
        "health": health,
        "total": len(scored),
    }

    md = md_tmpl.render(**ctx)
    html = html_tmpl.render(**ctx)
    return md, html

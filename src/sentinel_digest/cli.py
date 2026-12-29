"""Typer CLI entrypoint."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from sentinel_digest import __version__
from sentinel_digest.pipeline import load_watchlist, run_pipeline

app = typer.Typer(
    name="sentinel",
    help="Sentinel Digest — Automated CVE & Threat Intelligence Digest",
    no_args_is_help=True,
)
console = Console()


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        datefmt="%H:%M:%S",
    )


@app.command()
def version() -> None:
    """Show version."""
    console.print(f"sentinel-digest {__version__}")


@app.command()
def status(
    watchlist: Optional[Path] = typer.Option(None, "--watchlist", "-w"),
) -> None:
    """Show configuration and source health (quick check)."""
    from sentinel_digest.adapters.epss import EPSSAdapter
    from sentinel_digest.adapters.kev import KEVAdapter

    wl = load_watchlist(watchlist)
    console.print(f"[bold]Watchlist[/bold]: {wl.name} ({len(wl.items)} items)")

    table = Table(title="Adapter health (probe)")
    table.add_column("Source")
    table.add_column("Status")
    table.add_column("Records")
    table.add_column("Message")

    kev = KEVAdapter()
    kev.safe_fetch()
    table.add_row(
        kev.name, kev.health.status.value, str(kev.health.records), kev.health.message or "—"
    )

    epss = EPSSAdapter()
    epss.safe_fetch(cve_ids=["CVE-2021-44228"])
    table.add_row(
        epss.name, epss.health.status.value, str(epss.health.records), epss.health.message or "—"
    )

    table.add_row("cvelistV5", "n/a", "—", "butuh local_path clone")
    console.print(table)


@app.command()
def fetch(
    cvelist: Optional[Path] = typer.Option(None, "--cvelist"),
    fixture: Optional[Path] = typer.Option(None, "--fixture"),
    years: Optional[str] = typer.Option(None, "--years"),
    limit: Optional[int] = typer.Option(None, "--limit"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Fetch sources (KEV always; cvelist if path given)."""
    _setup_logging(verbose)
    year_list = [int(y) for y in years.split(",")] if years else None
    result = run_pipeline(
        cvelist_path=cvelist,
        fixture_path=fixture,
        years=year_list,
        limit=limit or (50 if fixture is None and cvelist is None else limit),
    )
    console.print(
        f"Ingested={result['total_cves_ingested']} matched={result['matched']} "
        f"scored={result['scored_count']}"
    )
    for h in result["health"]:
        console.print(f"  {h.name}: {h.status.value} ({h.records}) {h.message or ''}")


@app.command()
def digest(
    watchlist: Optional[Path] = typer.Option(None, "--watchlist", "-w"),
    cvelist: Optional[Path] = typer.Option(None, "--cvelist"),
    fixture: Optional[Path] = typer.Option(None, "--fixture"),
    output: Path = typer.Option(Path("output"), "--output", "-o"),
    years: Optional[str] = typer.Option(None, "--years"),
    limit: Optional[int] = typer.Option(None, "--limit"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Jalankan pipeline penuh dan tulis digest Markdown + HTML."""
    _setup_logging(verbose)
    year_list = [int(y) for y in years.split(",")] if years else None
    result = run_pipeline(
        watchlist_path=watchlist,
        cvelist_path=cvelist,
        fixture_path=fixture,
        years=year_list,
        limit=limit,
        output_dir=output,
    )
    console.print("[green]Digest siap[/green]")
    console.print(f"  Markdown: {result['markdown_path']}")
    console.print(f"  HTML:     {result['html_path']}")
    console.print(
        f"  CVE masuk={result['total_cves_ingested']} · "
        f"cocok={result['matched']} · skor={result['scored_count']}"
    )


@app.command("match")
def match_cmd(
    watchlist: Optional[Path] = typer.Option(None, "--watchlist", "-w"),
    fixture: Optional[Path] = typer.Option(None, "--fixture"),
    cvelist: Optional[Path] = typer.Option(None, "--cvelist"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Hanya matching."""
    _setup_logging(verbose)
    result = run_pipeline(
        watchlist_path=watchlist, fixture_path=fixture, cvelist_path=cvelist, limit=100
    )
    for s in result["scored"]:
        console.print(
            f"{s.cve.cve_id} [{s.risk_level}] conf={s.match_confidence} "
            f"assets={','.join(s.matched_assets)}"
        )


@app.command()
def score(
    watchlist: Optional[Path] = typer.Option(None, "--watchlist", "-w"),
    fixture: Optional[Path] = typer.Option(None, "--fixture"),
    cvelist: Optional[Path] = typer.Option(None, "--cvelist"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
) -> None:
    """Skor + tabel ringkas."""
    _setup_logging(verbose)
    result = run_pipeline(
        watchlist_path=watchlist, fixture_path=fixture, cvelist_path=cvelist, limit=200
    )
    table = Table(title="Scored CVEs")
    table.add_column("CVE")
    table.add_column("Level")
    table.add_column("Score")
    table.add_column("Action")
    table.add_column("Assets")
    for s in result["scored"][:50]:
        table.add_row(
            s.cve.cve_id,
            s.risk_level.value,
            str(s.score),
            s.action.value,
            ", ".join(s.matched_assets)[:40],
        )
    console.print(table)


@app.command()
def explain(
    cve_id: str = typer.Argument(..., help="CVE-YYYY-NNNN"),
    watchlist: Optional[Path] = typer.Option(None, "--watchlist", "-w"),
    fixture: Optional[Path] = typer.Option(None, "--fixture"),
    cvelist: Optional[Path] = typer.Option(None, "--cvelist"),
) -> None:
    """Jelaskan skor untuk satu CVE-ID."""
    result = run_pipeline(
        watchlist_path=watchlist, fixture_path=fixture, cvelist_path=cvelist, limit=500
    )
    cid = cve_id.upper()
    found = next((s for s in result["scored"] if s.cve.cve_id == cid), None)
    if not found:
        console.print(f"[yellow]{cid} tidak ada di hasil matching saat ini[/yellow]")
        raise typer.Exit(1)
    console.print(json.dumps(found.model_dump(mode="json"), indent=2, default=str))


if __name__ == "__main__":
    app()

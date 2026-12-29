"""Offline pipeline smoke test using fixtures."""

from __future__ import annotations

from pathlib import Path

from sentinel_digest.pipeline import run_pipeline

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "cves"
ROOT = Path(__file__).resolve().parents[2]


def test_pipeline_fixture(tmp_path: Path) -> None:
    result = run_pipeline(
        fixture_path=FIXTURES,
        watchlist_path=ROOT / "config" / "watchlist.example.yaml",
        output_dir=tmp_path,
    )
    assert result["total_cves_ingested"] >= 2
    assert result["markdown_path"].exists()
    assert result["html_path"].exists()
    md = result["markdown_path"].read_text(encoding="utf-8")
    assert "Sentinel Digest" in md or "Ringkasan" in md

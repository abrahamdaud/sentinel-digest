# sentinel-digest

**Automated CVE & Threat Intelligence Digest** — *Pemantau Celah Keamanan Harian*

Every morning answers: *which vulnerabilities are dangerous for my systems, why, and what should I do today?*

> **Defensive only.** This project never downloads, builds, or runs exploits. Public PoC links are recorded as signals only.

## Phase 1 (MVP) status

| Capability | Status |
|------------|--------|
| cvelistV5 adapter (local clone / fixtures) | ✅ |
| CISA KEV adapter (JSON feed + mirror) | ✅ |
| FIRST EPSS adapter (API v1, model version stored) | ✅ |
| Watchlist YAML + matching (vendor/product/version, confidence) | ✅ |
| Explainable scoring (P0–P4, reasons, actions) | ✅ |
| Daily digest Markdown + HTML (Indonesian) | ✅ |
| CLI: `fetch` / `match` / `score` / `digest` / `explain` / `status` | ✅ |
| GitHub Actions `ci.yml` + `daily.yml` | ✅ |
| Offline tests + fixtures | ✅ |
| NVD / OSV / GHSA / SBOM / notifications / dashboard | Phase 2–3 |

## Quick start

```bash
# Python 3.12+
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Offline demo with fixtures
sentinel digest --fixture tests/fixtures/cves --watchlist config/watchlist.example.yaml -o output -v

# With a local cvelistV5 clone (recommended for production)
git clone --depth 1 https://github.com/CVEProject/cvelistV5.git /data/cvelistV5
sentinel digest --cvelist /data/cvelistV5 --watchlist config/watchlist.yaml -o output
```

### CLI

```text
sentinel status
sentinel fetch --fixture tests/fixtures/cves
sentinel match --fixture tests/fixtures/cves -w config/watchlist.example.yaml
sentinel score  --fixture tests/fixtures/cves
sentinel digest --fixture tests/fixtures/cves -o output
sentinel explain CVE-2021-44228 --fixture tests/fixtures/cves
```

## Configuration

- `config/watchlist.example.yaml` — example assets (vendor, product, versions, criticality, internet-facing).
- `config/scoring.yaml` — weights and thresholds.
- Real watchlist: copy example → `config/watchlist.yaml` **or** set GitHub secret `WATCHLIST_YAML`.  
  **Never commit a real watchlist to a public repo.** Match results for private assets must not appear in public Pages / logs / Issues.

## Architecture (Phase 1)

```mermaid
flowchart LR
  subgraph sources
    A[cvelistV5] --> N[Normalize]
    K[CISA KEV] --> E[Enrich]
    P[FIRST EPSS] --> E
  end
  N --> M[Match watchlist]
  E --> M
  M --> S[Score P0-P4]
  S --> D[Digest MD/HTML]
```

Pipeline: **ingest → normalize → correlate → score → publish**.  
One source failure never aborts the run; health is marked *stale* / *failed* in the report.

## Scoring rules (summary)

- Factors: KEV (+ ransomware flag), EPSS (model version stored, never cross-version compared), CVSS, internet exposure, asset criticality, match confidence, public-PoC *signal*.
- Missing data is written as **"belum ada"**, never treated as zero.
- **Hard rule:** KEV + matched asset → at least **P1**.
- Output: level P0–P4, action (Patch sekarang / Jadwalkan / Pantau), deadline, per-factor reasons.

## GitHub Actions

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| `ci.yml` | push / PR | ruff, mypy (soft), pytest |
| `daily.yml` | cron `17 23 * * *` (≈ 06:17 WIB) + manual | run pipeline, upload artifact |

**Secrets to set (optional for Phase 1):**

| Secret | Purpose |
|--------|---------|
| `WATCHLIST_YAML` | Full YAML content of your private watchlist |

## Security & privacy

- Secrets only via GitHub Secrets / local `.env` (see `.env.example`).
- Public repo contains **example** watchlist only.
- HTML from external data is template-escaped (Jinja2 autoescape).
- Workflows use minimum permissions; Actions pinned to commit SHAs.
- See [SECURITY.md](SECURITY.md).

## Development

```bash
ruff check src tests
mypy src/sentinel_digest
pytest
```

Coverage target: ≥ 80% for scoring and matching modules (enforced progressively).

## License

MIT — see [LICENSE](LICENSE).

## Roadmap

- **Phase 2:** NVD, OSV, GHSA, SBOM/lockfile matching, change detection, Telegram/Discord/Slack/email notifications.
- **Phase 3:** GitHub Pages dashboard, RSS/JSON API, full CLI polish.
- **Phase 4:** Vendor advisories, Sigma/ATT&CK mapping (sourced only), STIX/SARIF export, optional AI summary (off by default, labeled).

---

**Bahasa Indonesia:** lihat [README_ID.md](README_ID.md).

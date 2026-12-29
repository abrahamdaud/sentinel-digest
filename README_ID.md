# sentinel-digest

**Automated CVE & Threat Intelligence Digest** — Pemantau Celah Keamanan Harian

Setiap pagi menjawab: *celah apa yang berbahaya untuk sistem saya, kenapa, dan apa yang harus dilakukan hari ini?*

> **Hanya defensif.** Proyek ini tidak mengunduh, membangun, atau menjalankan exploit. Tautan PoC publik hanya dicatat sebagai sinyal.

## Status Fase 1 (MVP)

| Fitur | Status |
|-------|--------|
| Adapter cvelistV5 (clone lokal / fixture) | ✅ |
| Adapter CISA KEV | ✅ |
| Adapter FIRST EPSS (versi model disimpan) | ✅ |
| Watchlist YAML + matching | ✅ |
| Skor risiko yang bisa dijelaskan (P0–P4) | ✅ |
| Digest harian Markdown + HTML (Bahasa Indonesia) | ✅ |
| CLI dasar | ✅ |
| GitHub Actions ci + daily | ✅ |
| NVD / OSV / notifikasi / dashboard | Fase 2–3 |

## Mulai cepat

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

sentinel digest --fixture tests/fixtures/cves \
  --watchlist config/watchlist.example.yaml -o output -v
```

## Konfigurasi

- `config/watchlist.example.yaml` — contoh aset.
- `config/scoring.yaml` — bobot skor.
- Watchlist asli: secret `WATCHLIST_YAML` atau file lokal yang **tidak** di-commit.

## Aturan skor (ringkas)

- Faktor: KEV, EPSS, CVSS, paparan internet, kekritisan aset, keyakinan match, sinyal PoC.
- Data kosong ditulis **"belum ada"**, bukan 0.
- **Aturan keras:** KEV + cocok aset → minimal **P1**.

## Lisensi

MIT.

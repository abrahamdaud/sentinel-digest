# Security Policy

## Supported versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Reporting a vulnerability

Please open a **private** security advisory on GitHub (Security → Advisories → New draft advisory) or contact the maintainer via GitHub.

Do **not** open a public issue for undisclosed vulnerabilities in this tool.

## Design constraints (defensive only)

- This project **must not** download, construct, or execute exploits or PoCs.
- Public PoC existence may be recorded as a boolean/signal with a reference URL only.
- No active scanning of third-party systems.
- Watchlist content for real assets is treated as sensitive: never commit to public branches; never publish match results for private assets to public Pages, Issues, or logs.

## Supply chain

- GitHub Actions pinned to full commit SHAs.
- Dependabot recommended.
- CodeQL recommended for the default branch.

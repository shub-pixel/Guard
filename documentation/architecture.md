# LinkSecure System Architecture

## 1. High-Level Overview

LinkSecure separates presentation, API orchestration, heuristic URL analysis, and persistence into clearly bounded modules:

```text
React + Vite Frontend (localhost:5173)
        │  Axios HTTP/JSON (/api/*)
        ▼
FastAPI REST API (localhost:8000)
  ├── /api/scan            ──► url_analyzer.py (Pure stdlib static analysis)
  ├── /api/history         ──► SQLAlchemy ORM (ScanHistory)
  ├── /api/dashboard/stats ──► Aggregated SQLite analytics
  └── /api/health          ──► Health & DB connectivity check
        │
        ▼
SQLite Database (backend/phishguard.db)
```

## 2. Static Zero-Fetch Security Model

To eliminate Server-Side Request Forgery (SSRF) and client-side exposure:
- `backend/app/services/url_analyzer.py` relies exclusively on Python's standard library (`urllib.parse`, `ipaddress`, `re`, `datetime`).
- Submitted URLs are never resolved via DNS, queried over HTTP, crawled, or rendered in iframes/anchors.
- The frontend displays analyzed URLs strictly as inert monospace text.

## 3. Heuristic Scoring Model

Each independent indicator category is evaluated once and weighted:

| Indicator | Weight |
|---|---|
| Ephemeral tunnel / dynamic DNS host | +35 |
| Brand impersonation / typosquatting | +30 |
| Backslash (`\`) destination trick | +30 |
| Raw IP address as hostname | +25 |
| Punycode (`xn--`) hostname | +20 |
| Unicode / non-ASCII hostname | +20 |
| Obfuscated IP (hex / octal / dword) | +20 |
| `@` symbol in URL | +20 |
| Shared-hosting / site-builder platform | +20 |
| Excessive subdomains (`>= 3`) | +15 |
| Unencrypted HTTP scheme | +10 |
| Excessive URL length (`> 75` chars) | +10 |
| Suspicious phishing keywords | +10 |
| Suspicious login-kit / executable path | +10 |
| Known URL shortener | +10 |
| Heavy percent-encoding (`>= 3` `%XX`) | +10 |
| Suspicious hostname patterns | +10 |
| Unusual symbols / formatting | +5 |

Scores are clamped to `[0, 100]` and classified into:
- `0–29`: `LOW RISK`
- `30–59`: `MEDIUM RISK`
- `60–100`: `HIGH RISK`

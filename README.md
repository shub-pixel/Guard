# PhishGuard — Intelligent Phishing URL Detection and Cybersecurity Awareness Platform

PhishGuard is a full-stack cybersecurity web application built to help ordinary internet users inspect suspicious URLs, understand phishing indicators in plain language, and build practical cyber hygiene through interactive education.

---

## Problem Statement

Phishing remains one of the most effective social engineering threats facing students, professionals, and everyday internet users. Attackers routinely disguise malicious links using raw IP addresses, lookalike Punycode domains, stacked subdomains, `@` authority masking, URL shorteners, and urgent login keywords. Ordinary users rarely have a safe, transparent way to inspect a suspicious link before clicking it—nor clear explanations of *why* a URL looks risky.

## Project Objectives

1. Provide a **zero-fetch, static URL inspection engine** that analyzes URL structure safely without ever visiting, resolving, or downloading target websites.
2. Calculate a **transparent, weighted heuristic risk score (0–100)** with clear explanations of every detected and positive indicator.
3. Persist scan reports in **SQLite** to power real-time **SOC dashboard analytics** and searchable **scan history management**.
4. Educate users through a **10-module Cybersecurity Awareness Center** and a **12-question Interactive Cybersecurity Quiz**.

---

## Key Features

- **Landing Page**: Hero scanner, safe test samples, workflow overview, platform capabilities, illustrative security context, and awareness callout.
- **URL Security Scanner**: Client- and server-side validation, static 11-point lexical inspection, risk score meter (`0–29 LOW RISK`, `30–59 MEDIUM RISK`, `60–100 HIGH RISK`), positive vs. detected indicators, tailored safety recommendations, clear low-risk disclaimer, copy report, and print-friendly layout.
- **Security Operations Dashboard**: Real-time totals (`Total Scanned`, `Low Risk`, `Medium Risk`, `High Risk`), Recharts risk distribution donut chart, 7-day daily scanning activity bar chart, quick URL scanner, recent scans table, and indicator-driven recommendations—all backed by SQLite with clean empty states.
- **Scan History**: Search by URL/hostname/domain, filter by risk category, sort by date or risk score, open full historical reports, and delete records.
- **Cybersecurity Awareness Center**: 10 beginner-friendly guides covering phishing mechanics, fake login pages, domain spoofing, HTTPS vs. HTTP, email links, QR code phishing (quishing), password safety, MFA, and reporting attacks.
- **Interactive Cybersecurity Quiz**: 12 multiple-choice questions presented one at a time with immediate feedback, explanations, final score summary, and retake option.

---

## Technology Stack

### Frontend
- **React 18** + **Vite**
- **Tailwind CSS**
- **React Router DOM**
- **Axios**
- **Lucide React**
- **Recharts**

### Backend
- **Python 3.12** (3.11+ compatible)
- **FastAPI** + **Uvicorn**
- **Pydantic v2**
- **SQLAlchemy 2.0** + **SQLite**
- **Python Standard Library** (`urllib.parse`, `ipaddress`, `re`)
- **Pytest** + **HTTPX**

---

## Architecture

See [documentation/architecture.md](documentation/architecture.md) for the component diagram, SSRF-safe zero-fetch design, and heuristic weight table.

```text
PhishGuard/
├── backend/
│   ├── app/
│   │   ├── models/scan_history.py
│   │   ├── routes/
│   │   │   ├── dashboard.py
│   │   │   ├── history.py
│   │   │   └── scanner.py
│   │   ├── services/url_analyzer.py
│   │   ├── database.py
│   │   ├── main.py
│   │   └── schemas.py
│   ├── tests/
│   │   ├── test_api.py
│   │   └── test_url_analyzer.py
│   ├── pytest.ini
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── data/
│   │   ├── pages/
│   │   ├── services/
│   │   ├── App.jsx
│   │   ├── index.css
│   │   └── main.jsx
│   ├── package.json
│   └── vite.config.js
├── documentation/
├── screenshots/
└── README.md
```

---

## Windows Installation & Run Instructions

### Prerequisites
- Python 3.11+ (or `uv`)
- Node.js 18+ and npm

### 1. Start the FastAPI Backend (PowerShell Terminal 1)

```powershell
cd backend
.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> If setting up from scratch on a new machine:
> ```powershell
> python -m venv .venv
> .venv\Scripts\Activate.ps1
> pip install -r requirements.txt
> uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
> ```

- Backend API: `http://127.0.0.1:8000`
- Swagger UI Docs: `http://127.0.0.1:8000/docs`

### 2. Start the React Frontend (PowerShell Terminal 2)

```powershell
cd frontend
npm install
npm run dev
```

- Frontend App: `http://localhost:5173`

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan` | Validate and analyze a URL, save report to SQLite, return structured JSON |
| `GET` | `/api/history` | List stored scan reports with `search`, `risk_level`, `sort`, `limit`, `offset` |
| `GET` | `/api/history/{scan_id}` | Fetch a single saved security analysis report |
| `DELETE` | `/api/history/{scan_id}` | Delete a scan record from SQLite |
| `GET` | `/api/dashboard/stats` | Compute real-time counts, distributions, and 7-day activity from SQLite |
| `GET` | `/api/health` | Check API and SQLite connectivity |

---

## Testing Instructions

Run the full backend unit and API integration test suite with `pytest`:

```powershell
cd backend
.venv\Scripts\python.exe -m pytest -v
```

Verify the frontend production bundle builds cleanly:

```powershell
cd frontend
npm run build
```

---

## Limitations

- **Static Heuristic Scope**: PhishGuard inspects URL text patterns only. It does not check WHOIS domain age, live SSL certificates, page HTML, or external threat-intelligence blocklists.
- **No Guarantee from Low Scores**: A low-risk score (`0–29`) indicates no structural URL red flags were found; a clean-looking newly registered domain can still host phishing content.
- **Local Single-User Storage**: Scan history is persisted in a local SQLite database (`backend/phishguard.db`) without user authentication.

## Future Enhancements

- Optional privacy-preserving domain reputation lookups (WHOIS age / passive DNS).
- Browser extension to inspect hovered links before clicking.
- Exportable CSV/PDF compliance reports for educators and SOC analysts.
- Multi-user authentication and workspace separation.

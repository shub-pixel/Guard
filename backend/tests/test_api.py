"""Integration tests for PhishGuard FastAPI endpoints."""

from __future__ import annotations

import importlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Provide a TestClient backed by an isolated temporary SQLite database."""
    db_file = tmp_path / "test_phishguard.db"
    monkeypatch.setenv("PHISHGUARD_DATABASE_URL", f"sqlite:///{db_file.as_posix()}")

    import app.database as database
    import app.models.scan_history as scan_history
    import app.main as main_module

    importlib.reload(database)
    importlib.reload(scan_history)
    importlib.reload(main_module)

    with TestClient(main_module.app) as test_client:
        yield test_client

    database.engine.dispose()


def test_health_endpoint(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["database"] == "connected"


def test_history_and_dashboard_endpoints_disabled(client: TestClient):
    assert client.get("/api/history").status_code == 404
    assert client.get("/api/history/1").status_code == 404
    assert client.delete("/api/history/1").status_code == 404
    assert client.get("/api/dashboard/stats").status_code == 404


def test_scan_lifecycle_and_redaction(client: TestClient):
    # 1. Scan a safe HTTPS URL
    safe_res = client.post("/api/scan", json={"url": "https://example.com/about"})
    assert safe_res.status_code == 201
    safe_data = safe_res.json()
    assert safe_data["risk_level"] == "LOW RISK"
    assert safe_data["risk_score"] == 0
    assert safe_data["is_https"] is True
    assert "disclaimer" in safe_data

    # 2. Scan a high-risk fabricated URL with credentials and token
    high_url = (
        "http://bank.example.com@login.verify.secure.account.xn--pple-43d.xyz/"
        "signin/confirm?token=" + ("x" * 70)
    )
    high_res = client.post("/api/scan", json={"url": high_url})
    assert high_res.status_code == 201
    high_data = high_res.json()
    assert high_data["risk_level"] == "HIGH RISK"
    assert high_data["risk_score"] >= 60
    assert "bank.example.com" not in high_data["original_url"]
    assert "token=***" in high_data["original_url"]


def test_scan_rejects_empty_and_malformed_urls(client: TestClient):
    empty_res = client.post("/api/scan", json={"url": "   "})
    assert empty_res.status_code == 422

    bad_res = client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert bad_res.status_code == 400
    assert "detail" in bad_res.json()


def test_message_qr_localization_and_virustotal_consent(client: TestClient):
    msg = (
        "Urgent: Your SBI KYC is pending. Update at http://sbi-kyc.example.xyz/login "
        "or pay via upi://pay?pa=refund@ybl&pn=SBI%20Helpdesk&am=999&tn=KYC%20Refund"
    )
    msg_res = client.post("/api/scan/message", json={"text": msg, "lang": "hi"})
    assert msg_res.status_code == 200
    msg_data = msg_res.json()
    assert msg_data["links_found"] == 2
    assert msg_data["risk_level"] == "HIGH RISK"
    assert "उच्च जोखिम" in msg_data["risk_level_label"]

    qr_res = client.post(
        "/api/scan/qr",
        json={"payload": "upi://pay?pa=cashback@okaxis&pn=Paytm%20Refund&am=500&tn=Reward", "lang": "mr"},
    )
    assert qr_res.status_code == 200
    qr_data = qr_res.json()
    assert qr_data["risk_level"] == "HIGH RISK"
    assert "जास्त धोका" in qr_data["risk_level_label"]

    vt_no_consent = client.post(
        "/api/scan/virustotal",
        json={"url": "https://example.com", "consent": False},
    )
    assert vt_no_consent.status_code == 400

    vt_ok = client.post(
        "/api/scan/virustotal",
        json={"url": "https://example.com", "consent": True},
    )
    assert vt_ok.status_code == 200
    assert vt_ok.json()["sent_externally"] is False

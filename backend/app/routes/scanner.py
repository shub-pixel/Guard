"""URL, message, QR/UPI, and optional VirusTotal scanning API routes."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.scan_history import ScanHistory
from app.schemas import (
    MessageScanRequest,
    QrScanRequest,
    ScanReportResponse,
    ScanRequest,
    VirusTotalLookupRequest,
)
from app.services.i18n import localize_report
from app.services.india_checks import analyze_qr_payload, analyze_upi_uri
from app.services.message_analyzer import analyze_message
from app.services.url_analyzer import analyze_url
from app.services.virustotal import lookup_url_virustotal

router = APIRouter(prefix="/api", tags=["Scanner"])


@router.post(
    "/scan",
    response_model=ScanReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Analyze a URL and persist the scan report",
)
def scan_url(payload: ScanRequest, db: Session = Depends(get_db)) -> dict:
    """Validate and perform static heuristic analysis on a submitted URL."""
    try:
        report = analyze_url(payload.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    details_payload = {
        "is_ip_address": report["is_ip_address"],
        "is_shortener": report["is_shortener"],
        "is_punycode": report["is_punycode"],
        "has_at_symbol": report["has_at_symbol"],
        "encoded_char_count": report["encoded_char_count"],
        "suspicious_symbols": report["suspicious_symbols"],
        "suspicious_keywords": report["suspicious_keywords"],
        "suspicious_patterns": report["suspicious_patterns"],
    }

    record = ScanHistory(
        original_url=report["original_url"],
        hostname=report["hostname"],
        domain=report["domain"],
        is_https=report["is_https"],
        url_length=report["url_length"],
        subdomain_count=report["subdomain_count"],
        risk_score=report["risk_score"],
        risk_level=report["risk_level"],
        detected_indicators=json.dumps(report["detected_indicators"]),
        positive_indicators=json.dumps(report["positive_indicators"]),
        recommendations=json.dumps(report["recommendations"]),
        analysis_details=json.dumps(details_payload),
        scanned_at=report["scanned_at"],
    )

    db.add(record)
    db.commit()
    db.refresh(record)

    return localize_report(record.to_report_dict(), payload.lang)


@router.post(
    "/scan/message",
    summary="Extract and analyze every link inside an SMS or email message",
)
def scan_message(payload: MessageScanRequest) -> dict:
    """Extract all URLs/UPI links from a message and assess message + link risks."""
    try:
        report = analyze_message(payload.text)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return localize_report(report, payload.lang)


@router.post(
    "/scan/qr",
    summary="Analyze a decoded QR code payload or UPI deep link",
)
def scan_qr_or_upi(payload: QrScanRequest) -> dict:
    """Inspect a decoded QR URL/UPI payment string or direct upi:// URI."""
    try:
        cleaned = payload.payload.strip()
        if cleaned.lower().startswith("upi://"):
            report = analyze_upi_uri(cleaned, from_qr=True)
        else:
            report = analyze_qr_payload(cleaned)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return localize_report(report, payload.lang)


@router.post(
    "/scan/virustotal",
    summary="Optional opt-in VirusTotal URL reputation lookup",
)
def virustotal_lookup(payload: VirusTotalLookupRequest) -> dict:
    """Send URL to VirusTotal only when the user explicitly consents."""
    if not payload.consent:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Explicit consent is required: checking VirusTotal sends the URL to an external service."
            ),
        )
    try:
        return lookup_url_virustotal(payload.url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

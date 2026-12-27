"""Pydantic request and response schemas for the PhishGuard API."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator


class ScanRequest(BaseModel):
    """Input payload for URL scanning."""

    url: str = Field(..., min_length=1, max_length=2048, description="HTTP or HTTPS URL to analyze.")
    lang: Literal["en", "hi", "mr"] = Field(default="en", description="Output language (en, hi, mr).")

    @field_validator("url")
    @classmethod
    def strip_and_validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL must not be empty.")
        return cleaned


class MessageScanRequest(BaseModel):
    """Input payload for SMS or email message scanning."""

    text: str = Field(..., min_length=1, max_length=10000, description="SMS or email body text.")
    lang: Literal["en", "hi", "mr"] = Field(default="en")

    @field_validator("text")
    @classmethod
    def strip_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Message text must not be empty.")
        return cleaned


class QrScanRequest(BaseModel):
    """Input payload for QR payload or UPI URI inspection."""

    payload: str = Field(..., min_length=1, max_length=4096, description="Decoded QR text or upi:// URI.")
    lang: Literal["en", "hi", "mr"] = Field(default="en")

    @field_validator("payload")
    @classmethod
    def strip_payload(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("QR payload must not be empty.")
        return cleaned


class VirusTotalLookupRequest(BaseModel):
    """Opt-in external VirusTotal lookup request."""

    url: str = Field(..., min_length=1, max_length=2048)
    consent: bool = Field(
        default=False,
        description="Must be true to confirm the URL will be sent externally to VirusTotal.",
    )


class DetectedIndicator(BaseModel):
    """Single heuristic risk indicator found during static URL analysis."""

    id: str
    title: str
    description: str
    severity: Literal["low", "medium", "high"]
    weight: int


class PositiveIndicator(BaseModel):
    """Positive structural attribute observed in the analyzed URL."""

    id: str
    title: str
    description: str


class ScanReportResponse(BaseModel):
    """Complete structured phishing heuristic analysis report."""

    id: int
    original_url: str
    hostname: str
    domain: str
    is_https: bool
    url_length: int
    subdomain_count: int
    is_ip_address: bool
    is_shortener: bool
    is_punycode: bool
    has_at_symbol: bool
    encoded_char_count: int
    suspicious_symbols: list[str]
    suspicious_keywords: list[str]
    suspicious_patterns: list[str]
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: Literal["LOW RISK", "MEDIUM RISK", "HIGH RISK"]
    risk_level_label: str | None = None
    language: str = "en"
    detected_indicators: list[DetectedIndicator]
    positive_indicators: list[PositiveIndicator]
    recommendations: list[str]
    disclaimer: str
    scanned_at: datetime


class ScanHistoryListResponse(BaseModel):
    """Paginated or filtered list of persisted scan reports."""

    total: int
    items: list[ScanReportResponse]


class DeleteScanResponse(BaseModel):
    """Confirmation payload after deleting a scan history record."""

    deleted: bool
    id: int
    message: str


class RiskDistributionItem(BaseModel):
    """Risk distribution bucket for dashboard visualization."""

    name: str
    count: int
    color: str


class DailyActivityItem(BaseModel):
    """Daily scanning volume breakdown."""

    date: str
    label: str
    total: int
    low_risk: int
    medium_risk: int
    high_risk: int


class TopIndicatorItem(BaseModel):
    """Frequency count for a detected heuristic indicator."""

    id: str
    title: str
    count: int


class DashboardStatsResponse(BaseModel):
    """Aggregated analytics derived solely from persisted SQLite scan history."""

    total_scans: int
    low_risk_count: int
    medium_risk_count: int
    high_risk_count: int
    average_risk_score: float
    https_percentage: float
    risk_distribution: list[RiskDistributionItem]
    daily_activity: list[DailyActivityItem]
    recent_scans: list[ScanReportResponse]
    top_indicators: list[TopIndicatorItem]


class HealthResponse(BaseModel):
    """Backend service health status."""

    status: str
    service: str
    version: str
    database: str

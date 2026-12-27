"""SQLAlchemy ORM model for persisted URL scan history records."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.services.url_analyzer import LOW_RISK_DISCLAIMER


class ScanHistory(Base):
    """Stores each analyzed URL and its serialized security report."""

    __tablename__ = "scan_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    original_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    is_https: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    url_length: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    subdomain_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    detected_indicators: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    positive_indicators: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    recommendations: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    analysis_details: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )

    def to_report_dict(self) -> dict[str, Any]:
        """Deserialize stored JSON fields into a full API report dictionary."""
        details = json.loads(self.analysis_details or "{}")
        scanned_ts = self.scanned_at
        if scanned_ts.tzinfo is None:
            scanned_ts = scanned_ts.replace(tzinfo=timezone.utc)

        return {
            "id": self.id,
            "original_url": self.original_url,
            "hostname": self.hostname,
            "domain": self.domain,
            "is_https": self.is_https,
            "url_length": self.url_length,
            "subdomain_count": self.subdomain_count,
            "is_ip_address": bool(details.get("is_ip_address", False)),
            "is_shortener": bool(details.get("is_shortener", False)),
            "is_punycode": bool(details.get("is_punycode", False)),
            "has_at_symbol": bool(details.get("has_at_symbol", False)),
            "encoded_char_count": int(details.get("encoded_char_count", 0)),
            "suspicious_symbols": details.get("suspicious_symbols", []),
            "suspicious_keywords": details.get("suspicious_keywords", []),
            "suspicious_patterns": details.get("suspicious_patterns", []),
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "detected_indicators": json.loads(self.detected_indicators or "[]"),
            "positive_indicators": json.loads(self.positive_indicators or "[]"),
            "recommendations": json.loads(self.recommendations or "[]"),
            "disclaimer": LOW_RISK_DISCLAIMER,
            "scanned_at": scanned_ts,
        }

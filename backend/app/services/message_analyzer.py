"""SMS / email message extraction and multi-link phishing analysis."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.services.india_checks import analyze_upi_uri
from app.services.url_analyzer import LOW_RISK_DISCLAIMER, analyze_url, classify_risk

_LINK_RE = re.compile(r"(?:https?://|upi://)[^\s<>\"']+", re.IGNORECASE)
_TRAILING_PUNCT = ".,;:!?)]}\"'"

_MESSAGE_PATTERNS: tuple[tuple[str, str, str, int, tuple[str, ...]], ...] = (
    (
        "msg_urgency_threat",
        "Urgency or account suspension threat",
        "The message pressures you with immediate blocking, suspension, or disconnection.",
        20,
        (
            "account blocked",
            "account suspended",
            "will be blocked",
            "will be suspended",
            "deactivated",
            "within 24 hours",
            "within 2 hours",
            "act immediately",
            "urgent",
            "power will be disconnected",
            "electricity disconnected",
        ),
    ),
    (
        "msg_indian_kyc_govt_lure",
        "Indian KYC / PAN / Aadhaar / utility bill lure",
        "Common Indian SMS phishing impersonates banks, electricity boards, TRAI, PAN, or Aadhaar KYC updates.",
        25,
        (
            "kyc update",
            "update kyc",
            "update your kyc",
            "pan update",
            "aadhaar",
            "yono",
            "electricity bill",
            "trai",
            "sim will be blocked",
            "customs duty",
            "india post",
            "challan",
        ),
    ),
    (
        "msg_credential_pin_request",
        "Requests OTP, PIN, password, or UPI PIN",
        "Legitimate banks and payment apps never ask you to enter an OTP or UPI PIN via a link to receive money.",
        25,
        (
            "upi pin",
            "enter pin",
            "share otp",
            "verify otp",
            "cvv",
            "atm pin",
            "mpin",
        ),
    ),
    (
        "msg_reward_refund_lure",
        "Prize, lottery, refund, or cashback bait",
        "Unsolicited cashbacks, tax refunds, or lottery wins are classic social-engineering hooks.",
        20,
        (
            "congratulations",
            "won",
            "lottery",
            "cashback",
            "claim your reward",
            "tax refund",
            "refund approved",
        ),
    ),
    (
        "msg_apk_download",
        "Mentions APK app download outside app store",
        "Installing .apk files sent via SMS/WhatsApp is a common mobile banking malware vector in India.",
        30,
        (".apk", "install apk", "download apk"),
    ),
)


def extract_links_from_message(text: str) -> list[str]:
    """Extract unique http(s):// and upi:// links from raw SMS or email text."""
    if not text:
        return []
    links: list[str] = []
    seen: set[str] = set()
    for match in _LINK_RE.findall(text):
        cleaned = match.rstrip(_TRAILING_PUNCT)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            links.append(cleaned)
    return links


def analyze_message(text: str) -> dict[str, Any]:
    """Extract every link in an SMS/email and assess both links and message cues."""
    cleaned_text = (text or "").strip()
    if not cleaned_text:
        raise ValueError("Please paste an SMS or email message to analyze.")
    if len(cleaned_text) > 10000:
        raise ValueError("Message text exceeds the 10,000 character limit.")

    links = extract_links_from_message(cleaned_text)
    lowered = cleaned_text.lower()

    message_indicators: list[dict[str, Any]] = []
    message_cue_score = 0
    for ind_id, title, desc, weight, phrases in _MESSAGE_PATTERNS:
        hits = [p for p in phrases if p in lowered]
        if hits:
            message_cue_score += weight
            message_indicators.append(
                {
                    "id": ind_id,
                    "title": title,
                    "description": f"{desc} (Matched: {', '.join(hits[:3])})",
                    "severity": "high" if weight >= 25 else "medium",
                    "weight": weight,
                }
            )

    link_results: list[dict[str, Any]] = []
    max_link_score = 0

    for link in links:
        try:
            if link.lower().startswith("upi://"):
                report = analyze_upi_uri(link)
            else:
                report = analyze_url(link)
                report["kind"] = "url"
            max_link_score = max(max_link_score, report["risk_score"])
            link_results.append({"valid": True, "link": link, "report": report, "error": None})
        except ValueError as exc:
            link_results.append({"valid": False, "link": link, "report": None, "error": str(exc)})

    combined_score = min(100, max(max_link_score, message_cue_score) + (15 if max_link_score >= 30 and message_cue_score >= 20 else 0))
    risk_level = classify_risk(combined_score)

    recommendations: list[str] = []
    if risk_level == "HIGH RISK":
        recommendations.append(
            "Do not click any link, install any APK, or share OTP/UPI PIN details from this message."
        )
    elif risk_level == "MEDIUM RISK":
        recommendations.append(
            "Verify this message independently using the official app or customer care number—not the links inside it."
        )
    if not links:
        recommendations.append(
            "No clickable http(s):// or upi:// links were found in this text, though scammers may still ask you to call a fake helpline number."
        )
    recommendations.append(
        "Forward suspicious SMS messages in India to Chakshu (Sanchar Saathi) or report cyber fraud at cybercrime.gov.in / 1930."
    )

    return {
        "message_length": len(cleaned_text),
        "links_found": len(links),
        "risk_score": combined_score,
        "risk_level": risk_level,
        "message_indicators": message_indicators,
        "link_results": link_results,
        "recommendations": recommendations,
        "disclaimer": LOW_RISK_DISCLAIMER,
        "scanned_at": datetime.now(timezone.utc),
    }

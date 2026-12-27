"""India-focused UPI URI and QR payload static inspection utilities."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlparse

from app.services.url_analyzer import LOW_RISK_DISCLAIMER, analyze_url, classify_risk

KNOWN_UPI_HANDLES: frozenset[str] = frozenset(
    {
        "oksbi",
        "okaxis",
        "okhdfcbank",
        "okicici",
        "ybl",
        "ibl",
        "axl",
        "paytm",
        "ptyes",
        "ptaxis",
        "pthdfc",
        "ptsbi",
        "apl",
        "rapl",
        "upi",
        "barodampay",
        "sbi",
        "icici",
        "hdfc",
        "kotak",
        "indus",
        "federal",
        "rbl",
        "yesbank",
        "cnrb",
        "pnb",
        "ubin",
        "ikwik",
        "jio",
        "airtel",
        "slice",
        "jupiteraxis",
        "naviaxis",
    }
)

UPI_SCAM_KEYWORDS: tuple[str, ...] = (
    "refund",
    "cashback",
    "prize",
    "lottery",
    "reward",
    "kyc",
    "verify",
    "verification",
    "unblock",
    "blocked",
    "receive",
    "winner",
    "helpdesk",
    "customs",
    "parcel",
    "claim",
    "bonus",
    "olx",
    "army",
)

INDIAN_IMPERSONATED_NAMES: tuple[str, ...] = (
    "sbi",
    "hdfc",
    "icici",
    "axis",
    "kotak",
    "pnb",
    "paytm",
    "phonepe",
    "gpay",
    "googlepay",
    "bhim",
    "npci",
    "rbi",
    "irctc",
    "uidai",
    "aadhaar",
    "epfo",
    "incometax",
    "customs",
    "electricity",
    "bescom",
    "mahavitaran",
)

_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,256}@[a-zA-Z0-9.-]{2,64}$")


def analyze_upi_uri(uri: str, from_qr: bool = False) -> dict[str, Any]:
    """Perform static security inspection on a upi:// payment or collect URI."""
    cleaned = (uri or "").strip()
    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme != "upi":
        raise ValueError("UPI link must start with upi:// (for example, upi://pay?pa=...).")

    action = (parsed.netloc or "").lower()
    if action not in {"pay", "collect", "mandate"}:
        raise ValueError("Unsupported UPI URI action. Expected upi://pay, upi://collect, or upi://mandate.")

    params = parse_qs(parsed.query, keep_blank_values=True)
    pa = (params.get("pa", [""])[0] or "").strip()
    pn = (params.get("pn", [""])[0] or "").strip()
    am_raw = (params.get("am", [""])[0] or "").strip()
    tn = (params.get("tn", [""])[0] or "").strip()
    cu = (params.get("cu", ["INR"])[0] or "INR").strip()
    mode = (params.get("mode", [""])[0] or "").strip()

    detected_indicators: list[dict[str, Any]] = []
    positive_indicators: list[dict[str, Any]] = []
    score = 0

    def add_ind(ind_id: str, title: str, description: str, severity: str, weight: int) -> None:
        nonlocal score
        score += weight
        detected_indicators.append(
            {
                "id": ind_id,
                "title": title,
                "description": description,
                "severity": severity,
                "weight": weight,
            }
        )

    vpa_handle = ""
    if not pa or not _VPA_RE.match(pa):
        add_ind(
            "upi_invalid_vpa",
            "Missing or invalid UPI ID (VPA)",
            "The UPI link does not contain a valid payee address (pa=name@bank).",
            "high",
            30,
        )
    else:
        vpa_handle = pa.split("@", 1)[1].lower()
        if vpa_handle not in KNOWN_UPI_HANDLES:
            add_ind(
                "upi_unknown_handle",
                f"Unrecognized UPI handle (@{vpa_handle})",
                f"The UPI PSP handle '@{vpa_handle}' is not in the list of common Indian bank/app handles.",
                "medium",
                15,
            )
        else:
            positive_indicators.append(
                {
                    "id": "upi_known_handle",
                    "title": f"Recognized Indian UPI handle (@{vpa_handle})",
                    "description": "The handle belongs to a known UPI PSP, though scammers can still register personal IDs on legitimate apps.",
                }
            )

    if action in {"collect", "mandate"}:
        add_ind(
            "upi_collect_or_mandate",
            f"UPI {action} / recurring mandate request",
            "Collect or mandate requests debit money from your account once approved with your UPI PIN.",
            "high",
            25,
        )

    combined_text = f"{pa} {pn} {tn}".lower()
    matched_lures = [kw for kw in UPI_SCAM_KEYWORDS if kw in combined_text]
    if matched_lures:
        add_ind(
            "upi_scam_lure",
            "Refund / KYC / reward lure in UPI details",
            f"Found high-risk scam terms ({', '.join(matched_lures[:5])}). Accepting a UPI request or scanning a QR ALWAYS sends money—never receives a refund.",
            "high",
            35,
        )

    matched_brands = [b for b in INDIAN_IMPERSONATED_NAMES if b in combined_text]
    if matched_brands and not params.get("mc", [""])[0].strip():
        add_ind(
            "upi_brand_impersonation",
            f"Possible brand/authority impersonation ({matched_brands[0].upper()})",
            "The UPI payee name or ID mentions a bank/government/brand without a verified merchant category code (mc).",
            "high",
            30,
        )

    parsed_amount: float | None = None
    if am_raw:
        try:
            parsed_amount = float(am_raw)
            if parsed_amount > 0:
                add_ind(
                    "upi_prefilled_amount",
                    f"Pre-filled payment amount ({cu} {am_raw})",
                    "Unsolicited UPI links or QR codes with a pre-filled amount will immediately request your UPI PIN to debit this sum.",
                    "medium",
                    15,
                )
        except ValueError:
            add_ind(
                "upi_invalid_amount",
                "Malformed UPI amount parameter",
                f"Amount field '{am_raw}' is not a valid number.",
                "low",
                10,
            )

    if from_qr:
        add_ind(
            "qr_payment_caution",
            "Decoded from QR code payment link",
            "QR codes conceal the payee ID until scanned. Verify the payee's real name on your UPI app before entering your PIN.",
            "low",
            5,
        )

    risk_score = min(100, max(0, score))
    risk_level = classify_risk(risk_score)

    recommendations = [
        "Remember: You NEVER need to scan a QR code or enter your UPI PIN to RECEIVE money, cashback, or a refund.",
        "Always check the registered banking name shown inside your UPI app before entering your UPI PIN.",
    ]
    if risk_level != "LOW RISK":
        recommendations.insert(
            0,
            "Do NOT approve this UPI request or enter your UPI PIN. Block and report the sender if unsolicited.",
        )

    return {
        "kind": "upi",
        "original_url": cleaned,
        "hostname": pa or f"upi://{action}",
        "domain": f"@{vpa_handle}" if vpa_handle else "upi",
        "is_https": False,
        "url_length": len(cleaned),
        "subdomain_count": 0,
        "is_ip_address": False,
        "is_shortener": False,
        "is_punycode": False,
        "has_at_symbol": "@" in pa,
        "encoded_char_count": 0,
        "suspicious_symbols": [],
        "suspicious_keywords": matched_lures,
        "suspicious_patterns": matched_brands,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "detected_indicators": detected_indicators,
        "positive_indicators": positive_indicators,
        "recommendations": recommendations,
        "disclaimer": LOW_RISK_DISCLAIMER,
        "scanned_at": datetime.now(timezone.utc),
        "upi_details": {
            "action": action,
            "payee_vpa": pa,
            "payee_name": pn,
            "amount": am_raw,
            "currency": cu,
            "note": tn,
            "mode": mode,
            "from_qr": from_qr,
        },
    }


def analyze_qr_payload(payload: str) -> dict[str, Any]:
    """Analyze a decoded QR payload (UPI deep link or HTTP/HTTPS URL)."""
    cleaned = (payload or "").strip()
    if not cleaned:
        raise ValueError("Please provide the decoded QR text or URL to inspect.")

    lowered = cleaned.lower()
    if lowered.startswith("upi://"):
        return analyze_upi_uri(cleaned, from_qr=True)

    if lowered.startswith("http://") or lowered.startswith("https://"):
        report = analyze_url(cleaned)
        report["kind"] = "qr_url"
        report["detected_indicators"].append(
            {
                "id": "qr_hidden_destination",
                "title": "Decoded from QR code (Quishing caution)",
                "description": "QR codes hide the underlying URL visually. Confirm the true domain before logging in or submitting details.",
                "severity": "low",
                "weight": 5,
            }
        )
        report["risk_score"] = min(100, report["risk_score"] + 5)
        report["risk_level"] = classify_risk(report["risk_score"])
        report["recommendations"].insert(
            0,
            "Treat unexpected QR links cautiously—scammers replace physical or emailed QR codes to hide phishing URLs.",
        )
        return report

    raise ValueError("QR payload must decode to an http://, https://, or upi:// link.")

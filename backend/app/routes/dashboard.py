"""Dashboard analytics API route computed from persisted scan records."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.database import get_db
from app.models.scan_history import ScanHistory
from app.schemas import DashboardStatsResponse

router = APIRouter(
    prefix="/api/dashboard",
    tags=["Dashboard"],
    dependencies=[Depends(require_api_key)],
)


@router.get(
    "/stats",
    response_model=DashboardStatsResponse,
    summary="Return real-time dashboard statistics from database records",
)
def get_dashboard_stats(db: Session = Depends(get_db)) -> dict:
    """Aggregate scan counts, risk distributions, and daily activity from SQLite."""
    records = db.query(ScanHistory).order_by(desc(ScanHistory.scanned_at), desc(ScanHistory.id)).all()
    total_scans = len(records)

    if total_scans == 0:
        return {
            "total_scans": 0,
            "low_risk_count": 0,
            "medium_risk_count": 0,
            "high_risk_count": 0,
            "average_risk_score": 0.0,
            "https_percentage": 0.0,
            "risk_distribution": [
                {"name": "LOW RISK", "count": 0, "color": "#22c55e"},
                {"name": "MEDIUM RISK", "count": 0, "color": "#f59e0b"},
                {"name": "HIGH RISK", "count": 0, "color": "#ef4444"},
            ],
            "daily_activity": [],
            "recent_scans": [],
            "top_indicators": [],
        }

    low_count = sum(1 for r in records if r.risk_level == "LOW RISK")
    medium_count = sum(1 for r in records if r.risk_level == "MEDIUM RISK")
    high_count = sum(1 for r in records if r.risk_level == "HIGH RISK")
    https_count = sum(1 for r in records if r.is_https)
    avg_score = round(sum(r.risk_score for r in records) / total_scans, 1)
    https_pct = round((https_count / total_scans) * 100, 1)

    # Build 7-day daily activity timeline ending today (UTC)
    today_utc = datetime.now(timezone.utc).date()
    day_buckets: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "low_risk": 0, "medium_risk": 0, "high_risk": 0}
    )

    indicator_counts: Counter[tuple[str, str]] = Counter()

    for record in records:
        ts = record.scanned_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        day_key = ts.astimezone(timezone.utc).date().isoformat()

        bucket = day_buckets[day_key]
        bucket["total"] += 1
        if record.risk_level == "LOW RISK":
            bucket["low_risk"] += 1
        elif record.risk_level == "MEDIUM RISK":
            bucket["medium_risk"] += 1
        else:
            bucket["high_risk"] += 1

        try:
            indicators = json.loads(record.detected_indicators or "[]")
            for item in indicators:
                ind_id = item.get("id")
                ind_title = item.get("title")
                if ind_id and ind_title:
                    indicator_counts[(ind_id, ind_title)] += 1
        except (ValueError, TypeError):
            continue

    daily_activity = []
    for offset in range(6, -1, -1):
        day_obj = today_utc - timedelta(days=offset)
        day_iso = day_obj.isoformat()
        counts = day_buckets[day_iso]
        daily_activity.append(
            {
                "date": day_iso,
                "label": day_obj.strftime("%b %d"),
                "total": counts["total"],
                "low_risk": counts["low_risk"],
                "medium_risk": counts["medium_risk"],
                "high_risk": counts["high_risk"],
            }
        )

    top_indicators = [
        {"id": ind_id, "title": ind_title, "count": count}
        for (ind_id, ind_title), count in indicator_counts.most_common(5)
    ]

    return {
        "total_scans": total_scans,
        "low_risk_count": low_count,
        "medium_risk_count": medium_count,
        "high_risk_count": high_count,
        "average_risk_score": avg_score,
        "https_percentage": https_pct,
        "risk_distribution": [
            {"name": "LOW RISK", "count": low_count, "color": "#22c55e"},
            {"name": "MEDIUM RISK", "count": medium_count, "color": "#f59e0b"},
            {"name": "HIGH RISK", "count": high_count, "color": "#ef4444"},
        ],
        "daily_activity": daily_activity,
        "recent_scans": [r.to_report_dict() for r in records[:6]],
        "top_indicators": top_indicators,
    }

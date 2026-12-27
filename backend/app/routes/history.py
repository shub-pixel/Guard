"""Scan history retrieval, filtering, and deletion routes."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import asc, desc, or_
from sqlalchemy.orm import Session

from app.auth import require_api_key
from app.database import get_db
from app.models.scan_history import ScanHistory
from app.schemas import DeleteScanResponse, ScanHistoryListResponse, ScanReportResponse

router = APIRouter(
    prefix="/api/history",
    tags=["History"],
    dependencies=[Depends(require_api_key)],
)

VALID_RISK_LEVELS = {"LOW RISK", "MEDIUM RISK", "HIGH RISK"}


@router.get(
    "",
    response_model=ScanHistoryListResponse,
    summary="List scan history with optional search, filter, and sort",
)
def list_history(
    search: str | None = Query(default=None, max_length=255),
    risk_level: str | None = Query(default=None),
    sort: Literal["newest", "oldest", "highest_risk", "lowest_risk"] = Query(default="newest"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> dict:
    """Return persisted URL scan reports filtered and ordered per query params."""
    query = db.query(ScanHistory)

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ScanHistory.original_url.ilike(pattern),
                ScanHistory.hostname.ilike(pattern),
                ScanHistory.domain.ilike(pattern),
            )
        )

    if risk_level and risk_level.strip().upper() != "ALL":
        normalized_level = risk_level.strip().upper()
        if normalized_level not in VALID_RISK_LEVELS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid risk_level filter. Expected LOW RISK, MEDIUM RISK, or HIGH RISK.",
            )
        query = query.filter(ScanHistory.risk_level == normalized_level)

    total = query.count()

    if sort == "oldest":
        query = query.order_by(asc(ScanHistory.scanned_at), asc(ScanHistory.id))
    elif sort == "highest_risk":
        query = query.order_by(desc(ScanHistory.risk_score), desc(ScanHistory.scanned_at))
    elif sort == "lowest_risk":
        query = query.order_by(asc(ScanHistory.risk_score), desc(ScanHistory.scanned_at))
    else:
        query = query.order_by(desc(ScanHistory.scanned_at), desc(ScanHistory.id))

    records = query.offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [record.to_report_dict() for record in records],
    }


@router.get(
    "/{scan_id}",
    response_model=ScanReportResponse,
    summary="Fetch a single scan report by ID",
)
def get_history_item(scan_id: int, db: Session = Depends(get_db)) -> dict:
    """Return the full security analysis report for a specific scan record."""
    record = db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan record with id {scan_id} was not found.",
        )
    return record.to_report_dict()


@router.delete(
    "/{scan_id}",
    response_model=DeleteScanResponse,
    summary="Delete a scan record from history",
)
def delete_history_item(scan_id: int, db: Session = Depends(get_db)) -> dict:
    """Remove a scan history record permanently from SQLite."""
    record = db.query(ScanHistory).filter(ScanHistory.id == scan_id).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan record with id {scan_id} was not found.",
        )
    db.delete(record)
    db.commit()
    return {
        "deleted": True,
        "id": scan_id,
        "message": "Scan record deleted successfully.",
    }

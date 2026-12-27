"""Authentication verification route for PhishGuard analyst access."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from app.auth import verify_api_key_value

router = APIRouter(prefix="/api/auth", tags=["Auth"])


class VerifyKeyRequest(BaseModel):
    api_key: str = Field(..., min_length=1, max_length=256)


class VerifyKeyResponse(BaseModel):
    authenticated: bool
    message: str


@router.post(
    "/verify",
    response_model=VerifyKeyResponse,
    summary="Verify an analyst API key for reading/managing scan history",
)
def verify_key(payload: VerifyKeyRequest) -> dict:
    """Validate an analyst API key without exposing the expected value."""
    if not verify_api_key_value(payload.api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )
    return {
        "authenticated": True,
        "message": "API key verified.",
    }

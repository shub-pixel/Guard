"""API key authentication dependencies for protected PhishGuard endpoints."""

from __future__ import annotations

import os
import secrets

from fastapi import Header, HTTPException, status

DEFAULT_DEV_API_KEY = "phishguard-dev-key"


def get_expected_api_key() -> str:
    """Return the configured API key (falls back to a local dev key if unset)."""
    configured = os.getenv("PHISHGUARD_API_KEY", "").strip()
    return configured or DEFAULT_DEV_API_KEY


def verify_api_key_value(candidate: str | None) -> bool:
    """Constant-time comparison against the configured API key."""
    if not candidate:
        return False
    return secrets.compare_digest(candidate.strip(), get_expected_api_key())


def require_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> str:
    """Reject requests lacking a valid X-API-Key or Bearer token."""
    candidate = x_api_key
    if not candidate and authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            candidate = token.strip()

    if not verify_api_key_value(candidate):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Valid API key required. Supply X-API-Key header to access scan history.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return candidate.strip()

"""FastAPI application entrypoint for PhishGuard."""

from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database import get_db, init_db
from app.routes import auth, dashboard, history, scanner
from app.schemas import HealthResponse

APP_VERSION = "1.0.0"

DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]


def _get_cors_origins() -> list[str]:
    env_origins = os.getenv("PHISHGUARD_CORS_ORIGINS", "").strip()
    if not env_origins:
        return DEFAULT_CORS_ORIGINS
    return [origin.strip() for origin in env_origins.split(",") if origin.strip()]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema automatically on application startup."""
    init_db()
    yield


app = FastAPI(
    title="PhishGuard API",
    description=(
        "Static phishing URL heuristic detection and cybersecurity awareness API. "
        "PhishGuard never fetches, resolves, or visits submitted URLs."
    ),
    version=APP_VERSION,
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Accept", "X-API-Key", "Authorization"],
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, _exc: Exception) -> JSONResponse:
    """Prevent internal tracebacks or sensitive system info from leaking to clients."""
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An unexpected internal error occurred. Please try again."},
    )


app.include_router(auth.router)
app.include_router(scanner.router)
app.include_router(history.router)
app.include_router(dashboard.router)


@app.get("/api/health", response_model=HealthResponse, tags=["Health"])
def health_check(db: Session = Depends(get_db)) -> dict:
    """Verify backend API and SQLite database availability."""
    db_status = "connected"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "unavailable"

    return {
        "status": "ok" if db_status == "connected" else "degraded",
        "service": "PhishGuard API",
        "version": APP_VERSION,
        "database": db_status,
    }

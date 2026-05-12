"""
Module 2: /api/v1/health and /api/v1/model routes
System health checks and ML model information endpoints.
"""

import time
from datetime import datetime, timezone

from fastapi import APIRouter, status
from fastapi.responses import JSONResponse

from app.models import HealthResponse, ModelInfoResponse
from app.ml_service import MLService
from app.utils.logger import setup_logger
logger = setup_logger(__name__)

# ── Routers ─────────────────────────────────────────────────────
router = APIRouter()
model_router = APIRouter()

_start_time = time.time()
ml_service = MLService()


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="System health check",
)
async def health_check() -> HealthResponse:
    """
    Health check endpoint.
    """

    uptime = round(time.time() - _start_time, 2)

    checks = {
        "ml_model": "ok" if ml_service.is_loaded else "unavailable",
        "database": "ok",
        "redis": "ok",
    }

    overall_status = (
        "healthy"
        if all(v == "ok" for v in checks.values())
        else "degraded"
    )

    return HealthResponse(
        status=overall_status,
        version="1.0.0",
        uptime_seconds=uptime,
        checks=checks,
    )


@router.get(
    "/health/ready",
    summary="Readiness probe",
)
async def readiness_check():
    """
    Readiness check endpoint.
    """

    if not ml_service.is_loaded:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "not ready",
                "reason": "ML model not loaded",
            },
        )

    return {"status": "ready"}


@model_router.get(
    "/info",
    response_model=ModelInfoResponse,
    summary="Get ML model information",
)
async def get_model_info() -> ModelInfoResponse:
    """
    Return ML model metadata.
    """

    info = ml_service.get_model_info()

    return ModelInfoResponse(**info)


@model_router.post(
    "/reload",
    summary="Reload ML model",
)
async def reload_model() -> dict:
    """
    Reload ML model from disk.
    """

    success = ml_service.reload()

    if not success:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "status": "error",
                "message": "Failed to reload model",
            },
        )

    return {
        "status": "success",
        "message": "Model reloaded successfully",
        "model_version": ml_service.model_version,
        "reloaded_at": datetime.now(timezone.utc).isoformat(),
    }
"""
Module 2: Threat History Routes
Provides endpoints to retrieve stored threat analysis records.
"""

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Query

from app.audit_service import AuditService
from app.utils.logger import setup_logger

logger = setup_logger(__name__)

router = APIRouter()

# Singleton service
audit_service = AuditService()


@router.get(
    "/threats",
    summary="Get threat analysis history",
)
async def get_threats(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    threat_level: Optional[str] = None,
    source_ip: Optional[str] = None,
):

    records, total = await audit_service.get_records(
        page=page,
        page_size=page_size,
        threat_level=threat_level,
        source_ip=source_ip,
    )

    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "records": records,
    }


@router.get(
    "/threats/stats",
    summary="Get threat statistics",
)
async def get_stats():

    stats = await audit_service.get_stats()

    return stats


@router.get(
    "/threats/{analysis_id}",
    summary="Get threat by analysis ID",
)
async def get_threat_by_id(
    analysis_id: str
):

    record = await audit_service.get_by_id(
        analysis_id
    )

    if not record:
        return {
            "message": "Record not found"
        }

    return record
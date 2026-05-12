"""
Module 2: /api/v1/analyze Route
Core threat analysis endpoint.
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, status

# Models
from app.models import (
    AnalyzeRequest,
    ThreatAnalysisResponse,
    ThreatLevel
)

# Services
from app.ml_service import MLService
from app.audit_service import AuditService

# Logger
from app.utils.logger import setup_logger

logger = setup_logger(__name__)

router = APIRouter()

# Initialize Services
ml_service = MLService()
audit_service = AuditService()


@router.post(
    "/analyze",
    response_model=ThreatAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze API request for threats",
)
async def analyze_request(
    payload: AnalyzeRequest,
) -> ThreatAnalysisResponse:

    # Generate Analysis ID
    analysis_id = str(uuid.uuid4())

    logger.info(
        f"Analyzing request {analysis_id} "
        f"from {payload.source_ip}"
    )

    # Extract Features
    features = payload.features

    feature_vector = [
        features.request_rate_per_min,
        features.payload_size_bytes,
        float(features.unique_endpoints_hit),
        features.error_rate_ratio,
        features.geo_risk_score,
        features.time_of_day_score,
        features.header_anomaly_score,
    ]

    # Run ML Prediction
    try:
        (
            threat_score,
            confidence,
            contributions
        ) = ml_service.predict(feature_vector)

    except RuntimeError as e:

        logger.error(
            f"ML Service Error: {e}"
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="ML model is unavailable",
        )

    # Clamp Threat Score
    threat_score = max(
        0.0,
        min(1.0, threat_score)
    )

    # Threat Classification
    if threat_score >= 0.75:

        threat_level = ThreatLevel.HIGH
        recommended_action = "BLOCK"

    elif threat_score >= 0.45:

        threat_level = ThreatLevel.MEDIUM
        recommended_action = "THROTTLE"

    else:

        threat_level = ThreatLevel.LOW
        recommended_action = "ALLOW"

    # Save Audit Log
    await audit_service.log_analysis(
        analysis_id=analysis_id,
        source_ip=payload.source_ip,
        target_endpoint=payload.target_endpoint,
        http_method=payload.http_method.value,
        threat_score=threat_score,
        threat_level=threat_level.value,

        # TEMPORARY STATIC USER
        analyzed_by="test-user",
    )

    # Return Response
    return ThreatAnalysisResponse(
        analysis_id=analysis_id,
        source_ip=payload.source_ip,
        target_endpoint=payload.target_endpoint,

        threat_score=round(
            threat_score,
            4
        ),

        threat_level=threat_level,

        confidence=round(
            confidence,
            4
        ),

        recommended_action=recommended_action,

        feature_contributions={

            "request_rate_per_min":
                round(contributions[0], 4),

            "payload_size_bytes":
                round(contributions[1], 4),

            "unique_endpoints_hit":
                round(contributions[2], 4),

            "error_rate_ratio":
                round(contributions[3], 4),

            "geo_risk_score":
                round(contributions[4], 4),

            "time_of_day_score":
                round(contributions[5], 4),

            "header_anomaly_score":
                round(contributions[6], 4),
        },

        analyzed_at=datetime.now(
            timezone.utc
        ),

        model_version=ml_service.model_version,
    )
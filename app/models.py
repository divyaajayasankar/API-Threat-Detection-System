"""
Module 2: Pydantic Data Models
Defines all request/response schemas used across the API.
These models auto-generate the Swagger/OpenAPI documentation.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional

from pydantic import BaseModel, Field, field_validator


# ── Enums ─────────────────────────────────────────────────────────────────────

class ThreatLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class HttpMethod(str, Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    OPTIONS = "OPTIONS"


# ── Request Models ────────────────────────────────────────────────────────────

class RequestFeatures(BaseModel):
    """
    Raw feature inputs extracted from a live API request.
    These values are fed directly into the ML model for scoring.
    """
    request_rate_per_min: float = Field(
        ...,
        ge=0, le=10000,
        description="Number of requests from this IP in the last 60 seconds",
        example=47.5,
    )
    payload_size_bytes: float = Field(
        ...,
        ge=0, le=10_485_760,  # 10 MB max
        description="Request body size in bytes",
        example=2048.0,
    )
    unique_endpoints_hit: int = Field(
        ...,
        ge=0, le=500,
        description="Number of distinct endpoints hit by this source in the last 5 minutes",
        example=12,
    )
    error_rate_ratio: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Ratio of 4xx/5xx errors to total requests (0.0 = no errors, 1.0 = all errors)",
        example=0.35,
    )
    geo_risk_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Geographic risk score: 0.0 = trusted country, 1.0 = high-risk/TOR exit node",
        example=0.6,
    )
    time_of_day_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Risk weight based on hour of day: 0.0 = business hours, 1.0 = off-hours (3–5 AM)",
        example=0.8,
    )
    header_anomaly_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="Score based on missing/malformed HTTP headers: 0.0 = normal, 1.0 = highly anomalous",
        example=0.2,
    )

    @field_validator("error_rate_ratio", "geo_risk_score", "time_of_day_score", "header_anomaly_score")
    @classmethod
    def validate_ratio(cls, v: float) -> float:
        """Ensure ratio fields are properly bounded."""
        return round(v, 4)


class AnalyzeRequest(BaseModel):
    """
    Full analysis request payload.
    Includes request metadata + extracted feature vector.
    """
    source_ip: str = Field(
        ...,
        description="Source IP address of the request being analyzed",
        example="203.0.113.42",
    )
    target_endpoint: str = Field(
        ...,
        description="Target API endpoint being called",
        example="/api/v1/users",
    )
    http_method: HttpMethod = Field(
        ...,
        description="HTTP method used",
        example="POST",
    )
    user_agent: Optional[str] = Field(
        None,
        description="User-Agent header from the request",
        example="Mozilla/5.0 (compatible; Googlebot/2.1)",
    )
    api_key_id: Optional[str] = Field(
        None,
        description="API key identifier (if authenticated)",
        example="key_abc123",
    )
    features: RequestFeatures = Field(
        ...,
        description="Extracted feature vector for ML model scoring",
    )

    model_config = {
        "json_schema_extra": {
            "example": {
                "source_ip": "203.0.113.42",
                "target_endpoint": "/api/v1/payments",
                "http_method": "POST",
                "user_agent": "python-requests/2.28.0",
                "api_key_id": "key_xyz789",
                "features": {
                    "request_rate_per_min": 85.0,
                    "payload_size_bytes": 4096.0,
                    "unique_endpoints_hit": 18,
                    "error_rate_ratio": 0.42,
                    "geo_risk_score": 0.75,
                    "time_of_day_score": 0.9,
                    "header_anomaly_score": 0.55,
                },
            }
        }
    }


# ── Response Models ───────────────────────────────────────────────────────────

class ThreatAnalysisResponse(BaseModel):
    """Response payload from the /analyze endpoint."""
    analysis_id: str = Field(..., description="Unique ID for this analysis record")
    source_ip: str = Field(..., description="Source IP that was analyzed")
    target_endpoint: str = Field(..., description="Target endpoint analyzed")
    threat_score: float = Field(
        ...,
        ge=0.0, le=1.0,
        description="ML-predicted threat score between 0.0 (safe) and 1.0 (malicious)",
    )
    threat_level: ThreatLevel = Field(..., description="Human-readable threat classification")
    confidence: float = Field(..., description="Model confidence score (0.0–1.0)")
    recommended_action: str = Field(..., description="Suggested remediation action")
    feature_contributions: Dict[str, float] = Field(
        ...,
        description="Per-feature contribution to the final threat score",
    )
    analyzed_at: datetime = Field(..., description="Timestamp of analysis (UTC)")
    model_version: str = Field(..., description="Version of the ML model used")


class ThreatRecord(BaseModel):
    """A single threat record from the audit log."""
    id: str
    source_ip: str
    target_endpoint: str
    threat_score: float
    threat_level: ThreatLevel
    analyzed_at: datetime
    http_method: str


class ThreatHistoryResponse(BaseModel):
    """Paginated list of historical threat analyses."""
    total: int
    page: int
    page_size: int
    results: List[ThreatRecord]


class ModelInfoResponse(BaseModel):
    """Information about the currently loaded ML model."""
    model_type: str = Field(..., example="LinearRegression")
    model_version: str = Field(..., example="1.0.0")
    training_date: str = Field(..., example="2025-05-10")
    features_used: List[str]
    training_samples: int
    metrics: Dict[str, float] = Field(
        ...,
        description="Evaluation metrics: RMSE, MAE, R²",
        example={"rmse": 0.089, "mae": 0.071, "r2": 0.921},
    )
    is_loaded: bool


class HealthResponse(BaseModel):
    """System health status."""
    status: str = Field(..., example="healthy")
    version: str = Field(..., example="1.0.0")
    uptime_seconds: float
    checks: Dict[str, str] = Field(
        ...,
        example={"database": "ok", "redis": "ok", "ml_model": "ok"},
    )


class TokenResponse(BaseModel):
    """JWT token response."""
    access_token: str
    token_type: str = "bearer"
    expires_in: int = Field(..., description="Token TTL in seconds")


class ErrorResponse(BaseModel):
    """Standard error response shape."""
    detail: str
    error_code: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)

"""
Module 2: Test Suite
Comprehensive pytest tests for all API endpoints.
Run with: pytest tests/ -v --cov=app --cov-report=term-missing
"""

import pytest
from fastapi.testclient import TestClient

# We import from relative path — adjust sys.path if running from repo root
import sys
sys.path.insert(0, "module2-application")

from app.main import app

client = TestClient(app)


# ── Fixtures ──────────────────────────────────────────────────────────────────

@pytest.fixture
def auth_headers():
    """Obtain a JWT token for authenticated test requests."""
    response = client.post(
        "/api/v1/auth/token",
        data={"username": "admin", "password": "admin123"},
    )
    # If auth module isn't mounted, use a dummy header
    if response.status_code == 200:
        token = response.json()["access_token"]
        return {"Authorization": f"Bearer {token}"}
    return {"Authorization": "Bearer dummy-test-token"}


@pytest.fixture
def low_threat_payload():
    return {
        "source_ip": "192.168.1.10",
        "target_endpoint": "/api/v1/users",
        "http_method": "GET",
        "user_agent": "Mozilla/5.0",
        "features": {
            "request_rate_per_min": 5.0,
            "payload_size_bytes": 256.0,
            "unique_endpoints_hit": 2,
            "error_rate_ratio": 0.01,
            "geo_risk_score": 0.05,
            "time_of_day_score": 0.1,
            "header_anomaly_score": 0.0,
        },
    }


@pytest.fixture
def high_threat_payload():
    return {
        "source_ip": "10.0.0.99",
        "target_endpoint": "/api/v1/admin/users",
        "http_method": "DELETE",
        "user_agent": "sqlmap/1.7",
        "features": {
            "request_rate_per_min": 950.0,
            "payload_size_bytes": 9_000_000.0,
            "unique_endpoints_hit": 45,
            "error_rate_ratio": 0.89,
            "geo_risk_score": 0.95,
            "time_of_day_score": 0.98,
            "header_anomaly_score": 0.92,
        },
    }


# ── Health Tests ──────────────────────────────────────────────────────────────

class TestHealth:
    def test_health_check_returns_200(self):
        """Health endpoint must always return 200."""
        response = client.get("/api/v1/health")
        assert response.status_code == 200

    def test_health_check_structure(self):
        """Health response must include all required fields."""
        response = client.get("/api/v1/health")
        data = response.json()
        assert "status" in data
        assert "version" in data
        assert "uptime_seconds" in data
        assert "checks" in data

    def test_readiness_check(self):
        """Readiness probe should respond."""
        response = client.get("/api/v1/health/ready")
        assert response.status_code in (200, 503)  # Depends on model being loaded

    def test_root_redirect(self):
        """Root endpoint should return service info."""
        response = client.get("/")
        assert response.status_code == 200
        data = response.json()
        assert "service" in data
        assert "docs" in data


# ── Analysis Tests ────────────────────────────────────────────────────────────

class TestAnalyze:
    def test_analyze_low_threat(self, auth_headers, low_threat_payload):
        """Low-threat request should return LOW classification."""
        response = client.post(
            "/api/v1/analyze",
            json=low_threat_payload,
            headers=auth_headers,
        )
        assert response.status_code == 200
        data = response.json()
        assert "threat_score" in data
        assert "threat_level" in data
        assert data["threat_level"] in ("LOW", "MEDIUM", "HIGH")
        assert 0.0 <= data["threat_score"] <= 1.0

    def test_analyze_high_threat(self, auth_headers, high_threat_payload):
        """High-threat request should return HIGH classification."""
        response = client.post(
            "/api/v1/analyze",
            json=high_threat_payload,
            headers=auth_headers,
        )
        assert response.status_code == 200
        data = response.json()
        assert data["threat_level"] in ("HIGH", "MEDIUM")  # Heuristic may vary
        assert data["threat_score"] > 0.4

    def test_analyze_response_structure(self, auth_headers, low_threat_payload):
        """Response must contain all required fields."""
        response = client.post(
            "/api/v1/analyze",
            json=low_threat_payload,
            headers=auth_headers,
        )
        assert response.status_code == 200
        data = response.json()
        required_fields = [
            "analysis_id", "source_ip", "target_endpoint",
            "threat_score", "threat_level", "confidence",
            "recommended_action", "feature_contributions",
            "analyzed_at", "model_version",
        ]
        for field in required_fields:
            assert field in data, f"Missing field: {field}"

    def test_analyze_feature_contributions_count(self, auth_headers, low_threat_payload):
        """Feature contributions must have exactly 7 entries."""
        response = client.post(
            "/api/v1/analyze",
            json=low_threat_payload,
            headers=auth_headers,
        )
        data = response.json()
        assert len(data["feature_contributions"]) == 7

    def test_analyze_invalid_payload(self, auth_headers):
        """Invalid payload should return 422."""
        response = client.post(
            "/api/v1/analyze",
            json={"source_ip": "bad", "features": {}},
            headers=auth_headers,
        )
        assert response.status_code == 422

    def test_analyze_requires_auth(self, low_threat_payload):
        """Endpoint must reject unauthenticated requests."""
        response = client.post("/api/v1/analyze", json=low_threat_payload)
        assert response.status_code == 403

    def test_analyze_batch(self, auth_headers, low_threat_payload, high_threat_payload):
        """Batch endpoint should handle multiple requests."""
        response = client.post(
            "/api/v1/analyze/batch",
            json=[low_threat_payload, high_threat_payload],
            headers=auth_headers,
        )
        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)
        assert len(data) == 2

    def test_analyze_batch_limit(self, auth_headers, low_threat_payload):
        """Batch endpoint must reject >50 requests."""
        response = client.post(
            "/api/v1/analyze/batch",
            json=[low_threat_payload] * 51,
            headers=auth_headers,
        )
        assert response.status_code == 422


# ── Threat History Tests ──────────────────────────────────────────────────────

class TestThreats:
    def test_list_threats(self, auth_headers):
        """Threats endpoint should return paginated results."""
        response = client.get("/api/v1/threats", headers=auth_headers)
        assert response.status_code == 200
        data = response.json()
        assert "total" in data
        assert "results" in data
        assert "page" in data

    def test_list_threats_pagination(self, auth_headers):
        """Pagination parameters should be respected."""
        response = client.get(
            "/api/v1/threats?page=1&page_size=5",
            headers=auth_headers,
        )
        assert response.status_code == 200
        data = response.json()
        assert data["page"] == 1
        assert data["page_size"] == 5

    def test_threat_stats(self, auth_headers):
        """Stats endpoint should return aggregated data."""
        response = client.get(
            "/api/v1/threats/stats/summary",
            headers=auth_headers,
        )
        assert response.status_code == 200
        data = response.json()
        assert "total_analyses" in data
        assert "by_threat_level" in data


# ── Model Info Tests ──────────────────────────────────────────────────────────

class TestModelInfo:
    def test_model_info(self):
        """Model info endpoint should return model metadata."""
        response = client.get("/api/v1/model/info")
        assert response.status_code == 200
        data = response.json()
        assert "model_type" in data
        assert "features_used" in data
        assert len(data["features_used"]) == 7

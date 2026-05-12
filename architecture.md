# Module 1: System Architecture Design
## API Threat Detection System

---

## 1.1 High-Level System Architecture

```mermaid
graph TB
    subgraph CLIENT["🌐 Client Layer"]
        A[Web App / Mobile]
        B[API Consumer]
        C[Postman / Swagger]
    end

    subgraph GATEWAY["🔀 API Gateway Layer"]
        D[Nginx Reverse Proxy]
        E[Rate Limiter]
        F[JWT Auth Middleware]
    end

    subgraph APP["⚙️ Application Layer (FastAPI)"]
        G[/api/v1/analyze]
        H[/api/v1/threats]
        I[/api/v1/health]
        J[/api/v1/model]
    end

    subgraph ML["🤖 ML Layer"]
        K[Feature Extractor]
        L[Linear Regression Model]
        M[Threat Scorer]
        N[MLflow Tracker]
    end

    subgraph DATA["💾 Data Layer"]
        O[(PostgreSQL - Audit Logs)]
        P[(Redis - Rate Limit Cache)]
        Q[(Model Registry - MLflow)]
    end

    subgraph OBS["📊 Observability"]
        R[Prometheus Metrics]
        S[Grafana Dashboards]
        T[Structured Logs]
    end

    A --> D
    B --> D
    C --> D
    D --> E --> F --> G
    F --> H
    F --> I
    F --> J
    G --> K --> L --> M
    M --> O
    E --> P
    L --> N --> Q
    APP --> R --> S
    APP --> T
```

---

## 1.2 Request Flow Sequence Diagram

```mermaid
sequenceDiagram
    participant C as Client
    participant N as Nginx
    participant RL as Rate Limiter
    participant Auth as JWT Auth
    participant API as FastAPI App
    participant ML as ML Service
    participant DB as PostgreSQL
    participant Cache as Redis

    C->>N: POST /api/v1/analyze (API Request)
    N->>RL: Check rate limit
    RL->>Cache: GET ip_request_count
    Cache-->>RL: count = 45
    RL->>N: Allow (limit: 100/min)
    N->>Auth: Validate JWT Token
    Auth-->>N: Token valid, user_id=123
    N->>API: Forward request + metadata
    API->>ML: Extract features from request
    ML->>ML: Run LinearRegression.predict()
    ML-->>API: threat_score = 0.87 (HIGH)
    API->>DB: INSERT audit_log (async)
    API-->>C: 200 OK {threat_score, classification, details}

    Note over ML: If threat_score > 0.75 → ALERT
```

---

## 1.3 ML Pipeline Architecture

```mermaid
graph LR
    subgraph INGEST["Data Ingestion"]
        A[Raw API Logs] --> B[Log Parser]
        B --> C[Feature Engineering]
    end

    subgraph FEATURES["Feature Set"]
        C --> D[request_rate_per_min]
        C --> E[payload_size_bytes]
        C --> F[unique_endpoints_hit]
        C --> G[error_rate_ratio]
        C --> H[geo_risk_score]
        C --> I[time_of_day_score]
        C --> J[header_anomaly_score]
    end

    subgraph TRAIN["Model Training"]
        D & E & F & G & H & I & J --> K[Feature Matrix X]
        K --> L[Train/Test Split 80/20]
        L --> M[LinearRegression fit]
        M --> N[Model Evaluation]
        N --> O{RMSE < threshold?}
        O -->|Yes| P[Save Model Artifact]
        O -->|No| Q[Retrain with new params]
        Q --> M
    end

    subgraph SERVE["Model Serving"]
        P --> R[Load via joblib]
        R --> S[/predict endpoint]
        S --> T[Threat Score 0.0–1.0]
        T --> U{Score > 0.75?}
        U -->|Yes| V[🚨 HIGH THREAT]
        U -->|No| W[Score > 0.45?]
        W -->|Yes| X[⚠️ MEDIUM THREAT]
        W -->|No| Y[✅ LOW THREAT]
    end
```

---

## 1.4 Containerization Architecture

```mermaid
graph TB
    subgraph HOST["Host Machine"]
        subgraph COMPOSE["Docker Compose Network: threat-net"]
            subgraph NGINX_C["nginx container :80/:443"]
                N[Nginx Reverse Proxy]
            end
            subgraph APP_C["app container :8000"]
                A[FastAPI + Uvicorn]
            end
            subgraph DB_C["postgres container :5432"]
                D[(PostgreSQL 15)]
            end
            subgraph REDIS_C["redis container :6379"]
                R[(Redis 7)]
            end
            subgraph ML_C["mlflow container :5001"]
                M[MLflow Tracking Server]
            end
        end
        V1[/models volume/]
        V2[/postgres_data volume/]
    end

    N --> A
    A --> D
    A --> R
    A --> M
    M --> V1
    D --> V2
```

---

## 1.5 CI/CD Pipeline Architecture

```mermaid
graph LR
    subgraph DEV["Developer"]
        A[git push / PR]
    end

    subgraph GH["GitHub Actions"]
        B[Trigger: push to main/dev]
        C[Job: lint & test]
        D[Job: build Docker image]
        E[Job: train & validate ML model]
        F[Job: push to Docker Hub]
        G[Job: deploy to staging]
        H[Job: integration tests]
        I[Job: deploy to production]
    end

    subgraph INFRA["Infrastructure"]
        J[Docker Hub Registry]
        K[Staging Server]
        L[Production Server]
    end

    A --> B --> C --> D --> E
    E --> F --> G --> H --> I
    F --> J
    G --> K
    I --> L
```

---

## 1.6 Threat Classification Model

| Score Range | Classification | Action |
|-------------|---------------|--------|
| 0.75 – 1.00 | 🚨 HIGH THREAT | Block + Alert + Log |
| 0.45 – 0.74 | ⚠️ MEDIUM THREAT | Throttle + Log |
| 0.00 – 0.44 | ✅ LOW THREAT | Allow + Log |

## 1.7 Feature Engineering Reference

| Feature | Description | Range |
|---------|-------------|-------|
| `request_rate_per_min` | Requests per minute from source IP | 0–1000 |
| `payload_size_bytes` | Request body size in bytes | 0–10MB |
| `unique_endpoints_hit` | Distinct endpoints in last 5 min | 0–50 |
| `error_rate_ratio` | 4xx/5xx errors / total requests | 0.0–1.0 |
| `geo_risk_score` | Country-based risk (TOR, known bad) | 0.0–1.0 |
| `time_of_day_score` | Risk weight by hour (off-hours = higher) | 0.0–1.0 |
| `header_anomaly_score` | Missing/malformed headers score | 0.0–1.0 |

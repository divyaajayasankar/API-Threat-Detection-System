# API Threat Detection System
## End-to-End ML-Powered Security Platform

```
╔══════════════════════════════════════════════════════════════╗
║          API THREAT DETECTION SYSTEM v1.0.0                 ║
║   Modules 1–5 | FastAPI + ML + Docker + GitHub Actions      ║
╚══════════════════════════════════════════════════════════════╝
```

## 📁 Repository Structure

```
api-threat-detection/
├── module1-architecture/       # System design & architecture diagrams
│   ├── architecture.md
│   └── diagrams/
├── module2-application/        # FastAPI application + Swagger/Postman
│   ├── app/
│   │   ├── main.py             # FastAPI entry point
│   │   ├── models.py           # Pydantic models
│   │   ├── routes/             # API route handlers
│   │   ├── services/           # Business logic
│   │   └── utils/              # Helpers & middleware
│   ├── tests/                  # Pytest test suite
│   └── postman_collection.json # Postman collection
├── module3-containerization/   # Docker + Docker Compose
│   ├── Dockerfile
│   ├── docker-compose.yml
│   └── nginx.conf
├── module4-mlops/              # ML model development & serving
│   ├── models/                 # Trained model artifacts
│   ├── data/                   # Sample & synthetic data
│   └── scripts/                # Training, evaluation, serving
└── module5-cicd/               # GitHub Actions CI/CD pipeline
    └── .github/workflows/
```

## 🚀 Quick Start

```bash
# 1. Clone & install dependencies
pip install -r module2-application/requirements.txt

# 2. Train the ML model
python module4-mlops/scripts/train_model.py

# 3. Run the application
uvicorn module2-application.app.main:app --reload --port 8000

# 4. Or run with Docker
docker-compose -f module3-containerization/docker-compose.yml up --build

# 5. Access Swagger UI
open http://localhost:8000/docs
```

## 📋 Modules Overview

| Module | Description | Key Tech |
|--------|-------------|----------|
| 1 | Architecture Design | Mermaid diagrams |
| 2 | Application Development | FastAPI, Swagger, Postman |
| 3 | Containerization | Docker, Docker Compose, Nginx |
| 4 | ML Ops | Scikit-learn, MLflow, Linear Regression |
| 5 | CI/CD Pipeline | GitHub Actions, pytest, Docker Hub |

## 🔒 Security Features

- JWT Authentication & Authorization
- Rate limiting per IP/API key
- Anomaly detection via ML model
- Request signature validation
- Real-time threat scoring
- Audit logging

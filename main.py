"""
API Threat Detection System - Main Application
"""

import time
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

# Routes
from app.routes import analyze
from app.routes import threats
from app.routes import health
from app.routes import model_info

# Utils
from app.utils.logger import setup_logger
from app.utils.database import init_db
from app.utils.metrics import setup_metrics


# Logger
logger = setup_logger(__name__)


# Application lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting API Threat Detection System...")

    await init_db()

    logger.info("Database initialized")

    yield

    logger.info("Shutting down API Threat Detection System...")


# FastAPI App
app = FastAPI(
    title="API Threat Detection System",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Metrics Setup
setup_metrics(app)


# Request Logging Middleware
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start = time.time()

    response = await call_next(request)

    duration_ms = round((time.time() - start) * 1000, 2)

    logger.info(
        f"{request.method} {request.url.path} "
        f"Status={response.status_code} "
        f"Time={duration_ms}ms"
    )

    response.headers["X-Response-Time-Ms"] = str(duration_ms)

    return response


# Global Exception Handler
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}")

    return JSONResponse(
        status_code=500,
        content={"detail": "Internal Server Error"},
    )


# Routers
app.include_router(
    health.router,
    prefix="/api/v1",
    tags=["Health"],
)

app.include_router(
    analyze.router,
    prefix="/api/v1",
    tags=["Threat Analysis"],
)

app.include_router(
    threats.router,
    prefix="/api/v1",
    tags=["Threat History"],
)

app.include_router(
    model_info.router,
    prefix="/api/v1",
    tags=["Model Info"],
)


# Root Endpoint
@app.get("/")
async def root():
    return {
        "service": "API Threat Detection System",
        "version": "1.0.0",
        "docs": "/docs",
    }


# Run Server
if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
    )
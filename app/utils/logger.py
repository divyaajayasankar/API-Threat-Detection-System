"""Module 2: Shared Utilities — Logger, Database stub, Metrics"""

# ── Logger ────────────────────────────────────────────────────────────────────
import logging
import json
import sys
from datetime import datetime, timezone


def setup_logger(name: str) -> logging.Logger:
    """
    Create a structured JSON logger.
    In production, ship these logs to Elasticsearch / CloudWatch.
    """
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(StructuredFormatter())
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


class StructuredFormatter(logging.Formatter):
    """Emit log records as JSON lines."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        # Merge any extra fields
        for key, val in vars(record).items():
            if key not in (
                "name", "msg", "args", "levelname", "levelno", "pathname",
                "filename", "module", "exc_info", "exc_text", "stack_info",
                "lineno", "funcName", "created", "msecs", "relativeCreated",
                "thread", "threadName", "processName", "process", "message",
                "taskName",
            ):
                log_obj[key] = val
        return json.dumps(log_obj)


# ── Database stub ─────────────────────────────────────────────────────────────
async def init_db():
    """
    Initialize database connection pool.
    In production, use:
        from sqlalchemy.ext.asyncio import create_async_engine
        engine = create_async_engine(DATABASE_URL)
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    """
    logger = setup_logger("database")
    logger.info("Database initialized (in-memory mode for development)")


async def get_db_status() -> str:
    """Ping the database and return 'ok' or 'error'."""
    try:
        # await db.execute("SELECT 1")
        return "ok"
    except Exception:
        return "error"


# ── Metrics ───────────────────────────────────────────────────────────────────
def setup_metrics(app):
    """
    Set up Prometheus metrics middleware.
    In production, install: pip install prometheus-fastapi-instrumentator
    Then:
        from prometheus_fastapi_instrumentator import Instrumentator
        Instrumentator().instrument(app).expose(app)
    """
    logger = setup_logger("metrics")
    logger.info("Metrics endpoint: /metrics (Prometheus format)")
    # Stub — no-op in dev

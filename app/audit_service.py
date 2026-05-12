"""
Module 2: Audit Service
Stores threat analysis records in memory.
"""

from collections import defaultdict
from datetime import datetime, timezone
from typing import List, Optional, Tuple

from app.models import ThreatRecord
from app.utils.logger import setup_logger

# Logger
logger = setup_logger(__name__)


class AuditService:

    _instance = None

    def __new__(cls):

        if cls._instance is None:

            cls._instance = super().__new__(cls)

            cls._instance._store = {}

        return cls._instance

    async def log_analysis(
        self,
        analysis_id: str,
        source_ip: str,
        target_endpoint: str,
        http_method: str,
        threat_score: float,
        threat_level: str,
        analyzed_by: str,
    ) -> None:

        record = {
            "id": analysis_id,
            "source_ip": source_ip,
            "target_endpoint": target_endpoint,
            "http_method": http_method,
            "threat_score": threat_score,
            "threat_level": threat_level,
            "analyzed_at": datetime.now(timezone.utc),
            "analyzed_by": analyzed_by,
        }

        self._store[analysis_id] = record

        logger.info(
            f"Audit log saved: {analysis_id}"
        )

    async def get_records(
        self,
        page: int = 1,
        page_size: int = 20,
        threat_level: Optional[str] = None,
        source_ip: Optional[str] = None,
        from_date: Optional[datetime] = None,
        to_date: Optional[datetime] = None,
    ) -> Tuple[List[ThreatRecord], int]:

        records = list(self._store.values())

        # Filters
        if threat_level:
            records = [
                r for r in records
                if r["threat_level"] == threat_level
            ]

        if source_ip:
            records = [
                r for r in records
                if r["source_ip"] == source_ip
            ]

        if from_date:
            records = [
                r for r in records
                if r["analyzed_at"] >= from_date
            ]

        if to_date:
            records = [
                r for r in records
                if r["analyzed_at"] <= to_date
            ]

        # Sort newest first
        records.sort(
            key=lambda r: r["analyzed_at"],
            reverse=True
        )

        total = len(records)

        start = (page - 1) * page_size

        page_records = records[
            start: start + page_size
        ]

        return [

            ThreatRecord(
                id=r["id"],
                source_ip=r["source_ip"],
                target_endpoint=r["target_endpoint"],
                threat_score=r["threat_score"],
                threat_level=r["threat_level"],
                analyzed_at=r["analyzed_at"],
                http_method=r["http_method"],
            )

            for r in page_records

        ], total

    async def get_by_id(
        self,
        analysis_id: str
    ) -> Optional[ThreatRecord]:

        record = self._store.get(analysis_id)

        if not record:
            return None

        return ThreatRecord(
            id=record["id"],
            source_ip=record["source_ip"],
            target_endpoint=record["target_endpoint"],
            threat_score=record["threat_score"],
            threat_level=record["threat_level"],
            analyzed_at=record["analyzed_at"],
            http_method=record["http_method"],
        )

    async def get_stats(self) -> dict:

        records = list(self._store.values())

        if not records:

            return {
                "total_analyses": 0,

                "by_threat_level": {
                    "LOW": 0,
                    "MEDIUM": 0,
                    "HIGH": 0,
                },

                "top_source_ips": [],

                "avg_threat_score": 0.0,
            }

        by_level = defaultdict(int)

        ip_counts = defaultdict(int)

        for r in records:

            by_level[r["threat_level"]] += 1

            ip_counts[r["source_ip"]] += 1

        avg_score = sum(
            r["threat_score"]
            for r in records
        ) / len(records)

        top_ips = sorted(
            ip_counts.items(),
            key=lambda x: x[1],
            reverse=True
        )[:10]

        return {

            "total_analyses": len(records),

            "by_threat_level": {
                "LOW": by_level["LOW"],
                "MEDIUM": by_level["MEDIUM"],
                "HIGH": by_level["HIGH"],
            },

            "top_source_ips": [
                {
                    "ip": ip,
                    "count": count
                }

                for ip, count in top_ips
            ],

            "avg_threat_score": round(avg_score, 4),
        }
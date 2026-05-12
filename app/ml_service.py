"""
Module 2 / Module 4: ML Service
Loads the trained model artifact and exposes prediction methods.
"""

import os
import json
from pathlib import Path
from typing import List, Tuple

import numpy as np
import joblib

from app.utils.logger import setup_logger

# Logger
logger = setup_logger(__name__)

# Model Paths
MODEL_DIR = Path(os.getenv("MODEL_DIR", "module4-mlops/models"))
MODEL_PATH = MODEL_DIR / "threat_model.pkl"
METADATA_PATH = MODEL_DIR / "model_metadata.json"

# Feature Names
FEATURE_NAMES = [
    "request_rate_per_min",
    "payload_size_bytes",
    "unique_endpoints_hit",
    "error_rate_ratio",
    "geo_risk_score",
    "time_of_day_score",
    "header_anomaly_score",
]


class MLService:
    """
    Singleton ML Service for threat prediction
    """

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)

            cls._instance._model = None
            cls._instance._scaler = None
            cls._instance._metadata = {}
            cls._instance._loaded = False

            cls._instance._load()

        return cls._instance

    # ----------------------------
    # Load Model
    # ----------------------------
    def _load(self) -> bool:
        try:
            if MODEL_PATH.exists():
                artifact = joblib.load(MODEL_PATH)

                self._model = artifact.get("model")
                self._scaler = artifact.get("scaler")

                self._loaded = True

                logger.info(f"ML model loaded from {MODEL_PATH}")

            else:
                logger.warning(f"Model file not found at {MODEL_PATH}")
                self._loaded = False

            # Load metadata
            if METADATA_PATH.exists():
                with open(METADATA_PATH, "r") as f:
                    self._metadata = json.load(f)

        except Exception as e:
            logger.error(f"Failed to load ML model: {e}")
            self._loaded = False

        return self._loaded

    # ----------------------------
    # Reload Model
    # ----------------------------
    def reload(self) -> bool:
        self._model = None
        self._scaler = None
        self._loaded = False
        return self._load()

    # ----------------------------
    # Properties
    # ----------------------------
    @property
    def is_loaded(self) -> bool:
        return self._loaded

    @property
    def model_version(self) -> str:
        return self._metadata.get("model_version", "1.0.0")

    # ----------------------------
    # Prediction
    # ----------------------------
    def predict(self, feature_vector: List[float]) -> Tuple[float, float, List[float]]:

        X = np.array(feature_vector, dtype=np.float64).reshape(1, -1)

        # ----------------------------
        # REAL MODEL PATH
        # ----------------------------
        if self._loaded and self._model is not None:

            if self._scaler is not None:
                X_scaled = self._scaler.transform(X)
            else:
                X_scaled = X

            raw_score = float(self._model.predict(X_scaled)[0])

            threat_score = max(0.0, min(1.0, raw_score))

            coefficients = getattr(
                self._model,
                "coef_",
                np.zeros(len(feature_vector))
            )

            contributions = [
                float(coef * val)
                for coef, val in zip(coefficients, X_scaled[0])
            ]

            confidence = 0.5 + abs(threat_score - 0.5)

        # ----------------------------
        # FALLBACK MODEL
        # ----------------------------
        else:

            weights = [0.20, 0.05, 0.15, 0.25, 0.15, 0.10, 0.10]

            normalized = [
                min(feature_vector[0] / 100.0, 1.0),
                min(feature_vector[1] / 10240.0, 1.0),
                min(feature_vector[2] / 50.0, 1.0),
                feature_vector[3],
                feature_vector[4],
                feature_vector[5],
                feature_vector[6],
            ]

            threat_score = sum(w * v for w, v in zip(weights, normalized))
            threat_score = max(0.0, min(1.0, threat_score))

            contributions = [w * v for w, v in zip(weights, normalized)]
            confidence = 0.70

        return threat_score, confidence, contributions

    # ----------------------------
    # Model Info
    # ----------------------------
    def get_model_info(self) -> dict:

        return {
            "model_type": self._metadata.get("model_type", "LinearRegression"),
            "model_version": self.model_version,
            "training_date": self._metadata.get("training_date", "N/A"),
            "features_used": FEATURE_NAMES,
            "training_samples": self._metadata.get("training_samples", 0),
            "metrics": self._metadata.get(
                "metrics",
                {"rmse": 0.0, "mae": 0.0, "r2": 0.0},
            ),
            "is_loaded": self._loaded,
        }
"""
Module 4: ML Ops — Model Training Script
=========================================
Trains a Linear Regression model to predict API threat scores.

Pipeline:
  1. Generate synthetic labeled training data
  2. Feature engineering & normalization
  3. Train/test split (80/20)
  4. Train LinearRegression model
  5. Evaluate: RMSE, MAE, R²
  6. Save model artifact + metadata via joblib
  7. Log experiment to MLflow (optional)

Usage:
  python module4-mlops/scripts/train_model.py
  python module4-mlops/scripts/train_model.py --samples 5000 --output models/
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LinearRegression
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.preprocessing import StandardScaler

# ── Configuration ─────────────────────────────────────────────────────────────
FEATURE_NAMES = [
    "request_rate_per_min",
    "payload_size_bytes",
    "unique_endpoints_hit",
    "error_rate_ratio",
    "geo_risk_score",
    "time_of_day_score",
    "header_anomaly_score",
]
MODEL_VERSION = "1.0.0"
RANDOM_SEED = 42


# ── Data Generation ───────────────────────────────────────────────────────────

def generate_synthetic_data(n_samples: int = 2000) -> pd.DataFrame:
    """
    Generate synthetic labeled API request data for training.

    Label generation logic (ground-truth threat score):
      - Benign traffic: low rates, small payloads, few endpoints, low error rates
      - Scraper traffic: high rates, medium payloads, many endpoints
      - Attack traffic: very high rates, large payloads, high error rates, high geo risk
      - Mixed/grey-area: random combinations with added noise

    Returns a DataFrame with 7 features + 'threat_score' label (0.0–1.0).
    """
    rng = np.random.default_rng(RANDOM_SEED)
    records = []

    # ── Profile: Benign (40% of data) ─────────────────────────────────────────
    n_benign = int(n_samples * 0.40)
    for _ in range(n_benign):
        record = {
            "request_rate_per_min": rng.uniform(1, 30),
            "payload_size_bytes": rng.uniform(100, 2048),
            "unique_endpoints_hit": rng.integers(1, 6),
            "error_rate_ratio": rng.uniform(0.0, 0.05),
            "geo_risk_score": rng.uniform(0.0, 0.15),
            "time_of_day_score": rng.uniform(0.0, 0.3),
            "header_anomaly_score": rng.uniform(0.0, 0.05),
        }
        # Label: 0.05–0.25 (safe traffic)
        record["threat_score"] = rng.uniform(0.05, 0.25)
        records.append(record)

    # ── Profile: Scraper / Bot (20% of data) ─────────────────────────────────
    n_scraper = int(n_samples * 0.20)
    for _ in range(n_scraper):
        record = {
            "request_rate_per_min": rng.uniform(50, 200),
            "payload_size_bytes": rng.uniform(512, 4096),
            "unique_endpoints_hit": rng.integers(10, 35),
            "error_rate_ratio": rng.uniform(0.05, 0.25),
            "geo_risk_score": rng.uniform(0.1, 0.5),
            "time_of_day_score": rng.uniform(0.3, 0.7),
            "header_anomaly_score": rng.uniform(0.1, 0.4),
        }
        # Label: 0.35–0.60 (medium threat)
        record["threat_score"] = rng.uniform(0.35, 0.60)
        records.append(record)

    # ── Profile: Attack (25% of data) ────────────────────────────────────────
    n_attack = int(n_samples * 0.25)
    for _ in range(n_attack):
        record = {
            "request_rate_per_min": rng.uniform(300, 1000),
            "payload_size_bytes": rng.uniform(50_000, 10_000_000),
            "unique_endpoints_hit": rng.integers(20, 50),
            "error_rate_ratio": rng.uniform(0.5, 1.0),
            "geo_risk_score": rng.uniform(0.6, 1.0),
            "time_of_day_score": rng.uniform(0.6, 1.0),
            "header_anomaly_score": rng.uniform(0.5, 1.0),
        }
        # Label: 0.75–1.00 (high threat)
        record["threat_score"] = rng.uniform(0.75, 1.00)
        records.append(record)

    # ── Profile: Ambiguous / Grey-area (15% of data) ─────────────────────────
    n_grey = n_samples - n_benign - n_scraper - n_attack
    for _ in range(n_grey):
        record = {
            "request_rate_per_min": rng.uniform(0, 500),
            "payload_size_bytes": rng.uniform(0, 5_000_000),
            "unique_endpoints_hit": int(rng.integers(1, 40)),
            "error_rate_ratio": rng.uniform(0.0, 1.0),
            "geo_risk_score": rng.uniform(0.0, 1.0),
            "time_of_day_score": rng.uniform(0.0, 1.0),
            "header_anomaly_score": rng.uniform(0.0, 1.0),
        }
        # Label derived from feature-weighted sum + noise
        score = (
            0.20 * min(record["request_rate_per_min"] / 500, 1.0)
            + 0.10 * min(record["payload_size_bytes"] / 5_000_000, 1.0)
            + 0.15 * min(record["unique_endpoints_hit"] / 40, 1.0)
            + 0.25 * record["error_rate_ratio"]
            + 0.15 * record["geo_risk_score"]
            + 0.10 * record["time_of_day_score"]
            + 0.05 * record["header_anomaly_score"]
        )
        record["threat_score"] = float(np.clip(score + rng.normal(0, 0.05), 0.0, 1.0))
        records.append(record)

    df = pd.DataFrame(records)

    # Add some noise to features (simulates real-world measurement error)
    for col in FEATURE_NAMES:
        if col in ("error_rate_ratio", "geo_risk_score", "time_of_day_score", "header_anomaly_score"):
            noise = rng.normal(0, 0.01, size=len(df))
            df[col] = np.clip(df[col] + noise, 0.0, 1.0)

    print(f"✅ Generated {len(df)} synthetic samples")
    print(f"   Threat score distribution:")
    print(f"   LOW  (<0.45):   {(df['threat_score'] < 0.45).sum():4d} samples")
    print(f"   MED  (0.45-0.75): {((df['threat_score'] >= 0.45) & (df['threat_score'] < 0.75)).sum():4d} samples")
    print(f"   HIGH (>=0.75):  {(df['threat_score'] >= 0.75).sum():4d} samples")

    return df.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)


# ── Feature Engineering ───────────────────────────────────────────────────────

def engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Apply feature transformations to improve model performance.
    Log-transform skewed features (request_rate, payload_size).
    """
    df = df.copy()

    # Log-transform right-skewed features (add 1 to avoid log(0))
    df["log_request_rate"] = np.log1p(df["request_rate_per_min"])
    df["log_payload_size"] = np.log1p(df["payload_size_bytes"])

    # Interaction features
    df["rate_x_error"] = df["request_rate_per_min"] * df["error_rate_ratio"]
    df["geo_x_time"] = df["geo_risk_score"] * df["time_of_day_score"]

    return df


# ── Training Pipeline ─────────────────────────────────────────────────────────

def train(n_samples: int, output_dir: Path) -> dict:
    """
    Full training pipeline:
    1. Generate data
    2. Feature engineering
    3. Train/test split
    4. Scale features
    5. Train LinearRegression
    6. Evaluate & cross-validate
    7. Save artifacts
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    print("\n" + "═" * 60)
    print("  MODULE 4: ML MODEL TRAINING — Linear Regression")
    print("═" * 60)

    # ── 1. Data ───────────────────────────────────────────────────────────────
    print(f"\n📊 Generating {n_samples} synthetic training samples...")
    df = generate_synthetic_data(n_samples)

    # Save raw data for reference
    data_path = output_dir.parent / "data" / "synthetic_training_data.csv"
    data_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(data_path, index=False)
    print(f"   Raw data saved → {data_path}")

    # ── 2. Feature Engineering ────────────────────────────────────────────────
    print("\n🔧 Engineering features...")
    df_eng = engineer_features(df)

    # Use only the 7 original features for the model
    # (engineered features can be added in v2 after A/B testing)
    X = df_eng[FEATURE_NAMES].values
    y = df_eng["threat_score"].values

    # ── 3. Train/Test Split ───────────────────────────────────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=RANDOM_SEED
    )
    print(f"   Train: {len(X_train)} samples | Test: {len(X_test)} samples")

    # ── 4. Scaling ────────────────────────────────────────────────────────────
    print("\n⚖️  Scaling features (StandardScaler)...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Print feature statistics
    for i, feat in enumerate(FEATURE_NAMES):
        print(f"   {feat:30s}  mean={scaler.mean_[i]:10.4f}  std={scaler.scale_[i]:10.4f}")

    # ── 5. Train LinearRegression ─────────────────────────────────────────────
    print("\n🤖 Training LinearRegression model...")
    model = LinearRegression(
        fit_intercept=True,
        copy_X=True,
        n_jobs=-1,
    )
    model.fit(X_train_scaled, y_train)

    print(f"   Intercept: {model.intercept_:.6f}")
    print("   Coefficients (feature weights):")
    for feat, coef in zip(FEATURE_NAMES, model.coef_):
        bar = "▓" * int(abs(coef) * 30) if abs(coef) * 30 >= 1 else "░"
        direction = "↑" if coef > 0 else "↓"
        print(f"     {feat:30s}  {direction} {coef:+.6f}  {bar}")

    # ── 6. Evaluate ───────────────────────────────────────────────────────────
    print("\n📈 Evaluating on test set...")
    y_pred = model.predict(X_test_scaled)
    y_pred_clipped = np.clip(y_pred, 0.0, 1.0)

    rmse = float(np.sqrt(mean_squared_error(y_test, y_pred_clipped)))
    mae = float(mean_absolute_error(y_test, y_pred_clipped))
    r2 = float(r2_score(y_test, y_pred_clipped))

    print(f"   RMSE : {rmse:.6f}")
    print(f"   MAE  : {mae:.6f}")
    print(f"   R²   : {r2:.6f}")

    # Cross-validation (5-fold)
    print("\n🔁 Running 5-fold cross-validation...")
    cv_scores = cross_val_score(
        LinearRegression(),
        scaler.transform(X),
        y,
        cv=5,
        scoring="neg_root_mean_squared_error",
    )
    cv_rmse_scores = -cv_scores
    print(f"   CV RMSE: {cv_rmse_scores.mean():.6f} ± {cv_rmse_scores.std():.6f}")

    # Threat level classification accuracy
    def score_to_level(s):
        if s >= 0.75: return "HIGH"
        if s >= 0.45: return "MEDIUM"
        return "LOW"

    y_test_levels = [score_to_level(s) for s in y_test]
    y_pred_levels = [score_to_level(s) for s in y_pred_clipped]
    level_accuracy = sum(a == b for a, b in zip(y_test_levels, y_pred_levels)) / len(y_test)
    print(f"   Classification Accuracy (LOW/MED/HIGH): {level_accuracy:.4f}")

    # ── 7. Save Artifacts ─────────────────────────────────────────────────────
    print("\n💾 Saving model artifacts...")
    model_path = output_dir / "threat_model.pkl"
    joblib.dump({"model": model, "scaler": scaler}, model_path)
    print(f"   Model saved → {model_path}")

    metadata = {
        "model_type": "LinearRegression",
        "model_version": MODEL_VERSION,
        "training_date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "training_samples": n_samples,
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "feature_names": FEATURE_NAMES,
        "intercept": float(model.intercept_),
        "coefficients": {f: float(c) for f, c in zip(FEATURE_NAMES, model.coef_)},
        "scaler_mean": scaler.mean_.tolist(),
        "scaler_std": scaler.scale_.tolist(),
        "metrics": {
            "rmse": round(rmse, 6),
            "mae": round(mae, 6),
            "r2": round(r2, 6),
            "cv_rmse_mean": round(float(cv_rmse_scores.mean()), 6),
            "cv_rmse_std": round(float(cv_rmse_scores.std()), 6),
            "classification_accuracy": round(level_accuracy, 6),
        },
        "thresholds": {
            "high": 0.75,
            "medium": 0.45,
            "low": 0.0,
        },
    }

    meta_path = output_dir / "model_metadata.json"
    with open(meta_path, "w") as f:
        json.dump(metadata, f, indent=2)
    print(f"   Metadata saved → {meta_path}")

    # ── MLflow Logging ────────────────────────────────────────────────────────
    _log_to_mlflow(model, metadata, model_path)

    print("\n" + "═" * 60)
    print("  ✅ TRAINING COMPLETE")
    print(f"  Model: {model_path}")
    print(f"  RMSE:  {rmse:.4f}  |  R²: {r2:.4f}  |  Acc: {level_accuracy:.4f}")
    print("═" * 60 + "\n")

    return metadata


def _log_to_mlflow(model, metadata: dict, model_path: Path):
    """Log experiment to MLflow if available."""
    try:
        import mlflow
        import mlflow.sklearn

        tracking_uri = os.getenv("MLFLOW_TRACKING_URI", "http://localhost:5001")
        mlflow.set_tracking_uri(tracking_uri)
        mlflow.set_experiment("api-threat-detection")

        with mlflow.start_run(run_name=f"linear_regression_v{metadata['model_version']}"):
            # Log parameters
            mlflow.log_param("model_type", metadata["model_type"])
            mlflow.log_param("training_samples", metadata["training_samples"])
            mlflow.log_param("features", ", ".join(metadata["feature_names"]))

            # Log metrics
            mlflow.log_metric("rmse", metadata["metrics"]["rmse"])
            mlflow.log_metric("mae", metadata["metrics"]["mae"])
            mlflow.log_metric("r2", metadata["metrics"]["r2"])
            mlflow.log_metric("classification_accuracy", metadata["metrics"]["classification_accuracy"])

            # Log model artifact
            mlflow.sklearn.log_model(model, "model")

            # Log metadata file
            mlflow.log_artifact(str(model_path.parent / "model_metadata.json"))

        print("   MLflow experiment logged ✅")
    except Exception as e:
        print(f"   MLflow logging skipped: {e} (set MLFLOW_TRACKING_URI to enable)")


# ── CLI ───────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Train the API Threat Detection Linear Regression model"
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=2000,
        help="Number of synthetic training samples to generate (default: 2000)",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="module4-mlops/models",
        help="Directory to save model artifacts (default: module4-mlops/models)",
    )
    args = parser.parse_args()

    output_dir = Path(args.output)
    train(n_samples=args.samples, output_dir=output_dir)

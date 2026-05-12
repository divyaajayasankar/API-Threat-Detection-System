"""
Module 4: ML Ops — Model Evaluation Script
===========================================
Loads a trained model and generates comprehensive evaluation reports:
- Residual analysis
- Feature importance (coefficient plot)
- Threat level confusion matrix
- Score distribution histogram
- Performance metrics summary

Usage:
  python module4-mlops/scripts/evaluate_model.py
  python module4-mlops/scripts/evaluate_model.py --model models/threat_model.pkl
"""

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    mean_absolute_error,
    mean_squared_error,
    r2_score,
)

# Import training utilities
import sys
sys.path.insert(0, str(Path(__file__).parent))
from train_model import generate_synthetic_data, FEATURE_NAMES, RANDOM_SEED


def score_to_level(score: float) -> str:
    """Convert numeric threat score to categorical level."""
    if score >= 0.75:
        return "HIGH"
    if score >= 0.45:
        return "MEDIUM"
    return "LOW"


def evaluate(model_path: Path, output_dir: Path):
    """Load model and run full evaluation suite."""
    print("\n" + "═" * 60)
    print("  MODULE 4: MODEL EVALUATION")
    print("═" * 60)

    # ── Load Model ────────────────────────────────────────────────────────────
    print(f"\n📂 Loading model from {model_path}...")
    artifact = joblib.load(model_path)
    model = artifact["model"]
    scaler = artifact.get("scaler")

    # ── Load Metadata ─────────────────────────────────────────────────────────
    meta_path = model_path.parent / "model_metadata.json"
    if meta_path.exists():
        with open(meta_path) as f:
            metadata = json.load(f)
        print(f"   Model version: {metadata['model_version']}")
        print(f"   Training date: {metadata['training_date']}")
        print(f"   Training samples: {metadata['training_samples']}")

    # ── Generate Evaluation Data ──────────────────────────────────────────────
    print("\n📊 Generating evaluation dataset (1000 samples)...")
    df = generate_synthetic_data(n_samples=1000)
    X = df[FEATURE_NAMES].values
    y_true = df["threat_score"].values

    if scaler:
        X_scaled = scaler.transform(X)
    else:
        X_scaled = X

    y_pred = np.clip(model.predict(X_scaled), 0.0, 1.0)

    # ── Regression Metrics ────────────────────────────────────────────────────
    rmse = np.sqrt(mean_squared_error(y_true, y_pred))
    mae = mean_absolute_error(y_true, y_pred)
    r2 = r2_score(y_true, y_pred)

    print("\n📈 Regression Metrics:")
    print(f"   RMSE : {rmse:.6f}")
    print(f"   MAE  : {mae:.6f}")
    print(f"   R²   : {r2:.6f}")

    # ── Classification Report ──────────────────────────────────────────────────
    y_true_levels = [score_to_level(s) for s in y_true]
    y_pred_levels = [score_to_level(s) for s in y_pred]

    print("\n🎯 Classification Report (LOW / MEDIUM / HIGH):")
    report = classification_report(
        y_true_levels, y_pred_levels,
        labels=["LOW", "MEDIUM", "HIGH"],
        digits=4,
    )
    print(report)

    # ── Confusion Matrix ──────────────────────────────────────────────────────
    cm = confusion_matrix(y_true_levels, y_pred_levels, labels=["LOW", "MEDIUM", "HIGH"])
    print("   Confusion Matrix (rows=true, cols=predicted):")
    print("         LOW    MED   HIGH")
    for label, row in zip(["LOW ", "MED ", "HIGH"], cm):
        print(f"   {label}  {row[0]:5d}  {row[1]:5d}  {row[2]:5d}")

    # ── Feature Importance (Coefficients) ─────────────────────────────────────
    print("\n🔍 Feature Coefficients (LinearRegression):")
    coefs = list(zip(FEATURE_NAMES, model.coef_))
    coefs_sorted = sorted(coefs, key=lambda x: abs(x[1]), reverse=True)
    for feat, coef in coefs_sorted:
        bar_len = int(abs(coef) * 40)
        bar = ("+" if coef > 0 else "-") * max(bar_len, 1)
        print(f"   {feat:35s}  {coef:+.6f}  {bar}")

    # ── Score Distribution ────────────────────────────────────────────────────
    print("\n📊 Predicted Score Distribution:")
    bins = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    hist, edges = np.histogram(y_pred, bins=bins)
    for i, count in enumerate(hist):
        bar = "█" * (count // 5 + 1) if count > 0 else ""
        print(f"   [{edges[i]:.1f}–{edges[i+1]:.1f}]  {count:4d}  {bar}")

    # ── Residual Analysis ─────────────────────────────────────────────────────
    residuals = y_true - y_pred
    print("\n📉 Residual Statistics:")
    print(f"   Mean residual:    {residuals.mean():+.6f}")
    print(f"   Std residual:     {residuals.std():.6f}")
    print(f"   Max over-predict: {residuals.min():+.6f}")
    print(f"   Max under-predict:{residuals.max():+.6f}")
    print(f"   |residual| < 0.1: {(np.abs(residuals) < 0.1).mean() * 100:.1f}% of samples")
    print(f"   |residual| < 0.2: {(np.abs(residuals) < 0.2).mean() * 100:.1f}% of samples")

    # ── Save Evaluation Report ─────────────────────────────────────────────────
    output_dir.mkdir(parents=True, exist_ok=True)
    eval_report = {
        "model_path": str(model_path),
        "evaluation_samples": len(df),
        "regression_metrics": {
            "rmse": round(float(rmse), 6),
            "mae": round(float(mae), 6),
            "r2": round(float(r2), 6),
        },
        "classification_accuracy": round(
            sum(a == b for a, b in zip(y_true_levels, y_pred_levels)) / len(y_true_levels), 4
        ),
        "confusion_matrix": {
            "labels": ["LOW", "MEDIUM", "HIGH"],
            "matrix": cm.tolist(),
        },
        "feature_coefficients": {f: round(float(c), 6) for f, c in zip(FEATURE_NAMES, model.coef_)},
        "residual_stats": {
            "mean": round(float(residuals.mean()), 6),
            "std": round(float(residuals.std()), 6),
            "within_0.1": round(float((np.abs(residuals) < 0.1).mean()), 4),
            "within_0.2": round(float((np.abs(residuals) < 0.2).mean()), 4),
        },
    }

    report_path = output_dir / "evaluation_report.json"
    with open(report_path, "w") as f:
        json.dump(eval_report, f, indent=2)

    print(f"\n💾 Evaluation report saved → {report_path}")
    print("\n" + "═" * 60 + "\n")

    return eval_report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate the trained threat detection model")
    parser.add_argument(
        "--model",
        type=str,
        default="module4-mlops/models/threat_model.pkl",
        help="Path to the model artifact",
    )
    parser.add_argument(
        "--output",
        type=str,
        default="module4-mlops/models",
        help="Directory for evaluation outputs",
    )
    args = parser.parse_args()

    evaluate(model_path=Path(args.model), output_dir=Path(args.output))

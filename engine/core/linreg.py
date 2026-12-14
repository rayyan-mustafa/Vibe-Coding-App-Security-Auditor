"""Lab 12: linear regression (normal equation or gradient descent). numpy only.

================================================================================
PRESENTATION GUIDE — SLOT 5 (3:30–4:30)  [ML #1: EFFORT ESTIMATION]
================================================================================
WHAT TO EXPLAIN TO SIR:
  - Purpose: Predicts how many engineering hours a fix will take (`hours.csv`, 600 rows)
    so Alpha-Beta has realistic fix durations!
  - Features (13 total): 7 one-hot `asset_type` flags + 6 numeric risk/complexity signals.
  - Supports both closed-form Normal Equation (`pinv(X) @ y`, or Ridge L2 `solve`)
    and iterative Gradient Descent (`gd`).
  - Note: Intercept bias column is NEVER penalized by L2 regularization (`reg[0, 0] = 0`).

KEY INDICATORS TO QUOTE TO SIR:
  - R²_test = 0.9482 (Target >= 0.70) | R²_train = 0.9613
================================================================================
"""
from __future__ import annotations

import numpy as np

from ..common import (
    ASSET_TYPES,
    Standardizer,
    load_model,
    one_hot,
    read_csv,
    save_model,
    train_test_split,
)

# 6 numeric finding attributes paired with 7 one-hot asset types -> 13 features total.
NUMERIC = ["exposure", "data_sensitivity", "auth_required", "exploit_complexity",
           "evidence_confirmed", "has_template_fix"]


def r2_score(y, pred) -> float:
    """Coefficient of determination R² = 1 - SS_res / SS_tot (1.0 = perfect fit)."""
    y, pred = np.asarray(y, float), np.asarray(pred, float)
    ss_res = ((y - pred) ** 2).sum()
    ss_tot = ((y - y.mean()) ** 2).sum()
    return float(1 - ss_res / ss_tot) if ss_tot > 0 else 0.0


class LinearRegression:
    """Pure-NumPy Ordinary Least Squares / Ridge Regression."""

    def __init__(self, method: str = "normal", lr: float = 0.05, iters: int = 2000,
                 l2: float = 0.0):
        if method not in ("normal", "gd"):
            raise ValueError("method must be 'normal' or 'gd'")
        self.method, self.lr, self.iters, self.l2 = method, lr, iters, l2

    def fit(self, X, y) -> LinearRegression:
        """Fit weights via Normal Equation (closed-form) or batch Gradient Descent."""
        X, y = np.asarray(X, float), np.asarray(y, float)
        # Prepend column of 1s for the intercept term w[0].
        Xb = np.hstack([np.ones((len(X), 1)), X])
        if self.method == "normal":
            if self.l2 > 0:
                reg = self.l2 * np.eye(Xb.shape[1])
                reg[0, 0] = 0.0                     # Never penalize the intercept
                w = np.linalg.solve(Xb.T @ Xb + reg, Xb.T @ y)
            else:
                w = np.linalg.pinv(Xb) @ y          # Moore-Penrose pseudoinverse handles collinearity
        else:
            w = np.zeros(Xb.shape[1])
            for _ in range(self.iters):
                grad = 2.0 / len(Xb) * Xb.T @ (Xb @ w - y)
                if self.l2 > 0:
                    pen = 2.0 * self.l2 / len(Xb) * w
                    pen[0] = 0.0
                    grad = grad + pen
                w -= self.lr * grad
        self.intercept_, self.coef_ = float(w[0]), w[1:]
        return self

    def predict(self, X) -> np.ndarray:
        """Predict fix hours: X @ coef_ + intercept_."""
        return np.asarray(X, float) @ self.coef_ + self.intercept_


def hours_matrix(rows: list[dict]) -> tuple[np.ndarray, np.ndarray | None]:
    """Build feature matrix X (13 cols) and optional target vector y (`hours`) from CSV rows."""
    X = np.hstack([one_hot([r["asset_type"] for r in rows], ASSET_TYPES),
                   np.array([[float(r[c]) for c in NUMERIC] for r in rows])])
    y = np.array([float(r["hours"]) for r in rows]) if "hours" in rows[0] else None
    return X, y


def feature_names() -> list[str]:
    """Return ordered human-readable names for all 13 model features."""
    return [f"asset_type={a}" for a in ASSET_TYPES] + NUMERIC


def train_hours(csv_path="data/hours.csv", out_dir="models/linreg/v1", seed: int = 42) -> dict:
    """Train effort estimator on 80/20 split, compute R² metrics, and save to models/linreg/v1."""
    X, y = hours_matrix(read_csv(csv_path))
    Xtr, Xte, ytr, yte = train_test_split(X, y, 0.2, seed)
    sc = Standardizer().fit(Xtr)
    model = LinearRegression("normal").fit(sc.transform(Xtr), ytr)
    metrics = {"r2_train": r2_score(ytr, model.predict(sc.transform(Xtr))),
               "r2_test": r2_score(yte, model.predict(sc.transform(Xte))),
               "n_train": len(Xtr), "n_test": len(Xte)}
    meta = {"name": "linreg", "version": "v1", "seed": seed, "features": feature_names(),
            "metrics": metrics, "data": "synthetic (scripts/gen_hours.py)"}
    save_model(out_dir, {"coef": model.coef_, "intercept": np.array([model.intercept_]),
                         "mean": sc.mean_, "std": sc.std_}, meta)
    return metrics


def predict_hours(rows: list[dict], model_dir="models/linreg/v1") -> np.ndarray:
    """Load saved LinearRegression weights and predict fix hours for new findings."""
    arrays, _ = load_model(model_dir)
    X, _ = hours_matrix(rows)
    return ((X - arrays["mean"]) / arrays["std"]) @ arrays["coef"] + float(arrays["intercept"][0])

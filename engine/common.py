"""Shared ML plumbing: csv loading, 80/20 split (seed 42), train-only standardisation, persistence.

================================================================================
PRESENTATION GUIDE — SLOT 5 (3:30–4:30)  [ML SUPPORTING UTILITIES]
================================================================================
WHAT TO EXPLAIN TO SIR:
  - Zero sklearn/PyTorch: every ML utility is written from scratch in pure NumPy.
  - Leakage Prevention: `Standardizer` fits mean/std ONLY on the 80% training
    split, never on the 20% test split.
  - Reproducibility: Fixed seed=42 across all splits and model artifacts
    saved as `weights.npz` + `meta.json` under `models/{name}/v1/`.
================================================================================
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

import numpy as np

# Canonical 7 asset categories one-hot encoded for LinearRegression and DecisionTree.
ASSET_TYPES = ["db_table", "route", "bundle", "secret", "header", "llm", "dependency"]


def read_csv(path) -> list[dict]:
    """Load a CSV dataset into a list of row dicts using Python's standard csv module."""
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def one_hot(values, vocab) -> np.ndarray:
    """Convert categorical string labels into a binary one-hot matrix of shape (n, len(vocab))."""
    idx = {v: i for i, v in enumerate(vocab)}
    out = np.zeros((len(values), len(vocab)))
    for r, v in enumerate(values):
        out[r, idx[v]] = 1.0
    return out


def train_test_split(X, y, test_frac: float = 0.2, seed: int = 42):
    """Deterministic 80/20 random split using NumPy's PCG64 RNG (`seed=42`)."""
    X, y = np.asarray(X), np.asarray(y)
    perm = np.random.default_rng(seed).permutation(len(X))
    n_test = round(len(X) * test_frac)
    te, tr = perm[:n_test], perm[n_test:]
    return X[tr], X[te], y[tr], y[te]


class Standardizer:
    """z-score using statistics from the TRAIN split only (zero-variance columns left as-is)."""

    def fit(self, X) -> Standardizer:
        """Compute per-feature mean and std on training data; guard zero-std columns with 1.0."""
        X = np.asarray(X, dtype=float)
        self.mean_ = X.mean(0)
        std = X.std(0)
        self.std_ = np.where(std < 1e-12, 1.0, std)
        return self

    def transform(self, X) -> np.ndarray:
        """Apply stored train mean and std to any split: (X - mean) / std."""
        return (np.asarray(X, dtype=float) - self.mean_) / self.std_

    def fit_transform(self, X) -> np.ndarray:
        """Convenience helper: fit on X and return standardized X."""
        return self.fit(X).transform(X)


def save_model(out_dir, arrays: dict, meta: dict) -> Path:
    """Persist trained NumPy weights (`weights.npz`) and metrics/metadata (`meta.json`)."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    np.savez(out / "weights.npz", **arrays)
    (out / "meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True))
    return out


def load_model(model_dir) -> tuple[dict, dict]:
    """Load saved NumPy weight arrays and metadata JSON for inference or inspection."""
    d = Path(model_dir)
    with np.load(d / "weights.npz") as z:
        arrays = {k: z[k] for k in z.files}
    return arrays, json.loads((d / "meta.json").read_text())

from __future__ import annotations

from dataclasses import dataclass

import numpy as np


@dataclass
class KMeansResult:
    """Final cluster centroids, point assignments, total inertia (SSE), and iterations run."""
    centers: np.ndarray
    labels: np.ndarray
    inertia: float
    n_iter: int


def _kmeanspp(X: np.ndarray, k: int, rng: np.random.Generator) -> np.ndarray:
    """K-Means++ seeding: pick subsequent centers with probability proportional to squared distance."""
    n = len(X)
    centers = [X[rng.integers(n)]]
    for _ in range(1, k):
        d2 = np.min(((X[:, None, :] - np.array(centers)[None]) ** 2).sum(-1), axis=1)
        total = d2.sum()
        if total <= 0:
            centers.append(X[rng.integers(n)])
            continue
        centers.append(X[rng.choice(n, p=d2 / total)])
    return np.array(centers, dtype=float)


def _lloyd(X: np.ndarray, centers: np.ndarray, max_iter: int) -> KMeansResult:
    """Standard Lloyd's E-M loop: assign nearest centroid, recompute means until convergence."""
    labels = np.zeros(len(X), dtype=int)
    it = 0
    for it in range(1, max_iter + 1):
        d2 = ((X[:, None, :] - centers[None]) ** 2).sum(-1)
        labels = d2.argmin(1)
        new = centers.copy()
        for j in range(len(centers)):
            mask = labels == j
            if mask.any():
                new[j] = X[mask].mean(0)
            else:  # Empty cluster: steal the point farthest from its assigned center
                far = d2[np.arange(len(X)), labels].argmax()
                new[j] = X[far]
        if np.allclose(new, centers):
            centers = new
            break
        centers = new
    d2 = ((X[:, None, :] - centers[None]) ** 2).sum(-1)
    labels = d2.argmin(1)
    return KMeansResult(centers, labels, float(d2[np.arange(len(X)), labels].sum()), it)


def kmeans(X, k: int, n_init: int = 10, max_iter: int = 100, seed: int = 42) -> KMeansResult:
    """Run K-Means++ + Lloyd `n_init` times and return the lowest-inertia clustering."""
    X = np.asarray(X, dtype=float)
    if not 1 <= k <= len(X):
        raise ValueError("k must be in 1..n_samples")
    rng = np.random.default_rng(seed)
    best: KMeansResult | None = None
    for _ in range(n_init):
        r = _lloyd(X, _kmeanspp(X, k, rng), max_iter)
        if best is None or r.inertia < best.inertia:
            best = r
    assert best is not None
    return best


def silhouette(X, labels) -> float:
    """Mean silhouette coefficient in [-1, 1] (singleton clusters score 0, standard definition)."""
    X = np.asarray(X, dtype=float)
    labels = np.asarray(labels)
    ks = np.unique(labels)
    if len(ks) < 2:
        return 0.0
    D = np.sqrt(((X[:, None, :] - X[None]) ** 2).sum(-1))  # Pairwise Euclidean distance matrix
    s = np.zeros(len(X))
    for i in range(len(X)):
        own = labels == labels[i]
        if own.sum() <= 1:
            continue
        a = D[i, own].sum() / (own.sum() - 1)              # Mean intra-cluster distance
        b = min(D[i, labels == k].mean() for k in ks if k != labels[i])  # Nearest other cluster
        s[i] = (b - a) / max(a, b) if max(a, b) > 0 else 0.0
    return float(s.mean())


def elbow_k(ks, inertias) -> int:
    """Geometric knee detector: point farthest from the line joining first and last (k, inertia)."""
    ks = np.asarray(ks, dtype=float)
    y = np.asarray(inertias, dtype=float)
    if len(ks) < 3:
        return int(ks[0])
    p = np.stack([(ks - ks[0]) / (ks[-1] - ks[0]),
                  (y - y.min()) / max(y.max() - y.min(), 1e-12)], axis=1)
    line = p[-1] - p[0]
    dist = np.abs(line[0] * (p[:, 1] - p[0, 1]) - line[1] * (p[:, 0] - p[0, 0]))
    return int(ks[int(dist.argmax())])


def choose_k(X, k_range=range(2, 7), seed: int = 42) -> dict:
    """Evaluate every k in `k_range`; return inertia curve, elbow_k, silhouette scores, and best_k."""
    X = np.asarray(X, dtype=float)
    ks = [k for k in k_range if k <= len(X)]
    fits = {k: kmeans(X, k, seed=seed) for k in ks}
    sil = {k: silhouette(X, fits[k].labels) for k in ks}
    return {"inertia": {k: fits[k].inertia for k in ks}, "silhouette": sil,
            "elbow_k": elbow_k(ks, [fits[k].inertia for k in ks]),
            "best_k": max(sil, key=lambda k: sil[k]), "fits": fits}

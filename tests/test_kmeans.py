import numpy as np
import pytest
from sklearn.cluster import KMeans
from sklearn.metrics import silhouette_score

from engine.core.kmeans import choose_k, kmeans, silhouette


def blobs(k=3, n=40, seed=0, spread=0.3):
    rng = np.random.default_rng(seed)
    centers = rng.uniform(-10, 10, size=(k, 2))
    X = np.vstack([c + rng.normal(0, spread, size=(n, 2)) for c in centers])
    return X, np.repeat(np.arange(k), n)


@pytest.mark.parametrize("seed", range(10))
def test_silhouette_matches_sklearn(seed):
    X, y = blobs(3, 30, seed, spread=1.5)
    assert silhouette(X, y) == pytest.approx(silhouette_score(X, y), abs=1e-9)


@pytest.mark.parametrize("seed", range(10))
def test_inertia_matches_sklearn_on_separated_blobs(seed):
    X, _ = blobs(3, 40, seed)
    ours = kmeans(X, 3, seed=1)
    ref = KMeans(3, n_init=10, random_state=0).fit(X)
    assert ours.inertia == pytest.approx(ref.inertia_, rel=1e-6)


def test_recovers_true_clusters_and_is_deterministic():
    X, y = blobs(3, 40, 7)
    a, b = kmeans(X, 3, seed=5), kmeans(X, 3, seed=5)
    assert np.array_equal(a.labels, b.labels)
    # each true cluster maps to exactly one predicted label
    assert all(len(set(a.labels[y == t])) == 1 for t in range(3))


def test_choose_k_finds_true_k():
    for true_k in (2, 3, 4):
        X, _ = blobs(true_k, 40, true_k)
        out = choose_k(X)
        assert out["best_k"] == true_k
        # Elbow is undefined at the range boundary (k=2 is the first point), so only
        # check it where an interior elbow exists; silhouette decides best_k.
        if true_k > 2:
            assert abs(out["elbow_k"] - true_k) <= 1
        assert 2 <= out["elbow_k"] <= 6


def test_edge_cases():
    X = np.array([[0.0, 0], [1, 1], [2, 2]])
    assert kmeans(X, 3).inertia == pytest.approx(0.0)
    with pytest.raises(ValueError):
        kmeans(X, 4)
    assert silhouette(X, [0, 0, 0]) == 0.0

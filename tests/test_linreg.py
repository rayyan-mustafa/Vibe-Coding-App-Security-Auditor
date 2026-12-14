import numpy as np
import pytest
from sklearn.linear_model import LinearRegression as SkLR
from sklearn.linear_model import Ridge

from engine.common import Standardizer, load_model, read_csv, train_test_split
from engine.core.linreg import LinearRegression, hours_matrix, predict_hours, r2_score, train_hours


def make(seed=0, n=200, d=5, noise=0.1):
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(n, d))
    w = rng.normal(size=d)
    return X, X @ w + 3.0 + rng.normal(0, noise, n)


@pytest.mark.parametrize("seed", range(5))
def test_normal_equation_matches_sklearn(seed):
    X, y = make(seed)
    ours, ref = LinearRegression("normal").fit(X, y), SkLR().fit(X, y)
    assert np.allclose(ours.coef_, ref.coef_, atol=1e-6)
    assert ours.intercept_ == pytest.approx(ref.intercept_, abs=1e-6)
    assert np.allclose(ours.predict(X), ref.predict(X), atol=1e-6)


def test_gradient_descent_converges_to_normal_equation():
    X, y = make(1)
    X = Standardizer().fit_transform(X)
    gd = LinearRegression("gd", lr=0.05, iters=2000).fit(X, y)
    ne = LinearRegression("normal").fit(X, y)
    assert np.allclose(gd.coef_, ne.coef_, atol=1e-4)


def test_ridge_matches_sklearn_alpha():
    X, y = make(2)
    ours = LinearRegression("normal", l2=5.0).fit(X, y)
    ref = Ridge(alpha=5.0).fit(X, y)
    assert np.allclose(ours.coef_, ref.coef_, atol=1e-6)


def test_r2_matches_sklearn():
    from sklearn.metrics import r2_score as sk
    X, y = make(3)
    p = LinearRegression().fit(X, y).predict(X)
    assert r2_score(y, p) == pytest.approx(sk(y, p))


def test_split_is_deterministic_and_standardizer_uses_train_only():
    X, y = make(4, n=100)
    a = train_test_split(X, y, 0.2, 42)
    b = train_test_split(X, y, 0.2, 42)
    assert all(np.array_equal(i, j) for i, j in zip(a, b))
    assert len(a[1]) == 20
    sc = Standardizer().fit(a[0])
    assert np.allclose(sc.transform(a[0]).mean(0), 0, atol=1e-9)


def test_train_hours_meets_target_and_roundtrips(tmp_path):
    m = train_hours("data/hours.csv", tmp_path / "linreg")
    assert m["r2_test"] >= 0.70
    _arrays, meta = load_model(tmp_path / "linreg")
    assert meta["metrics"]["r2_test"] == pytest.approx(m["r2_test"])
    rows = read_csv("data/hours.csv")[:10]
    _X, y = hours_matrix(rows)
    pred = predict_hours(rows, tmp_path / "linreg")
    assert pred.shape == (10,) and np.all(np.isfinite(pred))
    assert abs(float(np.mean(pred - y))) < 0.5

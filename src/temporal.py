"""Chronological splitting and hyperparameter selection without test inputs."""
import copy
import json
import time

import numpy as np
from sklearn.model_selection import ParameterSampler

from models import AutoencoderDetector, IsolationForestDetector, SupervisedDetector

NAMES = ["Isolation Forest", "Logistic Regression", "Random Forest", "Autoencoder"]
SPACES = {
    "Isolation Forest": dict(n_estimators=[100, 200, 400], contamination=[0.01, 0.05, 0.1, 0.2, 0.3],
                             max_samples=[256, 1024], max_features=[0.7, 1.0]),
    "Logistic Regression": dict(C=[0.01, 0.1, 1., 10., 100.], class_weight=[None, "balanced"]),
    "Random Forest": dict(rf_trees=[100, 200, 400], max_depth=[None, 8, 16],
                          min_samples_leaf=[1, 2, 5], max_features=["sqrt", 1.0]),
    "Autoencoder": dict(epochs=[10, 20, 40], batch_size=[256, 1024],
                        lr=[0.0003, 0.001, 0.003], bottleneck=[4, 8, 16]),
}


def partition(times, first_cut, second_cut, gap=0):
    """Half-open boundaries; every identical timestamp belongs to one partition."""
    times = np.asarray(times)
    masks = dict(train=times < first_cut,
                 validation=(times >= first_cut + gap) & (times < second_cut),
                 test=times >= second_cut + gap)
    masks["gap"] = ~(masks["train"] | masks["validation"] | masks["test"])
    if any(not masks[s].any() for s in ("train", "validation", "test")):
        raise ValueError("Empty chronological partition")
    return masks


def scores(pred, y, days=0):
    pred, y = np.asarray(pred, bool), np.asarray(y, bool)
    tp, fp = int((pred & y).sum()), int((pred & ~y).sum())
    fn, tn = int((~pred & y).sum()), int((~pred & ~y).sum())
    return dict(precision=tp/(tp+fp) if tp+fp else 0., recall=tp/(tp+fn) if tp+fn else 0.,
                f1=2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else 0.,
                fpr=fp/(fp+tn) if fp+tn else float("nan"), TP=tp, FP=fp, FN=fn, TN=tn,
                false_alerts_per_day=fp/days if days else float("nan"))


def build(name, params, device):
    if name == "Isolation Forest":
        return IsolationForestDetector(**params)
    if name == "Autoencoder":
        return AutoencoderDetector(device=device, **params)
    return SupervisedDetector("logreg" if name == "Logistic Regression" else "rf", **params)


def tune(name, X_train, y_train, X_val, y_val, trials=8, device="cpu"):
    """Test arrays are deliberately not accepted. No refit on validation rows."""
    if not len(X_train) or not len(X_val):
        raise ValueError("Each task requires training and validation rows")
    constant = name in ("Logistic Regression", "Random Forest") and len(np.unique(y_train)) < 2
    candidates = [{}] if constant else [{}] + list(ParameterSampler(SPACES[name], n_iter=trials, random_state=42))
    best, best_key, baseline, logs = None, None, None, []
    for trial, params in enumerate(candidates):
        start = time.perf_counter()
        model = build(name, params, device).fit(X_train, y_train)
        elapsed = time.perf_counter() - start
        if baseline is None:
            baseline = model
        percentiles = [99., 95., 97., 99.5, 99.9] if name == "Autoencoder" else [None]
        values = model.score(X_val) if name == "Autoencoder" else model.predict(X_val)
        for percentile in percentiles:
            chosen = dict(params)
            if percentile is not None:
                chosen["percentile"] = percentile
                pred = values > np.percentile(model.calibration_errors_, percentile)
            else:
                pred = values
            metric = scores(pred, y_val)
            fpr = metric["fpr"] if np.isfinite(metric["fpr"]) else 0.
            key = (metric["f1"], -fpr) if y_val.any() else (-fpr,)
            logs.append(dict(trial=trial, params=json.dumps(chosen, sort_keys=True), fit_s=elapsed,
                             objective="F1" if y_val.any() else "min_FPR_no_positive_validation",
                             status="single_class_constant" if constant else "fitted", **metric))
            if best_key is None or key > best_key:
                best_key, best = key, (model, chosen)
    selected, params = best
    if name == "Autoencoder":
        selected = copy.deepcopy(selected)
        selected.percentile = params["percentile"]
        selected.threshold = float(np.percentile(selected.calibration_errors_, selected.percentile))
    return baseline, selected, params, logs

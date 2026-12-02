"""Train a conservative PE byte-histogram screening model from EMBER 2018.

This intentionally uses only the published 256-bin byte histogram. It is a
limited research screen, not an antivirus verdict or a replacement for the
full EMBER feature extractor. Dataset rows are feature records; no malware
samples are executed or downloaded.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import date
from pathlib import Path

import numpy as np


def reservoir_sample(path: Path, per_class: int, seed: int = 20261202):
    rng = random.Random(seed)
    reservoirs = {0: [], 1: []}
    seen = {0: 0, 1: 0}
    malformed = 0
    with path.open("r", encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                record = json.loads(line)
                label = int(record.get("label", -1))
                histogram = record.get("histogram")
                if label not in (0, 1) or not isinstance(histogram, list) or len(histogram) != 256:
                    continue
                counts = np.asarray(histogram, dtype=np.float32)
                total = float(counts.sum())
                if not np.isfinite(counts).all() or total <= 0:
                    malformed += 1
                    continue
                row = counts / total
            except (ValueError, TypeError, json.JSONDecodeError):
                malformed += 1
                continue
            seen[label] += 1
            sample = reservoirs[label]
            if len(sample) < per_class:
                sample.append(row)
            else:
                replacement = rng.randrange(seen[label])
                if replacement < per_class:
                    sample[replacement] = row
            if line_number % 100000 == 0:
                print(f"Read {line_number:,} rows; labeled benign={seen[0]:,}, malware={seen[1]:,}", flush=True)

    if min(map(len, reservoirs.values())) < 2000:
        raise RuntimeError("Dataset must contain at least 2,000 valid samples in each labeled class.")
    X = np.asarray(reservoirs[0] + reservoirs[1], dtype=np.float32)
    y = np.asarray([0] * len(reservoirs[0]) + [1] * len(reservoirs[1]), dtype=np.int8)
    return X, y, seen, malformed


def split_data(X, y, seed):
    rng = np.random.default_rng(seed)
    indices = np.arange(len(y))
    train, held = [], []
    for label in (0, 1):
        group = indices[y == label].copy()
        rng.shuffle(group)
        train.append(group[: int(len(group) * 0.60)])
        held.append(group[int(len(group) * 0.60) :])
    train_idx = np.concatenate(train)
    held_idx = np.concatenate(held)
    rng.shuffle(train_idx)
    rng.shuffle(held_idx)
    cal_size = len(held_idx) // 2
    return X[train_idx], y[train_idx], X[held_idx[:cal_size]], y[held_idx[:cal_size]], X[held_idx[cal_size:]], y[held_idx[cal_size:]]


def fit_logistic_model(X, y, epochs=240, learning_rate=0.035, l2=0.002):
    """Small Adam-trained logistic screen; no opaque framework or class labels inferred at inference time."""
    weights = np.zeros(X.shape[1], dtype=np.float64)
    bias = 0.0
    first = np.zeros_like(weights)
    second = np.zeros_like(weights)
    first_bias = 0.0
    second_bias = 0.0
    beta1, beta2 = 0.9, 0.999
    n = len(y)
    y_float = y.astype(np.float64)
    for epoch in range(1, epochs + 1):
        logits = np.clip(X @ weights + bias, -30.0, 30.0)
        probs = 1.0 / (1.0 + np.exp(-logits))
        error = probs - y_float
        grad = (X.T @ error) / n + l2 * weights
        grad_bias = float(error.mean())
        first = beta1 * first + (1 - beta1) * grad
        second = beta2 * second + (1 - beta2) * grad * grad
        first_bias = beta1 * first_bias + (1 - beta1) * grad_bias
        second_bias = beta2 * second_bias + (1 - beta2) * grad_bias * grad_bias
        weights -= learning_rate * (first / (1 - beta1**epoch)) / (np.sqrt(second / (1 - beta2**epoch)) + 1e-8)
        bias -= learning_rate * (first_bias / (1 - beta1**epoch)) / (np.sqrt(second_bias / (1 - beta2**epoch)) + 1e-8)
        if epoch % 40 == 0:
            loss = -np.mean(y_float * np.log(probs + 1e-12) + (1 - y_float) * np.log(1 - probs + 1e-12))
            print(f"Training epoch {epoch}/{epochs}; loss={loss:.5f}", flush=True)
    return weights, bias


def probabilities(X, weights, bias):
    logits = np.clip(X @ weights + bias, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-logits))


def binary_auc(labels, scores):
    order = np.argsort(scores, kind="mergesort")
    ranks = np.empty(len(scores), dtype=np.float64)
    ranks[order] = np.arange(1, len(scores) + 1, dtype=np.float64)
    positives = int(np.sum(labels == 1))
    negatives = int(np.sum(labels == 0))
    if not positives or not negatives:
        return 0.0
    return float((ranks[labels == 1].sum() - positives * (positives + 1) / 2) / (positives * negatives))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", type=Path, help="EMBER JSONL feature file")
    parser.add_argument("--output", type=Path, default=Path("tmp/ember2018/research_bytehist.json"))
    parser.add_argument("--per-class", type=int, default=20000)
    args = parser.parse_args()

    X, y, seen, malformed = reservoir_sample(args.dataset, args.per_class)
    X_train, y_train, X_cal, y_cal, X_test, y_test = split_data(X, y, 20261202)
    print(f"Training on {len(y_train):,} labeled rows; calibrating and evaluating on held-out rows.", flush=True)
    weights, bias = fit_logistic_model(X_train, y_train)
    p_cal = probabilities(X_cal, weights, bias)
    benign_scores = p_cal[y_cal == 0]
    threshold = float(np.quantile(benign_scores, 0.995, method="higher"))
    p_test = probabilities(X_test, weights, bias)
    y_pred = (p_test >= threshold).astype(np.int8)
    tn = int(np.sum((y_test == 0) & (y_pred == 0)))
    fp = int(np.sum((y_test == 0) & (y_pred == 1)))
    fn = int(np.sum((y_test == 1) & (y_pred == 0)))
    tp = int(np.sum((y_test == 1) & (y_pred == 1)))
    fpr = float(fp / (fp + tn)) if fp + tn else 1.0
    recall = float(tp / (tp + fn)) if tp + fn else 0.0
    precision = float(tp / (tp + fp)) if tp + fp else 0.0
    auc = binary_auc(y_test, p_test)
    enabled = fpr <= 0.01 and recall >= 0.10 and auc >= 0.70
    metadata = {
        "weights": weights.tolist(),
        "bias": bias,
        "feature": "normalized 256-bin full-file byte histogram",
        "threshold": threshold,
        "enabled": enabled,
        "dataset": "EMBER 2018 feature release (published labels; samples collected through 2018)",
        "feature_version": 2,
        "trained_on": date.today().isoformat(),
        "samples_seen_by_label": seen,
        "sampled_per_label": args.per_class,
        "train_rows": int(len(y_train)),
        "calibration_rows": int(len(y_cal)),
        "heldout_rows": int(len(y_test)),
        "heldout_metrics_at_threshold": {
            "false_positive_rate": fpr,
            "recall": recall,
            "precision_balanced_holdout": precision,
            "roc_auc": auc,
            "true_positive": int(tp),
            "false_positive": int(fp),
            "true_negative": int(tn),
            "false_negative": int(fn),
        },
        "activation_gate": "enabled only when held-out FPR <= 1%, recall >= 10%, and ROC AUC >= 0.70",
        "malformed_rows_skipped": malformed,
        "warning": "Research screening only. Historical dataset; not an antivirus verdict and not representative of current prevalence.",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(metadata, separators=(",", ":")), encoding="utf-8")
    print(json.dumps({key: value for key, value in metadata.items() if key != "weights"}, indent=2), flush=True)
    print(f"Saved {args.output}; model_enabled={enabled}", flush=True)


if __name__ == "__main__":
    main()

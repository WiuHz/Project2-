"""Huấn luyện Random Forest, so sánh với mô hình đối chứng và lưu model cho scanner.

Mô hình chính: Random Forest (50 cây, max_features = log2, max_depth = 30,
Gini, random_state = 42). Đối chứng: Decision Tree, Gaussian Naive Bayes.

Chạy:
    python -m ml.train --target http://127.0.0.1:5000            # dùng lại dataset.csv
    python -m ml.train --target http://127.0.0.1:5000 --rebuild  # thu thập lại dataset
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from config.settings import ScanSettings  # noqa: E402
from ml.classifiers import DecisionTree, GaussianNB, RandomForest  # noqa: E402
from ml.dataset import DATA_DIR, FAMILIES, build_dataset, save_dataset  # noqa: E402
from ml.features import FEATURE_NAMES  # noqa: E402

MODEL_PATH = BASE_DIR / "ml" / "model.json"
MODEL_RF_PATH = BASE_DIR / "ml" / "model_rf.json"
METRICS_PATH = DATA_DIR / "metrics.json"
DATASET_PATH = DATA_DIR / "dataset.csv"
MODEL_NAMES = ("RandomForest", "DecisionTree", "NaiveBayes")


def load_csv(path: Path) -> tuple[list[list[float]], list[str]]:
    X: list[list[float]] = []
    y: list[str] = []
    with path.open(encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            X.append([float(row[name]) for name in FEATURE_NAMES])
            y.append(row["label"])
    return X, y


def stratified_split(
    X: list[list[float]], y: list[str], test_ratio: float = 0.2, seed: int = 42
) -> tuple[list[int], list[int]]:
    """Chia 80/20 giữ nguyên tỉ lệ lớp (stratified)."""
    rng = random.Random(seed)
    by_class: dict[str, list[int]] = {}
    for i, label in enumerate(y):
        by_class.setdefault(label, []).append(i)

    train_idx: list[int] = []
    test_idx: list[int] = []
    for label in sorted(by_class):
        indices = by_class[label][:]
        rng.shuffle(indices)
        n_test = int(round(len(indices) * test_ratio))
        if len(indices) >= 3:
            n_test = max(1, n_test)
        test_idx.extend(indices[:n_test])
        train_idx.extend(indices[n_test:])
    return train_idx, test_idx


def stratified_folds(
    y: list[str], n_folds: int = 5, seed: int = 42
) -> list[tuple[list[int], list[int]]]:
    rng = random.Random(seed)
    by_class: dict[str, list[int]] = {}
    for i, label in enumerate(y):
        by_class.setdefault(label, []).append(i)
    folds: list[list[int]] = [[] for _ in range(n_folds)]
    for label in sorted(by_class):
        indices = by_class[label][:]
        rng.shuffle(indices)
        for pos, idx in enumerate(indices):
            folds[pos % n_folds].append(idx)
    out = []
    for k in range(n_folds):
        test_idx = folds[k]
        train_idx = [i for f in range(n_folds) if f != k for i in folds[f]]
        out.append((train_idx, test_idx))
    return out


def _safe_div(a: float, b: float) -> float:
    return a / b if b else 0.0


def classification_metrics(
    y_true: list[str], y_pred: list[str], labels: list[str]
) -> dict:
    per_class = {}
    for label in labels:
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == label and p == label)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t != label and p == label)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == label and p != label)
        precision = _safe_div(tp, tp + fp)
        recall = _safe_div(tp, tp + fn)
        per_class[label] = {
            "precision": precision,
            "recall": recall,
            "f1": _safe_div(2 * precision * recall, precision + recall),
            "support": tp + fn,
        }
    macro_p = sum(v["precision"] for v in per_class.values()) / len(labels)
    macro_r = sum(v["recall"] for v in per_class.values()) / len(labels)
    macro_f1 = sum(v["f1"] for v in per_class.values()) / len(labels)
    accuracy = _safe_div(sum(1 for t, p in zip(y_true, y_pred) if t == p), len(y_true))

    tp = sum(1 for t, p in zip(y_true, y_pred) if t != "benign" and p != "benign")
    fn = sum(1 for t, p in zip(y_true, y_pred) if t != "benign" and p == "benign")
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == "benign" and p != "benign")
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == "benign" and p == "benign")
    return {
        "accuracy": accuracy,
        "macro_precision": macro_p,
        "macro_recall": macro_r,
        "macro_f1": macro_f1,
        "binary_precision": _safe_div(tp, tp + fp),
        "binary_recall": _safe_div(tp, tp + fn),
        "binary_f1": _safe_div(2 * tp, 2 * tp + fp + fn),
        "specificity": _safe_div(tn, tn + fp),
        "per_class": per_class,
    }


def roc_auc_binary(y_true: list[str], scores: list[float]) -> float:
    positives = [s for t, s in zip(y_true, scores) if t != "benign"]
    negatives = [s for t, s in zip(y_true, scores) if t == "benign"]
    if not positives or not negatives:
        return 0.5
    wins = 0.0
    for p in positives:
        for n in negatives:
            wins += 1.0 if p > n else (0.5 if p == n else 0.0)
    return wins / (len(positives) * len(negatives))


def build_models() -> dict[str, object]:
    return {
        "RandomForest": RandomForest(
            n_estimators=50, max_depth=30, max_features="log2", random_state=42
        ),
        "DecisionTree": RandomForest(
            n_estimators=1, max_depth=30, max_features="all",
            bootstrap=False, random_state=42,
        ),
        "NaiveBayes": GaussianNB(),
    }


def fit_predict(model, X_train, y_train, X_test) -> tuple[list[str], list[float]]:
    model.fit(X_train, y_train)
    predictions = [model.predict(x) for x in X_test]
    scores = []
    for x in X_test:
        proba = model.predict_proba(x)
        index = model.classes_.index("benign") if "benign" in model.classes_ else -1
        p_benign = proba[index] if index >= 0 else 0.0
        scores.append(1.0 - p_benign)
    return predictions, scores


def evaluate_once(
    model_name: str, X_train, y_train, X_test, y_test, labels
) -> dict:
    model = build_models()[model_name]
    predictions, scores = fit_predict(model, X_train, y_train, X_test)
    metrics = classification_metrics(y_test, predictions, labels)
    metrics["roc_auc"] = roc_auc_binary(y_test, scores)
    return metrics


def mean_std(folds_metrics: list[dict], key: str) -> dict:
    values = [m[key] for m in folds_metrics]
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values) / len(values)
    return {"mean": mean, "std": var ** 0.5}


def feature_importance(forest: RandomForest) -> dict[str, float]:
    totals = [0.0] * forest.n_features_
    for tree in forest.trees_:
        for i, value in enumerate(tree.importance_):
            totals[i] += value
    total = sum(totals) or 1.0
    return {name: round(value / total, 6) for name, value in zip(FEATURE_NAMES, totals)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Huấn luyện Random Forest cho Adaptive Web Scanner")
    parser.add_argument("--target", default="http://127.0.0.1:5000")
    parser.add_argument("--rebuild", action="store_true", help="Thu thập lại dataset từ target")
    parser.add_argument("--max-requests", type=int, default=400)
    args = parser.parse_args(argv)

    if args.rebuild or not DATASET_PATH.exists():
        print(f"[dataset] Thu thập từ {args.target} ...")
        settings = ScanSettings(max_requests=args.max_requests, timeout=30.0)
        samples = build_dataset(args.target, settings)
        save_dataset(samples)
        print(f"[dataset] {len(samples)} mẫu → {DATASET_PATH}")
    else:
        print(f"[dataset] Dùng lại {DATASET_PATH} (thêm --rebuild để thu thập lại)")

    X, y = load_csv(DATASET_PATH)
    labels = [label for label in FAMILIES if label in set(y)]
    counts = {label: y.count(label) for label in labels}
    print(f"[dataset] {len(X)} mẫu, {len(FEATURE_NAMES)} đặc trưng")
    print("          phân bố lớp:", ", ".join(f"{k}={v}" for k, v in counts.items()))

    train_idx, test_idx = stratified_split(X, y, test_ratio=0.2, seed=42)
    X_train = [X[i] for i in train_idx]
    y_train = [y[i] for i in train_idx]
    X_test = [X[i] for i in test_idx]
    y_test = [y[i] for i in test_idx]
    print(f"[split] train={len(train_idx)} test={len(test_idx)} (80/20 stratified)")

    holdout: dict[str, dict] = {}
    for name in MODEL_NAMES:
        started = time.perf_counter()
        holdout[name] = evaluate_once(name, X_train, y_train, X_test, y_test, labels)
        holdout[name]["seconds"] = time.perf_counter() - started

    folds = stratified_folds(y, n_folds=5, seed=42)
    cv: dict[str, dict] = {}
    for name in MODEL_NAMES:
        fold_metrics = []
        for train_f, test_f in folds:
            fold_metrics.append(
                evaluate_once(
                    name,
                    [X[i] for i in train_f], [y[i] for i in train_f],
                    [X[i] for i in test_f], [y[i] for i in test_f],
                    labels,
                )
            )
        cv[name] = {
            key: mean_std(fold_metrics, key)
            for key in ("accuracy", "macro_precision", "macro_recall", "macro_f1", "binary_f1", "roc_auc")
        }

    print("\n=== Holdout 80/20 ===")
    header = f"{'Model':<14}{'Acc':>7}{'Prec':>8}{'Recall':>8}{'F1':>7}{'Spec':>7}{'AUC':>7}"
    print(header)
    print("-" * len(header))
    for name, m in holdout.items():
        print(
            f"{name:<14}{m['accuracy']:>7.3f}{m['binary_precision']:>8.3f}"
            f"{m['binary_recall']:>8.3f}{m['binary_f1']:>7.3f}"
            f"{m['specificity']:>7.3f}{m['roc_auc']:>7.3f}"
        )

    print("\n=== 5-fold cross-validation (trung bình ± độ lệch chuẩn) ===")
    header = f"{'Model':<14}{'Acc':>13}{'MacroF1':>13}{'AUC':>13}"
    print(header)
    print("-" * len(header))
    for name, m in cv.items():
        print(
            f"{name:<14}{m['accuracy']['mean']:>7.3f}±{m['accuracy']['std']:.3f}"
            f"{m['macro_f1']['mean']:>8.3f}±{m['macro_f1']['std']:.3f}"
            f"{m['roc_auc']['mean']:>8.3f}±{m['roc_auc']['std']:.3f}"
        )

    # Huấn luyện Random Forest cuối cùng trên toàn bộ dữ liệu
    final = RandomForest(
        n_estimators=50, max_depth=30, max_features="log2", random_state=42
    )
    final.fit(X, y)
    model_data = final.to_dict()
    model_data["features"] = list(FEATURE_NAMES)
    MODEL_RF_PATH.write_text(json.dumps(model_data), encoding="utf-8")
    MODEL_PATH.write_text(json.dumps(model_data), encoding="utf-8")

    importance = feature_importance(final)
    top_features = sorted(importance.items(), key=lambda pair: -pair[1])[:8]
    print("\nTop đặc trưng theo mức giảm Gini trung bình:")
    for name, weight in top_features:
        print(f"  {name:<28}{weight:.3f}")

    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.write_text(
        json.dumps(
            {
                "dataset": {"samples": len(X), "features": list(FEATURE_NAMES), "class_counts": counts},
                "split": {"train": len(train_idx), "test": len(test_idx)},
                "holdout": holdout,
                "cv5": cv,
                "feature_importance": importance,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"\nĐã lưu model: {MODEL_PATH}")
    print(f"Đã lưu metrics: {METRICS_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

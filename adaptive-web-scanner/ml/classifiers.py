"""Random Forest, Decision Tree và Gaussian Naive Bayes — cài đặt thuần Python.

Mô hình chính của đồ án là Random Forest (50 cây, max_features = log2,
max_depth = 30, Gini, random_state = 42). Decision Tree và Naive Bayes dùng làm
đối chứng khi đánh giá. Không phụ thuộc numpy/sklearn để chạy được trong môi
trường chỉ có requests + beautifulsoup4.
"""
from __future__ import annotations

import math
import random
from typing import Any, Sequence


def _gini(counts: Sequence[float], total: float) -> float:
    if total <= 0:
        return 0.0
    return 1.0 - sum((c / total) ** 2 for c in counts)


class _Node:
    __slots__ = ("feature", "threshold", "left", "right", "proba")

    def __init__(self, proba: list[float]) -> None:
        self.feature: int | None = None
        self.threshold: float = 0.0
        self.left: "_Node | None" = None
        self.right: "_Node | None" = None
        self.proba = proba


class DecisionTree:
    """Cây quyết định phân lớp đa lớp, chia theo Gini, có trọng số mẫu."""

    def __init__(
        self,
        max_depth: int = 30,
        min_samples_split: int = 2,
        min_samples_leaf: int = 1,
    ) -> None:
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.min_samples_leaf = min_samples_leaf
        self.root_: _Node | None = None
        self.importance_: list[float] = []

    def fit(
        self,
        X: list[list[float]],
        y: list[int],
        sample_weight: list[float],
        n_classes: int,
        features: list[int],
        n_features: int,
    ) -> "DecisionTree":
        self.importance_ = [0.0] * n_features
        self.root_ = self._build(
            X, y, sample_weight, list(range(len(X))), 0, n_classes, features
        )
        return self

    def _build(
        self,
        X: list[list[float]],
        y: list[int],
        w: list[float],
        idx: list[int],
        depth: int,
        n_classes: int,
        features: list[int],
    ) -> _Node:
        total_w = sum(w[i] for i in idx)
        counts = [0.0] * n_classes
        for i in idx:
            counts[y[i]] += w[i]
        proba = (
            [c / total_w for c in counts]
            if total_w > 0
            else [1.0 / n_classes] * n_classes
        )
        node = _Node(proba)
        if (
            depth >= self.max_depth
            or len(idx) < self.min_samples_split
            or total_w <= 0
            or max(counts) >= total_w - 1e-12
        ):
            return node

        parent_gini = _gini(counts, total_w)
        best_gain, best_feature, best_threshold = 0.0, None, None
        for feature in features:
            order = sorted(idx, key=lambda i: X[i][feature])
            left_counts = [0.0] * n_classes
            left_w = 0.0
            for pos in range(len(order) - 1):
                i = order[pos]
                left_counts[y[i]] += w[i]
                left_w += w[i]
                if X[order[pos]][feature] == X[order[pos + 1]][feature]:
                    continue
                if pos + 1 < self.min_samples_leaf:
                    continue
                if len(order) - pos - 1 < self.min_samples_leaf:
                    continue
                right_w = total_w - left_w
                if left_w <= 0 or right_w <= 0:
                    continue
                right_counts = [counts[k] - left_counts[k] for k in range(n_classes)]
                weighted = (
                    left_w * _gini(left_counts, left_w)
                    + right_w * _gini(right_counts, right_w)
                ) / total_w
                gain = parent_gini - weighted
                if gain > best_gain:
                    best_gain = gain
                    best_feature = feature
                    best_threshold = (
                        X[order[pos]][feature] + X[order[pos + 1]][feature]
                    ) / 2.0

        if best_feature is None or best_gain <= 1e-12:
            return node

        left_idx = [i for i in idx if X[i][best_feature] <= best_threshold]
        right_idx = [i for i in idx if X[i][best_feature] > best_threshold]
        if not left_idx or not right_idx:
            return node

        self.importance_[best_feature] += best_gain * total_w
        node.feature = best_feature
        node.threshold = best_threshold
        node.left = self._build(
            X, y, w, left_idx, depth + 1, n_classes, features
        )
        node.right = self._build(
            X, y, w, right_idx, depth + 1, n_classes, features
        )
        return node

    def predict_proba(self, x: Sequence[float]) -> list[float]:
        node = self.root_
        while node is not None and node.feature is not None:
            node = node.left if x[node.feature] <= node.threshold else node.right
        return node.proba if node is not None else [0.5, 0.5]


def _node_to_dict(node: _Node) -> dict[str, Any]:
    if node.feature is None:
        return {"p": [round(v, 6) for v in node.proba]}
    return {
        "f": node.feature,
        "t": round(node.threshold, 6),
        "l": _node_to_dict(node.left),
        "r": _node_to_dict(node.right),
    }


def _node_from_dict(data: dict[str, Any]) -> _Node:
    if "f" not in data:
        return _Node(list(data["p"]))
    node = _Node([])
    node.feature = int(data["f"])
    node.threshold = float(data["t"])
    node.left = _node_from_dict(data["l"])
    node.right = _node_from_dict(data["r"])
    return node


class RandomForest:
    """Random Forest: bootstrap đều, chọn feature ngẫu nhiên đều."""

    model_type = "rf"

    def __init__(
        self,
        n_estimators: int = 50,
        max_depth: int = 30,
        max_features: str = "log2",
        min_samples_split: int = 2,
        min_samples_leaf: int = 1,
        bootstrap: bool = True,
        random_state: int = 42,
        class_weight: str | None = "balanced",
    ) -> None:
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.max_features = max_features
        self.min_samples_split = min_samples_split
        self.min_samples_leaf = min_samples_leaf
        self.bootstrap = bootstrap
        self.random_state = random_state
        self.class_weight = class_weight
        self.classes_: list[str] = []
        self.n_features_ = 0
        self.trees_: list[DecisionTree] = []

    def _class_weights(self, y: list[str]) -> list[float]:
        """Cân bằng lớp: mẫu thuộc lớp hiếm được nhân trọng số lớn hơn."""
        if self.class_weight != "balanced":
            return [1.0] * len(y)
        counts: dict[str, int] = {}
        for label in y:
            counts[label] = counts.get(label, 0) + 1
        k = len(self.classes_) or 1
        n = len(y)
        return [n / (k * counts[label]) for label in y]

    def _k_features(self, n_features: int) -> int:
        if self.max_features == "log2":
            return max(1, int(math.log2(n_features)))
        if self.max_features == "sqrt":
            return max(1, int(math.sqrt(n_features)))
        return n_features

    def _sample_features(self, rng: random.Random, n_features: int) -> list[int]:
        k = min(self._k_features(n_features), n_features)
        return rng.sample(range(n_features), k)

    def _sample_weights(self, rng: random.Random, n: int) -> list[float]:
        if not self.bootstrap:
            return [1.0] * n
        counts = [0.0] * n
        for _ in range(n):
            counts[rng.randrange(n)] += 1.0
        return [c if c > 0 else 0.0 for c in counts]

    def fit(self, X: list[list[float]], y: list[str]) -> "RandomForest":
        self.classes_ = sorted(set(y))
        index = {name: i for i, name in enumerate(self.classes_)}
        y_idx = [index[label] for label in y]
        self.n_features_ = len(X[0])
        self.trees_ = []
        class_w = self._class_weights(y)
        for t in range(self.n_estimators):
            rng = random.Random(self.random_state + t * 7919)
            features = self._sample_features(rng, self.n_features_)
            weights = [w * cw for w, cw in zip(self._sample_weights(rng, len(X)), class_w)]
            tree = DecisionTree(
                max_depth=self.max_depth,
                min_samples_split=self.min_samples_split,
                min_samples_leaf=self.min_samples_leaf,
            )
            tree.fit(X, y_idx, weights, len(self.classes_), features, self.n_features_)
            self.trees_.append(tree)
        return self

    def predict_proba(self, x: Sequence[float]) -> list[float]:
        acc = [0.0] * len(self.classes_)
        for tree in self.trees_:
            for i, value in enumerate(tree.predict_proba(x)):
                acc[i] += value
        total = sum(acc) or 1.0
        return [v / total for v in acc]

    def predict(self, x: Sequence[float]) -> str:
        proba = self.predict_proba(x)
        return self.classes_[max(range(len(proba)), key=proba.__getitem__)]

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model_type,
            "classes": self.classes_,
            "n_features": self.n_features_,
            "trees": [_node_to_dict(t.root_) for t in self.trees_],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RandomForest":
        model = cls()
        model.classes_ = list(data["classes"])
        model.n_features_ = int(data["n_features"])
        model.trees_ = []
        for item in data["trees"]:
            tree = DecisionTree()
            tree.root_ = _node_from_dict(item)
            model.trees_.append(tree)
        return model


class GaussianNB:
    """Naive Bayes Gaussian — baseline đơn giản nhất trong bảng so sánh.

    Có chuẩn hoá z-score theo từng đặc trưng vì thang đo rất khác nhau
    (status_code ~ 200, response_length ~ 5000, entropy ~ 4).
    """

    def __init__(self, class_weight: str | None = "balanced") -> None:
        self.class_weight = class_weight
        self.classes_: list[str] = []
        self.means_: list[list[float]] = []
        self.vars_: list[list[float]] = []
        self.priors_: list[float] = []
        self._mu: list[float] = []
        self._sigma: list[float] = []

    def fit(self, X: list[list[float]], y: list[str]) -> "GaussianNB":
        self.classes_ = sorted(set(y))
        n_features = len(X[0])
        n = len(X)
        self._mu = [sum(row[f] for row in X) / n for f in range(n_features)]
        self._sigma = []
        for f in range(n_features):
            var = sum((row[f] - self._mu[f]) ** 2 for row in X) / n
            self._sigma.append((var ** 0.5) or 1.0)
        scaled = [
            [(row[f] - self._mu[f]) / self._sigma[f] for f in range(n_features)]
            for row in X
        ]

        self.means_, self.vars_, self.priors_ = [], [], []
        for label in self.classes_:
            rows = [row for row, target in zip(scaled, y) if target == label]
            k = len(rows)
            means = [sum(r[f] for r in rows) / k for f in range(n_features)]
            variances = []
            for f in range(n_features):
                var = sum((r[f] - means[f]) ** 2 for r in rows) / k
                variances.append(var + 1e-6)
            self.means_.append(means)
            self.vars_.append(variances)
            prior = 1.0 / len(self.classes_) if self.class_weight == "balanced" else k / n
            self.priors_.append(prior)
        return self

    def predict_proba(self, x: Sequence[float]) -> list[float]:
        scaled = [(x[f] - self._mu[f]) / self._sigma[f] for f in range(len(x))]
        log_scores = []
        for prior, means, variances in zip(self.priors_, self.means_, self.vars_):
            score = math.log(prior)
            for value, mean, var in zip(scaled, means, variances):
                score += -0.5 * math.log(2 * math.pi * var) - ((value - mean) ** 2) / (2 * var)
            log_scores.append(score)
        peak = max(log_scores)
        exps = [math.exp(s - peak) for s in log_scores]
        total = sum(exps) or 1.0
        return [v / total for v in exps]

    def predict(self, x: Sequence[float]) -> str:
        proba = self.predict_proba(x)
        return self.classes_[max(range(len(proba)), key=proba.__getitem__)]

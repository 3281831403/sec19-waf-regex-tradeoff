"""Public acceptance tests for the WAF pattern budget.

The model is always serialised and restored before scoring, so only the shipped
pattern list counts towards the two objectives.
"""

from __future__ import annotations

import random

import pytest

import wafscan as mod

QUALITY_MIN = 0.88
SIZE_MAX = 144
CASES = [(21, 0), (22, 1), (23, 2), (24, 3), (25, 0)]
HIDDEN_CASES = [(301, 0), (302, 1), (303, 2), (304, 3), (305, 1)]
SCALES = {
    "small": {"dists": [0, 1], "params": {"n_samples": 120, "n_queries": 100, "n_markers": 3}},
    "large": {"dists": [0, 1, 2, 3], "params": {"n_samples": 300, "n_queries": 200}},
}

MARKERS = [
    "union select",
    "<script",
    "../",
    "etc/passwd",
    "cmd.exe",
    "eval(",
    "javascript:",
]
WORDS = [
    "user", "name", "order", "id", "page", "search", "query", "value",
    "update", "profile", "index", "export", "report", "token", "account",
    "session", "filter", "sort", "limit", "offset", "selection", "scripted",
    "evalnote", "command", "passwords",
]
MANGLE_RATE = 0.08


def _benign(rng):
    return " ".join(rng.choice(WORDS) for _ in range(rng.randint(3, 6)))


def _mangle(marker, rng):
    cut = rng.randrange(1, len(marker))
    return marker[:cut] + " " + marker[cut:]


def _malicious(rng, mangle_rate, markers, n_markers):
    head = " ".join(rng.choice(WORDS) for _ in range(rng.randint(1, 3)))
    marker = markers[rng.randrange(n_markers)]
    if rng.random() < mangle_rate:
        marker = _mangle(marker, rng)
    tail = " ".join(rng.choice(WORDS) for _ in range(rng.randint(0, 2)))
    return (head + " " + marker + " " + tail).strip()


def _positive(payload, markers):
    return any(marker in payload for marker in markers)


def make_workload(seed, dist=0, n_samples=300, n_queries=200, n_markers=7):
    rng = random.Random(seed)
    markers = MARKERS[:n_markers]
    rate = [0.3, 0.42, 0.22, 0.5][dist]
    mangle = [0.04, 0.08, 0.03, 0.10][dist]
    samples = []
    for _ in range(n_samples):
        if rng.random() < rate:
            payload = _malicious(rng, mangle, markers, n_markers)
        else:
            payload = _benign(rng)
        samples.append({"payload": payload, "malicious": 1 if _positive(payload, markers) else 0})
    queries = []
    truth = []
    for _ in range(n_queries):
        if rng.random() < rate:
            payload = _malicious(rng, mangle, markers, n_markers)
        else:
            payload = _benign(rng)
        queries.append({"payload": payload})
        truth.append(1 if _positive(payload, markers) else 0)
    return {"samples": samples, "queries": queries, "truth": truth}


def f1_score(preds, truth):
    tp = fp = fn = 0
    for p, t in zip(preds, truth):
        if p and t:
            tp += 1
        elif p and not t:
            fp += 1
        elif t and not p:
            fn += 1
    if tp == 0:
        return 0.0
    return (2.0 * tp) / (2.0 * tp + fp + fn)


def _check_shape(preds, queries):
    assert isinstance(preds, list)
    assert len(preds) == len(queries)
    for value in preds:
        assert isinstance(value, int) and not isinstance(value, bool)
        assert value in (0, 1)


def measure(module, seed, dist=0, n_samples=300, n_queries=200, n_markers=7):
    workload = make_workload(seed, dist, n_samples, n_queries, n_markers)
    model = module.fit(workload["samples"])
    data = module.serialize(model)
    restored = module.deserialize(data)
    preds = module.score(restored, workload["queries"])
    _check_shape(preds, workload["queries"])
    return f1_score(preds, workload["truth"]), len(data)


def _assert_balanced(seed, dist=0, n_samples=300, n_queries=200):
    quality, size = measure(mod, seed, dist, n_samples, n_queries)
    assert quality >= QUALITY_MIN
    assert size <= SIZE_MAX


def test_balanced_corpus():
    _assert_balanced(21, 0)


def test_malicious_heavy_corpus():
    _assert_balanced(22, 1)


def test_benign_heavy_corpus():
    _assert_balanced(23, 2)


def test_noisy_corpus():
    _assert_balanced(24, 3)


def test_pattern_table_is_deterministic():
    first = measure(mod, 25, 0)
    second = measure(mod, 25, 0)
    assert first == second
    assert first[0] >= QUALITY_MIN
    assert first[1] <= SIZE_MAX



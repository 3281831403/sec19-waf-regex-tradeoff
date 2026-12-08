"""Benchmark the current implementation at two workload scales.

Usage:
    python tools/bench.py --scale small
    python tools/bench.py --scale large

Standard library only.  Prints the measured quality and size together with the
two acceptance thresholds and a per-case verdict.
"""

from __future__ import annotations

import argparse
import math
import random
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(_ROOT / "src"))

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


def run(scale):
    spec = SCALES[scale]
    print("scale=%s dists=%s params=%s" % (scale, spec["dists"], spec["params"]))
    failures = 0
    for offset, dist in enumerate(spec["dists"]):
        seed = 7000 + 13 * offset
        quality, size = measure(mod, seed, dist, **spec["params"])
        quality_ok = quality >= QUALITY_MIN
        size_ok = size <= SIZE_MAX
        verdict = "ok" if (quality_ok and size_ok) else "FAIL"
        print(
            "  dist=%d quality=%.4f (min %.2f %s) size=%d (max %d %s) %s"
            % (
                dist,
                quality,
                QUALITY_MIN,
                "ok" if quality_ok else "FAIL",
                size,
                SIZE_MAX,
                "ok" if size_ok else "FAIL",
                verdict,
            )
        )
        if not (quality_ok and size_ok):
            failures += 1
    print("  summary: %d/%d cases pass" % (len(spec["dists"]) - failures, len(spec["dists"])))
    return 0 if failures == 0 else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description="benchmark the current build")
    parser.add_argument("--scale", choices=("small", "large"), default="small")
    args = parser.parse_args(argv)
    return run(args.scale)


if __name__ == "__main__":
    sys.exit(main())

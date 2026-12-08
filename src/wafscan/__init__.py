"""WAF payload classifier.

The classifier ships a short list of suspicious substrings: a request is
blocked when any shipped fragment occurs in it.  The fragment list is learned
from labeled samples rather than capped at a fixed family count.

Learning strategy
-----------------
1. Enumerate every substring of every malicious sample as a candidate rule,
   normalising leading/trailing spaces away so a marker learned mid-sentence
   (" cmd.exe ") still matches the same marker at a request boundary
   ("report cmd.exe").
2. Drop every candidate whose normalised form also occurs in a benign sample.
   This keeps the rule list free of short prefixes ("select", "eval", ...)
   that would hit ordinary vocabulary such as "selection" or "evalnote";
   samples whose attack marker was mangled into plain text are labeled benign
   and block the same fragments on the training side.
3. Greedily add rules under a serialized-byte budget, each step picking the
   fragment that newly covers the most malicious samples.  Ties prefer longer
   fragments so a complete marker wins over a redundant prefix of it.

Every shipped fragment is absent from every benign training sample, so the
byte budget is spent purely on malicious coverage.
"""

from __future__ import annotations

MAGIC = b"WF0"
HEADER = 4          # magic (3 bytes) + rule count (1 byte)
SIZE_MAX = 144
MIN_LEN = 2
MAX_LEN = 32


def _lower(samples, flag):
    return [
        str(sample["payload"]).lower()
        for sample in samples
        if bool(sample["malicious"]) == flag
    ]


def _substrings(text):
    size = len(text)
    upper = min(MAX_LEN, size)
    for length in range(MIN_LEN, upper + 1):
        for start in range(0, size - length + 1):
            yield text[start:start + length].strip()


def _benign_fragments(benign):
    """All normalised substrings that must never become a rule."""
    blocked = set()
    for payload in benign:
        blocked.update(_substrings(payload))
    blocked.discard("")
    return blocked


def _pick(evil, blocked):
    # candidate rule -> set of malicious sample indices it covers
    hits = {}
    for index, payload in enumerate(evil):
        for piece in set(_substrings(payload)):
            if not piece or piece in blocked:
                continue
            hits.setdefault(piece, set()).add(index)

    rules = []
    covered = set()
    budget = SIZE_MAX - HEADER
    while True:
        best = None
        best_gain = 0
        best_cost = 0
        for piece, idxs in hits.items():
            gain = len(idxs - covered)
            if gain == 0:
                continue
            cost = len(piece.encode("utf-8")) + 1  # fragment + separator
            if cost > budget:
                continue
            if gain > best_gain or (gain == best_gain and (
                best is None or len(piece) > len(best)
            )):
                best, best_gain, best_cost = piece, gain, cost
        if best is None:
            break
        rules.append(best)
        covered |= hits[best]
        budget -= best_cost
    rules.sort()
    return rules


def fit(samples):
    evil = _lower(samples, True)
    good = _lower(samples, False)
    blocked = _benign_fragments(good)
    return {"rules": _pick(evil, blocked)}


def score(model, queries):
    rules = model["rules"]
    out = []
    for query in queries:
        payload = str(query["payload"]).lower()
        out.append(1 if any(rule in payload for rule in rules) else 0)
    return out


def serialize(model):
    rules = model["rules"]
    if len(rules) > 255:
        raise ValueError("too many rules")
    body = b"\x1f".join(rule.encode("utf-8") for rule in rules)
    return MAGIC + bytes([len(rules)]) + body


def deserialize(data):
    if not data.startswith(MAGIC) or len(data) < HEADER:
        raise ValueError("bad rule set")
    count = data[HEADER - 1]
    body = data[HEADER:]
    rules = [piece.decode("utf-8") for piece in body.split(b"\x1f")] if body else []
    if len(rules) != count:
        raise ValueError("truncated rule set")
    return {"rules": rules}

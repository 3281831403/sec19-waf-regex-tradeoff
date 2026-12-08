"""WAF payload classifier (current build).

The classifier ships a short list of suspicious substrings.  The list is capped
at three entries so that the rule set stays cheap to replicate; on a corpus that
exercises the full attack vocabulary the cap leaves most families uncovered.
"""

from __future__ import annotations

MIN_LEN = 5
MAX_LEN = 13
MAX_RULES = 3


def _pieces(text):
    size = len(text)
    for length in range(MIN_LEN, MAX_LEN + 1):
        for start in range(0, size - length + 1):
            yield text[start:start + length]


def _benign_set(payloads):
    seen = set()
    for payload in payloads:
        seen.update(_pieces(payload))
    return seen


def _pick(samples):
    evil = [str(s["payload"]).lower() for s in samples if s["malicious"]]
    good = [str(s["payload"]).lower() for s in samples if not s["malicious"]]
    blocked = _benign_set(good)

    hits = {}
    for index, payload in enumerate(evil):
        for piece in set(_pieces(payload)):
            if piece in blocked:
                continue
            hits.setdefault(piece, set()).add(index)

    rules = []
    covered = set()
    for _ in range(MAX_RULES):
        ranked = sorted(
            hits.items(),
            key=lambda item: (-len(item[1] - covered), -len(item[0]), item[0]),
        )
        pick = None
        for piece, idxs in ranked:
            if not (idxs - covered):
                break
            if any(piece in rule or rule in piece for rule in rules):
                continue
            pick = piece
            break
        if pick is None:
            break
        rules.append(pick)
        covered |= hits[pick]
    return rules


def fit(samples):
    return {"rules": _pick(samples)}


def score(model, queries):
    rules = model["rules"]
    out = []
    for q in queries:
        payload = str(q["payload"]).lower()
        out.append(1 if any(rule in payload for rule in rules) else 0)
    return out


def serialize(model):
    body = b"\x1f".join(rule.encode("utf-8") for rule in model["rules"])
    return b"WF0" + bytes([len(model["rules"])]) + body


def deserialize(data):
    if not data.startswith(b"WF0") or len(data) < 4:
        raise ValueError("bad rule set")
    count = data[3]
    body = data[4:]
    rules = [piece.decode("utf-8") for piece in body.split(b"\x1f")] if body else []
    if len(rules) != count:
        raise ValueError("truncated rule set")
    return {"rules": rules}

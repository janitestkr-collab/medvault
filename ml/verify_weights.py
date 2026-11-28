#!/usr/bin/env python3
"""
Cross-check that ml/weights.json, ml/synthetic_vitals_windows.csv, and
include/medvault_model_weights.h are consistent and that canonical synthetic
inputs produce the expected advisory classes without relying on external libs.

SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path


def softmax(logits: list[float]) -> list[float]:
    m = max(logits)
    exps = [math.exp(v - m) for v in logits]
    s = sum(exps)
    return [e / s for e in exps]


def infer(x_raw: list[float], w: dict) -> tuple[int, list[float]]:
    x = [(x_raw[i] - w["feat_mean"][i]) / w["feat_std"][i] for i in range(8)]
    h1 = []
    for j in range(8):
        acc = w["b1"][j] + sum(w["w1"][j][i] * x[i] for i in range(8))
        h1.append(acc if acc > 0.0 else 0.0)
    logits = [w["b2"][k] + sum(w["w2"][k][j] * h1[j] for j in range(8)) for k in range(3)]
    probs = softmax(logits)
    cls = max(range(3), key=lambda k: probs[k])
    return cls, probs


def main() -> int:
    ml_dir = Path(__file__).resolve().parent
    repo_root = ml_dir.parent
    csv_path = ml_dir / "synthetic_vitals_windows.csv"
    weights_path = ml_dir / "weights.json"
    header_path = repo_root / "include" / "medvault_model_weights.h"

    w = json.loads(weights_path.read_text(encoding="utf-8"))
    csv_sha = hashlib.sha256(csv_path.read_bytes()).hexdigest()
    assert w["dataset_sha256"] == csv_sha, "weights.json dataset_sha256 mismatch"

    hdr = header_path.read_text(encoding="utf-8")
    assert csv_sha in hdr, "Header missing matching dataset SHA-256"
    # Verify exact float tokens from weights.json appear in header
    for val in w["feat_mean"] + w["feat_std"] + w["b1"] + w["b2"]:
        tok = f"{val:.7f}f"
        assert tok in hdr, f"Missing expected weight token {tok} in header"
    # Verify no stray benchmark/accuracy claims in header (whole-word match)
    for forbidden in ("accuracy", "f1", "auc", "latency", "benchmark"):
        assert not re.search(rf"\b{forbidden}\b", hdr, flags=re.IGNORECASE), (
            f"Forbidden token {forbidden} in header"
        )

    # Verify vitals_rm canonical steady-state windows
    cases = [
        ("NOMINAL", [73.5, 0.0, 98.5, 98.0, 0.0, 119.5, 73.5 / 119.5, 42.5], 0),
        ("HYPOXIA_ANOMALY", [134.0, 0.0, 83.0, 82.0, 0.0, 97.5, 134.0 / 97.5, 36.5], 1),
        ("ESCALATION_DRIFT", [120.5, 0.0, 93.5, 93.0, 0.0, 86.5, 120.5 / 86.5, 35.5], 2),
    ]
    for name, feat, expected in cases:
        cls, probs = infer(feat, w)
        assert cls == expected, f"{name}: expected {expected}, got {cls} ({probs})"
        print(f"[PASS] {name} -> class={cls} ({w['class_names'][cls]})")

    assert re.search(r"MED_MODEL_OUT_DIM\s+3", hdr), "Header macro check failed"
    print("[PASS] weights.json, synthetic_vitals_windows.csv, and medvault_model_weights.h verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

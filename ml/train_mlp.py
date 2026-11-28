#!/usr/bin/env python3
"""
Local Pure-Python MLP Trainer for MedVault Read-Only On-Device Advisor

Trains a tiny 2-layer MLP (8 -> 8 -> 3, ReLU hidden, softmax output, 99 weights)
locally on ml/synthetic_vitals_windows.csv using Python stdlib only (no external
ML frameworks, no external AI APIs, no real patient data).

Exports fixed weights to:
  - ml/weights.json
  - include/medvault_model_weights.h  (consumed directly by pure-C med_advisor)

Note: This script intentionally omits model accuracy/latency benchmark metrics.
It verifies only qualitative canonical-input behavior (PASS/FAIL).

SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import csv
import hashlib
import json
import math
import random
from pathlib import Path

SEED = 20261128
IN_DIM = 8
HIDDEN_DIM = 8
OUT_DIM = 3
EPOCHS = 350
LR = 0.08
L2_REG = 1e-4

FEATURE_NAMES = [
    "hr_mean",
    "hr_trend",
    "spo2_mean",
    "spo2_min",
    "spo2_trend",
    "sys_mean",
    "shock_index",
    "pulse_pressure",
]

CLASS_NAMES = ["NOMINAL", "HYPOXIA_ANOMALY", "ESCALATION_DRIFT"]


def softmax(logits: list[float]) -> list[float]:
    m = max(logits)
    exps = [math.exp(v - m) for v in logits]
    s = sum(exps)
    return [e / s for e in exps]


def forward(
    x: list[float],
    w1: list[list[float]],
    b1: list[float],
    w2: list[list[float]],
    b2: list[float],
) -> tuple[list[float], list[float], list[float]]:
    z1 = [0.0] * HIDDEN_DIM
    h1 = [0.0] * HIDDEN_DIM
    for j in range(HIDDEN_DIM):
        acc = b1[j]
        row = w1[j]
        for i in range(IN_DIM):
            acc += row[i] * x[i]
        z1[j] = acc
        h1[j] = acc if acc > 0.0 else 0.0

    logits = [0.0] * OUT_DIM
    for k in range(OUT_DIM):
        acc = b2[k]
        row = w2[k]
        for j in range(HIDDEN_DIM):
            acc += row[j] * h1[j]
        logits[k] = acc

    probs = softmax(logits)
    return z1, h1, probs


def load_dataset(csv_path: Path) -> tuple[list[list[float]], list[int], str]:
    raw_bytes = csv_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    xs: list[list[float]] = []
    ys: list[int] = []
    with csv_path.open("r", encoding="utf-8", newline="") as f:
        r = csv.DictReader(f)
        for row in r:
            xs.append([float(row[name]) for name in FEATURE_NAMES])
            ys.append(int(row["label"]))
    return xs, ys, sha256


def compute_norm(xs: list[list[float]]) -> tuple[list[float], list[float]]:
    n = float(len(xs))
    means = [sum(row[i] for row in xs) / n for i in range(IN_DIM)]
    stds = []
    for i in range(IN_DIM):
        var = sum((row[i] - means[i]) ** 2 for row in xs) / n
        s = math.sqrt(var)
        stds.append(s if s > 1e-6 else 1.0)
    return means, stds


def standardize(x: list[float], means: list[float], stds: list[float]) -> list[float]:
    return [(x[i] - means[i]) / stds[i] for i in range(IN_DIM)]


def format_c_array_1d(name: str, vals: list[float]) -> str:
    body = ", ".join(f"{v:.7f}f" for v in vals)
    return f"static const float {name}[{len(vals)}] = {{ {body} }};"


def format_c_array_2d(name: str, mat: list[list[float]]) -> str:
    rows = len(mat)
    cols = len(mat[0])
    lines = [f"static const float {name}[{rows}][{cols}] = {{"]
    for r in mat:
        body = ", ".join(f"{v:.7f}f" for v in r)
        lines.append(f"    {{ {body} }},")
    lines.append("};")
    return "\n".join(lines)


def main() -> int:
    ml_dir = Path(__file__).resolve().parent
    repo_root = ml_dir.parent
    csv_path = ml_dir / "synthetic_vitals_windows.csv"
    if not csv_path.exists():
        raise FileNotFoundError(
            f"{csv_path} not found. Run ml/generate_synthetic_vitals.py first."
        )

    xs_raw, ys, csv_sha = load_dataset(csv_path)
    means, stds = compute_norm(xs_raw)
    xs = [standardize(x, means, stds) for x in xs_raw]

    rng = random.Random(SEED)
    scale1 = math.sqrt(2.0 / IN_DIM)
    scale2 = math.sqrt(2.0 / HIDDEN_DIM)
    w1 = [[rng.gauss(0.0, scale1) for _ in range(IN_DIM)] for _ in range(HIDDEN_DIM)]
    b1 = [0.0] * HIDDEN_DIM
    w2 = [[rng.gauss(0.0, scale2) for _ in range(HIDDEN_DIM)] for _ in range(OUT_DIM)]
    b2 = [0.0] * OUT_DIM

    n_samples = len(xs)
    order = list(range(n_samples))
    batch_size = 32

    for epoch in range(EPOCHS):
        rng.shuffle(order)
        lr = LR * (0.995 ** epoch)
        for start in range(0, n_samples, batch_size):
            batch = order[start : start + batch_size]
            bs = float(len(batch))

            gw1 = [[0.0] * IN_DIM for _ in range(HIDDEN_DIM)]
            gb1 = [0.0] * HIDDEN_DIM
            gw2 = [[0.0] * HIDDEN_DIM for _ in range(OUT_DIM)]
            gb2 = [0.0] * OUT_DIM

            for idx in batch:
                x = xs[idx]
                y = ys[idx]
                z1, h1, probs = forward(x, w1, b1, w2, b2)

                dlogits = [probs[k] - (1.0 if k == y else 0.0) for k in range(OUT_DIM)]
                for k in range(OUT_DIM):
                    gb2[k] += dlogits[k]
                    for j in range(HIDDEN_DIM):
                        gw2[k][j] += dlogits[k] * h1[j]

                dh1 = [0.0] * HIDDEN_DIM
                for j in range(HIDDEN_DIM):
                    if z1[j] > 0.0:
                        s = 0.0
                        for k in range(OUT_DIM):
                            s += w2[k][j] * dlogits[k]
                        dh1[j] = s
                        gb1[j] += s
                        for i in range(IN_DIM):
                            gw1[j][i] += s * x[i]

            for k in range(OUT_DIM):
                b2[k] -= lr * (gb2[k] / bs)
                for j in range(HIDDEN_DIM):
                    w2[k][j] -= lr * (gw2[k][j] / bs + L2_REG * w2[k][j])
            for j in range(HIDDEN_DIM):
                b1[j] -= lr * (gb1[j] / bs)
                for i in range(IN_DIM):
                    w1[j][i] -= lr * (gw1[j][i] / bs + L2_REG * w1[j][i])

    # Canonical qualitative sanity checks matching vitals_rm synthetic operating points
    canonical_cases = [
        ("NOMINAL", [73.5, 0.0, 98.5, 98.0, 0.0, 119.5, 73.5 / 119.5, 42.5], 0),
        ("HYPOXIA_ANOMALY", [134.0, 0.0, 83.0, 82.0, 0.0, 97.5, 134.0 / 97.5, 36.5], 1),
        ("ESCALATION_DRIFT", [120.5, 0.0, 93.5, 93.0, 0.0, 86.5, 120.5 / 86.5, 35.5], 2),
    ]
    for name, raw_feat, expected_cls in canonical_cases:
        _, _, probs = forward(standardize(raw_feat, means, stds), w1, b1, w2, b2)
        pred_cls = max(range(OUT_DIM), key=lambda k: probs[k])
        if pred_cls != expected_cls:
            raise RuntimeError(
                f"Sanity check failed for {name}: expected class {expected_cls}, got {pred_cls}"
            )
        print(f"[SANITY PASS] canonical {name} -> class={CLASS_NAMES[pred_cls]}")

    weights_obj = {
        "schema": "medvault_mlp_v1",
        "provenance": "Locally trained on synthetic_vitals_windows.csv (zero real patient data)",
        "dataset_file": "ml/synthetic_vitals_windows.csv",
        "dataset_sha256": csv_sha,
        "seed": SEED,
        "epochs": EPOCHS,
        "architecture": {"in_dim": IN_DIM, "hidden_dim": HIDDEN_DIM, "out_dim": OUT_DIM},
        "parameter_count": HIDDEN_DIM * IN_DIM + HIDDEN_DIM + OUT_DIM * HIDDEN_DIM + OUT_DIM,
        "feature_names": FEATURE_NAMES,
        "class_names": CLASS_NAMES,
        "feat_mean": [round(v, 7) for v in means],
        "feat_std": [round(v, 7) for v in stds],
        "w1": [[round(v, 7) for v in row] for row in w1],
        "b1": [round(v, 7) for v in b1],
        "w2": [[round(v, 7) for v in row] for row in w2],
        "b2": [round(v, 7) for v in b2],
    }

    weights_json_path = ml_dir / "weights.json"
    weights_json_path.write_text(
        json.dumps(weights_obj, indent=2) + "\n", encoding="utf-8", newline="\n"
    )

    header_path = repo_root / "include" / "medvault_model_weights.h"
    header_text = "\n".join([
        "/*",
        " * Fixed On-Device MLP Weights for MedVault med_advisor (UID 1001, Read-Only)",
        " *",
        " * Generated locally by ml/train_mlp.py from ml/synthetic_vitals_windows.csv.",
        f" * Dataset SHA-256: {csv_sha}",
        f" * Architecture: {IN_DIM} -> {HIDDEN_DIM} (ReLU) -> {OUT_DIM} (Softmax), 99 parameters.",
        " * Provenance: 100% synthetic mathematical waveforms (zero real patient data).",
        " * Educational demonstration only; not a certified clinical model.",
        " *",
        " * SPDX-License-Identifier: MIT",
        " */",
        "",
        "#ifndef MEDVAULT_MODEL_WEIGHTS_H",
        "#define MEDVAULT_MODEL_WEIGHTS_H",
        "",
        f"#define MED_MODEL_WINDOW   8",
        f"#define MED_MODEL_IN_DIM   {IN_DIM}",
        f"#define MED_MODEL_HID_DIM  {HIDDEN_DIM}",
        f"#define MED_MODEL_OUT_DIM  {OUT_DIM}",
        "",
        format_c_array_1d("MED_MODEL_FEAT_MEAN", weights_obj["feat_mean"]),
        format_c_array_1d("MED_MODEL_FEAT_STD", weights_obj["feat_std"]),
        "",
        format_c_array_2d("MED_MODEL_W1", weights_obj["w1"]),
        format_c_array_1d("MED_MODEL_B1", weights_obj["b1"]),
        "",
        format_c_array_2d("MED_MODEL_W2", weights_obj["w2"]),
        format_c_array_1d("MED_MODEL_B2", weights_obj["b2"]),
        "",
        "#endif /* MEDVAULT_MODEL_WEIGHTS_H */",
        "",
    ])
    header_path.write_text(header_text, encoding="utf-8", newline="\n")

    print(f"Exported fixed weights -> {weights_json_path.name} and include/medvault_model_weights.h")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

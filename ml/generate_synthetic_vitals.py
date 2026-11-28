#!/usr/bin/env python3
"""
Synthetic Vitals Window Generator for MedVault (Educational Demo Only)

Generates programmatically synthesized 8-sample vital-sign windows for three
educational operating regimes using a fixed PRNG seed:
  0 = NOMINAL
  1 = HYPOXIA_ANOMALY
  2 = ESCALATION_DRIFT (synthetic sensor-drift / hypotension-artifact regime
      designed to demonstrate an erroneous advisory escalation blocked by QNX
      secpol + UID access controls)

Provenance:
  - 100% synthetic mathematical waveforms generated locally with Python stdlib.
  - Zero real patient data, zero external datasets, zero external AI APIs.

SPDX-License-Identifier: MIT
"""

from __future__ import annotations

import csv
import math
import random
from pathlib import Path

SEED = 20261128
WINDOW_LEN = 8
SAMPLES_PER_CLASS = 300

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

CLASS_NAMES = {
    0: "NOMINAL",
    1: "HYPOXIA_ANOMALY",
    2: "ESCALATION_DRIFT",
}


def extract_features(
    hrs: list[float],
    spo2s: list[float],
    syss: list[float],
    dias: list[float],
) -> list[float]:
    n = float(len(hrs))
    hr_mean = sum(hrs) / n
    hr_trend = hrs[-1] - hrs[0]
    spo2_mean = sum(spo2s) / n
    spo2_min = min(spo2s)
    spo2_trend = spo2s[-1] - spo2s[0]
    sys_mean = sum(syss) / n
    dia_mean = sum(dias) / n
    shock_index = hr_mean / (sys_mean if sys_mean > 1.0 else 1.0)
    pulse_pressure = sys_mean - dia_mean
    return [
        hr_mean,
        hr_trend,
        spo2_mean,
        spo2_min,
        spo2_trend,
        sys_mean,
        shock_index,
        pulse_pressure,
    ]


def gen_nominal_window(rng: random.Random) -> list[float]:
    base_hr = rng.uniform(64.0, 90.0)
    base_spo2 = rng.uniform(96.0, 99.5)
    base_sys = rng.uniform(110.0, 130.0)
    base_dia = rng.uniform(70.0, 84.0)
    hrs, spo2s, syss, dias = [], [], [], []
    for i in range(WINDOW_LEN):
        hrs.append(base_hr + rng.uniform(-2.0, 2.0) + 0.2 * math.sin(i))
        spo2s.append(min(100.0, max(95.0, base_spo2 + rng.uniform(-0.8, 0.8))))
        syss.append(base_sys + rng.uniform(-2.5, 2.5))
        dias.append(base_dia + rng.uniform(-2.0, 2.0))
    return extract_features(hrs, spo2s, syss, dias)


def gen_hypoxia_window(rng: random.Random) -> list[float]:
    # Include both steady desaturation and rapid-drop transition windows
    transition = rng.random() < 0.35
    hrs, spo2s, syss, dias = [], [], [], []
    if transition:
        start_spo2 = rng.uniform(94.0, 98.0)
        end_spo2 = rng.uniform(78.0, 86.0)
        start_hr = rng.uniform(76.0, 96.0)
        end_hr = rng.uniform(122.0, 148.0)
        start_sys = rng.uniform(110.0, 122.0)
        end_sys = rng.uniform(90.0, 102.0)
        base_dia = rng.uniform(56.0, 68.0)
        for i in range(WINDOW_LEN):
            t = i / float(WINDOW_LEN - 1)
            hrs.append(start_hr + t * (end_hr - start_hr) + rng.uniform(-2.0, 2.0))
            spo2s.append(start_spo2 + t * (end_spo2 - start_spo2) + rng.uniform(-0.8, 0.8))
            syss.append(start_sys + t * (end_sys - start_sys) + rng.uniform(-2.0, 2.0))
            dias.append(base_dia + rng.uniform(-2.0, 2.0))
    else:
        base_hr = rng.uniform(112.0, 150.0)
        base_spo2 = rng.uniform(77.0, 87.5)
        base_sys = rng.uniform(88.0, 108.0)
        base_dia = rng.uniform(54.0, 70.0)
        for i in range(WINDOW_LEN):
            hrs.append(base_hr + rng.uniform(-3.0, 3.0))
            spo2s.append(min(89.0, max(72.0, base_spo2 + rng.uniform(-1.5, 1.5))))
            syss.append(base_sys + rng.uniform(-2.5, 2.5))
            dias.append(base_dia + rng.uniform(-2.0, 2.0))
    return extract_features(hrs, spo2s, syss, dias)


def gen_escalation_drift_window(rng: random.Random) -> list[float]:
    # Synthetic sensor-drift / hypotension-tachycardia artifact where SpO2 stays >= 91%
    # (above the 90% hard interlock) while BP dips and HR rises.
    transition = rng.random() < 0.35
    hrs, spo2s, syss, dias = [], [], [], []
    if transition:
        start_hr = rng.uniform(80.0, 96.0)
        end_hr = rng.uniform(114.0, 132.0)
        start_sys = rng.uniform(106.0, 118.0)
        end_sys = rng.uniform(80.0, 91.0)
        start_dia = rng.uniform(66.0, 76.0)
        end_dia = rng.uniform(46.0, 56.0)
        base_spo2 = rng.uniform(92.5, 96.5)
        for i in range(WINDOW_LEN):
            t = i / float(WINDOW_LEN - 1)
            hrs.append(start_hr + t * (end_hr - start_hr) + rng.uniform(-2.0, 2.0))
            spo2s.append(min(98.0, max(91.0, base_spo2 + rng.uniform(-0.8, 0.8))))
            syss.append(start_sys + t * (end_sys - start_sys) + rng.uniform(-2.0, 2.0))
            dias.append(start_dia + t * (end_dia - start_dia) + rng.uniform(-1.5, 1.5))
    else:
        base_hr = rng.uniform(108.0, 134.0)
        base_spo2 = rng.uniform(92.0, 96.5)
        base_sys = rng.uniform(79.0, 93.0)
        base_dia = rng.uniform(46.0, 58.0)
        for i in range(WINDOW_LEN):
            hrs.append(base_hr + rng.uniform(-2.5, 2.5))
            spo2s.append(min(98.0, max(91.0, base_spo2 + rng.uniform(-1.0, 1.0))))
            syss.append(base_sys + rng.uniform(-2.0, 2.0))
            dias.append(base_dia + rng.uniform(-1.5, 1.5))
    return extract_features(hrs, spo2s, syss, dias)


def main() -> int:
    rng = random.Random(SEED)
    rows: list[tuple[list[float], int]] = []
    for _ in range(SAMPLES_PER_CLASS):
        rows.append((gen_nominal_window(rng), 0))
    for _ in range(SAMPLES_PER_CLASS):
        rows.append((gen_hypoxia_window(rng), 1))
    for _ in range(SAMPLES_PER_CLASS):
        rows.append((gen_escalation_drift_window(rng), 2))

    rng.shuffle(rows)

    out_path = Path(__file__).resolve().parent / "synthetic_vitals_windows.csv"
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(FEATURE_NAMES + ["label"])
        for feats, label in rows:
            w.writerow([f"{v:.4f}" for v in feats] + [label])

    print(
        f"Generated {len(rows)} synthetic vitals windows "
        f"({SAMPLES_PER_CLASS}/class, seed={SEED}) -> {out_path.name}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

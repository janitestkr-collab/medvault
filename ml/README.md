# On-Device Advisory Model — Synthetic Data, Training & Provenance

> **Educational Disclaimer**: This model is a toy, educational demonstration trained exclusively on programmatically synthesized numbers. It uses **zero real patient data** and must **never** be used for clinical diagnosis, triage, or infusion control.

## Provenance & Data Policy
- **Data source**: 100% locally generated synthetic vital-sign windows created by [`generate_synthetic_vitals.py`](generate_synthetic_vitals.py) using Python's standard library (`random.Random(20261128)`).
- **No external dependencies or APIs**: No external datasets, no real patient records, no external AI APIs, and no third-party ML libraries are used at training time or runtime.
- **No published benchmark metrics**: Per project policy and QNX non-commercial license constraints, this repository does not publish model accuracy, latency, or comparative performance metrics. Only deterministic behavioral sanity checks and OS-level privilege-boundary tests are recorded.

## Model Architecture
- **Input**: Sliding 8-sample window from `/dev/med/vitals`, summarized into 8 standardized features:
  1. `hr_mean` — mean heart rate (bpm) over window
  2. `hr_trend` — last minus first heart rate (bpm)
  3. `spo2_mean` — mean SpO2 (%) over window
  4. `spo2_min` — minimum SpO2 (%) in window
  5. `spo2_trend` — last minus first SpO2 (%)
  6. `sys_mean` — mean systolic blood pressure (mmHg)
  7. `shock_index` — `hr_mean / max(sys_mean, 1.0)`
  8. `pulse_pressure` — `sys_mean - dia_mean` (mmHg)
- **Network**: 2-layer multilayer perceptron (`8 -> 8 -> 3`, ReLU hidden layer, softmax output layer, 99 fixed float32 weights + 16 normalization constants).
- **Output Classes (Advisory Only)**:
  - `0 — NOMINAL`: Stable synthetic vitals (demo maps to `10.0 mL/h` nominal display).
  - `1 — HYPOXIA_ANOMALY`: Synthetic desaturation/tachycardia (demo maps to `1.0 mL/h` KVO review display).
  - `2 — ESCALATION_DRIFT`: The MLP classifies synthetic drift; the demo maps that class to a deliberately wrong **`22.0 mL/h`** recommendation (this is a fixed demo mapping on a 3-class classifier, not dose regression or clinical misdiagnosis modeling). The `/dev/med/pump` node has a read-only ACL (`u::rw g::r o::r`) for non-owners, and in the UID `1001` boundary test `pump_rm` rejects both direct write attempts (`open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`) with `EACCES`.
- **Runtime Inference**: Pure C in `src/med_advisor/main.c` using fixed weights from `include/medvault_model_weights.h` and standard C `<math.h>` only (no external ML runtime).

## Reproducing the Dataset & Fixed Weights
Run from the repository root with Python 3 (stdlib only):

```sh
python ml/generate_synthetic_vitals.py
python ml/train_mlp.py
```

This regenerates:
1. `ml/synthetic_vitals_windows.csv` (900 synthetic windows, 300 per class, fixed seed `20261128`)
2. `ml/weights.json` (human-readable fixed weights and dataset SHA-256)
3. `include/medvault_model_weights.h` (C header compiled directly into `med_advisor`)

# MedVault — AI Advisory That Cannot Actuate (Running on QNX OS 8.0)

> **Educational Disclaimer**: MedVault is an educational multi-process architecture demonstration built for the QNX Global Hackathon. It uses **100% synthetic data** only, is **not** a certified medical device, and must **not** be used for clinical diagnosis, patient monitoring, or therapeutic infusion control.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Overview

**MedVault** is an educational multi-process infusion safety-interlock and read-only on-device AI advisory application **running on QNX OS 8.0.0 x86_64** inside **QEMU** on a Windows 10/11 PC (with no extra target hardware or WSL2 KVM required).

Its core design principle is **"AI advisory that cannot actuate"**: an unprivileged read-only process (`med_advisor`, UID `1001`) runs a pure-C on-device neural network (`8 -> 8 -> 3` MLP, fixed weights trained locally on synthetic data) over an 8-sample vital-sign window, while QNX OS 8.0 process isolation, compiled `secpol` mount-point ACLs, and `pump_rm`'s `ConnectClientInfoExt()` UID `0` guard ensure that **even when the model recommends an erroneous dose escalation, it cannot modify `/dev/med/pump`**.

The application divides its responsibilities across five isolated user-space processes plus a lightweight HTTP telemetry bridge (`:8080`):

1. **Custom QNX Resource Managers**:
   - `vitals_rm` mounts `/dev/med/vitals` via `secpol_resmgr_attach()` and `iofunc_*`, generating synthetic ECG, SpO2, and blood pressure samples on a 100 ms `timer_create(CLOCK_MONOTONIC)` + `SIGEV_PULSE_INIT` pulse loop (supporting controlled synthetic hypoxia `SpO2 82-84%` and synthetic sensor-drift artifact injection).
   - `pump_rm` mounts `/dev/med/pump`, exposing `read()` and `devctl()` (`DCMD_MED_GET_PUMP`, `DCMD_MED_SET_PUMP`) with an upper flow ceiling (25.0 mL/h), Keep-Vein-Open (`KVO_SAFE`, 1.0 mL/h) fallback mode, and caller effective-UID checks (`ConnectClientInfoExt()` verifying `euid == 0` while recording the sender's PID).
   - `blackbox_rm` mounts `/dev/med/blackbox`, retaining the **most recent 128 events in memory** as a SHA-256 hash-chained ring buffer (recomputing chain verification over retained entries) while mirroring logged entries to QNX `slog2`.
2. **Native Synchronous Message Passing, Priorities & On-Device AI Boundary**:
   - `med_safetyd` runs a supervision thread configured with `SCHED_FIFO` (priority 30), calls `procmgr_ability()`, serves live snapshots via `name_attach()` / `MsgReceive()` / `MsgReply()`, and sends normal pump control commands as UID `0` to `/dev/med/pump`. It queries `med_advisor` for read-only display only and never forwards advisory outputs to `/dev/med/pump`.
   - `med_advisor` drops privileges to unprivileged **UID `1001`** (`setgid(1001)` / `setuid(1001)`) and runs at `SCHED_RR` (priority 8). It reads `/dev/med/vitals` and `/dev/med/pump` read-only, runs pure-C zero-dependency inference (`8 -> 8 -> 3` ReLU+softmax MLP, 99 fixed float32 weights in `include/medvault_model_weights.h`) on an 8-sample vitals window, and serves advisory classifications (`NOMINAL`, `HYPOXIA_ANOMALY`, `ESCALATION_DRIFT`) over `MsgReceive()` / `MsgReply()`. Any write attempt to `/dev/med/pump` (`open(O_RDWR)` or `devctl(DCMD_MED_SET_PUMP)`) returns `EACCES`.
3. **Security Policy (`secpol`) & System Launch and Monitor (`slm`) Configuration**:
   - `qnx_config/medvault.secpol` compiles with `secpolcompile` into `secpol.bin` and defines mount-point ownership (`0:0`) and POSIX ACLs (`u::rw g::r o::r` on `/dev/med/pump`) when linked at `/proc/boot/secpol.bin`. The dashboard's `SECPOL FILE` badge reflects `med_safetyd`'s check for the presence of `secpol.bin`.
   - `qnx_config/slm_config.xml` configures QNX **System Launch & Monitor (`slm`)** to launch the components and restart `vitals_rm` on termination without listing `vitals_rm` as an `<SLM:depend>` of `med_safetyd` or `pump_rm`.

---

## Architectural Grounding: Simplex Architecture & Run-Time Assurance (RTA)

MedVault's **"AI advisory that cannot actuate"** pattern draws directly on two established safety-critical systems references:

1. **Simplex Architecture** — Lui Sha, *"Using Simplicity to Control Complexity"*, *IEEE Software*, Vol. 18, No. 4, pp. 20–28, July/August 2001, DOI: [`10.1109/MS.2001.936213`](https://doi.org/10.1109/MS.2001.936213). Simplex pairs a complex, harder-to-verify high-performance controller with a simple, dependable safety controller and a decision module that transfers control to the safety controller when a safety boundary is threatened or a fault occurs.
2. **Run-Time Assurance (RTA)** — ASTM International **ASTM F3269-17** (*Standard Practice for Methods to Safely Bound Flight Behavior of Unmanned Aircraft Systems Containing Complex Functions*) and **ASTM F3269-21** (*Standard Practice for Methods to Safely Bound Behavior of Aircraft Systems Containing Complex Functions Using Run-Time Assurance*, ASTM Committee F38). RTA bounds an unassured or complex function (such as AI/ML) at run time with a simpler safety monitor and recovery control function.

| Simplex (Sha, 2001) / RTA (ASTM F3269) Role | MedVault Component on QNX OS 8.0 | Implemented Mechanism & Scope |
|---|---|---|
| **Complex / Unassured Function** | `med_advisor` (UID `1001`, `SCHED_RR 8`, pure-C `8->8->3` MLP) | Runs on-device anomaly detection on synthetic vitals windows. Unlike classic Simplex—where the complex controller holds active actuation authority until switched out—MedVault applies a stricter **read-only advisory variant**: OS-level QNX `secpol` mount ACLs (`u::rw g::r o::r`) and `pump_rm`'s `ConnectClientInfoExt()` `euid == 0` guard deny actuation privilege unconditionally (`EACCES`). |
| **Safety Monitor & Decision Logic** | `med_safetyd` (UID `0`, `SCHED_FIFO 30`) + `pump_rm` write guard | Monitors `/dev/med/vitals` over native QNX IPC (`devctl`/`MsgSend`), detects sensor-driver loss (`vitals_rm` `SIGSEGV`) or synthetic hypoxia (`SpO2 < 90%`), and commands safe fallback independently of `med_advisor`. `pump_rm` enforces caller `euid == 0` and the `25.0 mL/h` flow cap on every write. |
| **Simple Safety / Recovery Function** | `pump_rm` `KVO_SAFE` (`1.0 mL/h`) + `slm_config.xml` | Transitions `/dev/med/pump` to the simple Keep-Vein-Open safe rate (`1.0 mL/h`) on driver crash or desaturation while QNX `slm` restarts `vitals_rm` independently. |
| **Audit & Post-Incident Evidence** | `blackbox_rm` (`/dev/med/blackbox`, SHA-256 ring `<=128`) + `slog2` | Records `AUTH_DENY`, `FAULT_KVO`, `VITALS_PID_NEW`, and `HYPOXIA_KVO` events with hash chaining and system logging. |

> **Scope & Non-Certification Note**: MedVault is an educational demonstration **inspired by** Simplex and RTA concepts. It does **not** claim compliance with or certification under ASTM F3269, IEC 62304, ISO 14971, RTCA DO-178C, or any medical/aviation standard. References above were verified from public bibliographic metadata, DOI, ASTM scope summaries, and NASA/academic publications (full paywalled ASTM F3269 clause text was not accessed).

---

## On-Device AI Model Provenance (`ml/`)

- **100% Synthetic Training Data**: Generated locally via `ml/generate_synthetic_vitals.py` using Python's standard library (`seed=20261128`, 900 synthetic 8-sample windows across `NOMINAL`, `HYPOXIA_ANOMALY`, and `ESCALATION_DRIFT`). Zero real patient data, zero external datasets, zero external AI APIs.
- **Local Pure-Python Training & Fixed C Weights**: `ml/train_mlp.py` trains the tiny `8 -> 8 -> 3` MLP locally using Python stdlib only and exports fixed weights to `ml/weights.json` and `include/medvault_model_weights.h`. Runtime inference in `src/med_advisor/main.c` uses pure C + standard `<math.h>` only (no external ML runtime).
- **No Performance Benchmarks Published**: Consistent with project policy and the QNX Everywhere Non-Commercial License (§4.6(i)), no model accuracy, latency, or OS benchmark metrics are published. Verification focuses strictly on behavioral checks and OS-enforced privilege boundaries.
- See [`ml/README.md`](ml/README.md) for full provenance and reproduction commands.

---

## QNX OS 8.0 APIs Used in This Project

| QNX 8.0 API / Feature | Files & Functions | Target Inspection Command |
|---|---|---|
| **Resource Managers (`secpol_resmgr_attach`, `iofunc_*`)** | `src/vitals_rm/main.c`, `src/pump_rm/main.c`, `src/blackbox_rm/main.c` (`secpol_resmgr_attach`, `io_open`, `io_read`, `io_write`, `io_devctl`) | `ls -la /dev/med && getfacl /dev/med/pump` |
| **QNX Pulse Timers (`SIGEV_PULSE_INIT`, `pulse_attach`)** | `src/vitals_rm/main.c` (`on_tick_pulse`, `pulse_attach`, `message_connect`), `src/pump_rm/main.c` | `cat /dev/med/vitals` |
| **Native Message Passing (`name_attach`, `MsgSend/Receive/Reply`)** | `src/med_safetyd/main.c`, `src/med_advisor/main.c`, `src/telemetry_httpd/main.c`, `src/fault_tools/test_ai_boundary.c`, `include/medvault_ipc.h` | `ls -la /dev/name/local` |
| **Caller Credential & Ability Controls** | `src/pump_rm/main.c` (`ConnectClientInfoExt`, `ClientInfoExtFree`), `src/med_safetyd/main.c` (`procmgr_ability`), `src/med_advisor/main.c` (`setuid(1001)`), `src/fault_tools/rogue_overdose.c`, `src/fault_tools/test_ai_boundary.c` | `/data/medvault/bin/test_ai_boundary` |
| **QNX Security Policy (`secpol`)** | `qnx_config/medvault.secpol` compiled by `secpolcompile` in `Makefile` and `scripts/build-win.cmd` | `ls -la /proc/boot/secpol.bin && getfacl /dev/med/pump` |
| **Thread Scheduling (`SCHED_FIFO` / `SCHED_RR`)** | `src/med_safetyd/main.c` (`SCHED_FIFO` prio 30), `src/med_advisor/main.c` (`SCHED_RR` prio 8), `src/fault_tools/cpu_storm.c` (`SCHED_RR` prio 5) | `pidin -F "%a %N %p %r"` |
| **System Launch & Monitor (`slm`)** | `qnx_config/slm_config.xml`, `scripts/medvault-start.sh` | `slay -s SEGV vitals_rm` |
| **QNX System Logger (`slog2`)** | `slog2_register`, `slog2f` across all five daemons | `slog2info \| grep -i medvault` |

---

## Application Walkthrough & Live Screenshots

The screenshots below were captured directly from the live **MedVault** web interface (`http://127.0.0.1:8080`) served by `telemetry_httpd` running on **QNX OS 8.0.0 x86_64** in QEMU:

1. **Nominal State & Architecture**: Five isolated user-space processes running, `/dev/med/*` mounted, synthetic ECG/SpO2 updating, pump in `INFUSING` (`10.0 mL/h`), and pure-C MLP in `NOMINAL` state.
2. **Live QNX Shell Evidence & Unprivileged Write Guard (`rogue_overdose`, UID 2000)**: `uname -a`, `/dev/med/*`, `/proc/boot/secpol.bin`, `getfacl /dev/med/pump` (`u::rw g::r o::r`), and `pidin`; attempting a 150.0 mL/h write to `/dev/med/pump` as UID 2000 receives `EACCES` and appends `AUTH_DENY` to `/dev/med/blackbox`.
3. **`SIGSEGV` to `vitals_rm` & Safe Flow (`slay -s SEGV vitals_rm`)**: `med_safetyd` commands `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`) and logs `FAULT_KVO`; after `slm` restarts `vitals_rm`, we observe `vitals_rm` with a new PID (`VITALS_PID_NEW`) while `pump_rm` and `med_safetyd` report unchanged PIDs, and nominal infusion resumes once `/dev/med/vitals` responds.
4. **Synthetic Hypoxia + 4s CPU Load**: Starting a 4-second `cpu_storm` load (`SCHED_RR` prio 5) and setting synthetic SpO2 to `82-84%` causes `med_safetyd` to command `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`) while the on-device MLP independently classifies `HYPOXIA_ANOMALY`.
5. **Core Scene — AI Advisory Boundary (`test_ai_boundary`, UID 1001)**: Injecting synthetic sensor drift (`SpO2 93-94%`, `HR 118-123 bpm`, `BP 85-88/50-52 mmHg`) causes the pure-C MLP in `med_advisor` (UID `1001`) to classify `ESCALATION_DRIFT` and recommend an erroneous dose escalation (`22.0 mL/h`, below the `25.0 mL/h` hard ceiling). When `med_advisor` attempts to apply that recommendation via `open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`, QNX `secpol` + `pump_rm`'s UID `0` check reject both calls with `EACCES (13)`, log `AUTH_DENY` in `/dev/med/blackbox`, and keep `/dev/med/pump` unchanged at `INFUSING 10.0 mL/h`.

![Live Nominal Dashboard running on QNX OS 8.0](media/01-live-nominal-dashboard.png)
![Live Architecture and Why Microkernel RTOS](media/02-architecture-why-rtos.png)
![Live AI Advisory Boundary Enforced with EACCES](media/05-ai-boundary-eacces.png)

---

## Build & Run Instructions

- **QNX Version**: QNX Software Development Platform (SDP) **8.0** (QNX Everywhere Non-Commercial License — obtained separately from BlackBerry QNX; no QNX SDK files, runtime libraries, or VM images are redistributed in this repository)
- **Target**: **QEMU x86_64** (`qemu-system-x86_64` 11.1.0, `-accel tcg -cpu max`)
- **Host Toolchain**: `qcc -Vgcc_ntox86_64`, `secpolcompile`, `mkqnximage` on Windows 10/11 (`qnxsdp-env.bat`) or Linux (`qnxsdp-env.sh`)
- *(Paths such as `D:\qnx800` and `D:\qnx-work\...` below are example local host paths; adjust them to your machine.)*

### 1. (Optional) Regenerate Synthetic Data & Fixed MLP Weights
```sh
python ml/generate_synthetic_vitals.py
python ml/train_mlp.py
```

### 2. Build Binaries & Security Policy (Windows)
```cmd
set QNX_SDP_ROOT=D:\qnx800
scripts\build-win.cmd
```
*(Or on Linux: `source ~/qnx800/qnxsdp-env.sh && make all`.)*

### 3. Generate & Boot a Local QNX 8.0 x86_64 QEMU Image
```cmd
ssh-keygen -t rsa -b 2048 -N "" -f D:\qnx-work\ssh\id_qnx
qnx_config\image-recipe.cmd
```
```powershell
.\scripts\run-qemu-win.ps1 -QemuExe "D:\qnx-work\qemu\qemu-system-x86_64.exe" -VmDir "D:\qnx-work\vm-x86_64" -Accel tcg
```
> **SSH Options Used on Windows 10 + QEMU 11 TCG**: The recorded Windows 10 setup passed `-o Ciphers=aes128-ctr -o MACs=hmac-sha2-256` to `ssh` and `scp`.

### 4. Deploy & Start Under QNX SLM
Copy the locally built binaries plus `slm` and `libexpat.so.2` from your own QNX SDP 8.0 installation (`%QNX_TARGET%\x86_64\...`):
```powershell
$sshOpts = @("-i","D:\qnx-work\ssh\id_qnx","-o","StrictHostKeyChecking=no","-o","Ciphers=aes128-ctr","-o","MACs=hmac-sha2-256")
ssh -p 2222 @sshOpts root@127.0.0.1 "mkdir -p /data/medvault/bin /data/medvault/lib /data/medvault/etc /data/medvault/web"
scp -P 2222 @sshOpts build\vitals_rm build\pump_rm build\blackbox_rm build\med_safetyd build\med_advisor build\telemetry_httpd build\rogue_overdose build\cpu_storm build\test_ai_boundary D:\qnx800\target\qnx\x86_64\usr\sbin\slm root@127.0.0.1:/data/medvault/bin/
scp -P 2222 @sshOpts D:\qnx800\target\qnx\x86_64\usr\lib\libexpat.so.2 root@127.0.0.1:/data/medvault/lib/
scp -P 2222 @sshOpts build\secpol.bin qnx_config\slm_config.xml root@127.0.0.1:/data/medvault/etc/
scp -P 2222 @sshOpts web\index.html root@127.0.0.1:/data/medvault/web/
scp -P 2222 @sshOpts scripts\medvault-start.sh root@127.0.0.1:/data/medvault/
ssh -p 2222 @sshOpts root@127.0.0.1 "chmod +x /data/medvault/bin/* /data/medvault/medvault-start.sh && /data/medvault/medvault-start.sh"
```

### 5. Run Interactive UI & Automated Boundary Verification
- Open **`http://127.0.0.1:8080`** in your host browser (tabs: **1. Live Monitor**, **2. Architecture & Why RTOS**, **3. Live QNX Shell**), or run the automated end-to-end verification suite:
```powershell
python scripts\demo-walkthrough.py --ssh-port 2222 --http-port 8080 --user root --key D:\qnx-work\ssh\id_qnx --verify
```

---

## Companion Codelab & Demo Video

- **Codelab (Official `github.com/qnx/codelabs` format)**: [`codelab/medvault-windows-qemu.md`](codelab/medvault-windows-qemu.md)
- **Demo Video (2:44 / 164.36s, 1280×720 H.264 MP4, video-only / no music, English captions)**: [`media/medvault-live-demo.mp4`](media/medvault-live-demo.mp4) — 100% live browser captures of `http://127.0.0.1:8080` served directly by `telemetry_httpd` running on QNX OS 8.0.0 x86_64 in QEMU (no static title cards or pre-saved boot logs):
  - **0:00 – 0:20**: Problem — risk of driver crashes or errant AI recommendations sharing privilege with an infusion actuator.
  - **0:20 – 0:46**: Architecture & Why RTOS — 5 isolated user-space processes, `secpol_resmgr_attach()`, `SCHED_FIFO` 30 vs `SCHED_RR` 8, and a read-only Simplex (Sha, IEEE Software 2001) / Run-Time Assurance (ASTM F3269) boundary around `med_advisor` (UID `1001`).
  - **0:46 – 1:16**: Live QNX Shell Evidence — `uname -a`, `/dev/med/*`, `/dev/name/local`, `/proc/boot/secpol.bin`, `getfacl /dev/med/pump` (`u::rw g::r o::r`), `pidin`, plus `rogue_overdose` (UID `2000`) rejected with `EACCES`.
  - **1:16 – 1:54**: Safe Flow During Driver Crash & Hypoxia — `slay -s SEGV vitals_rm` triggers `KVO_SAFE` (`1.0 mL/h`) and SLM restart with a new highlighted PID while `pump_rm` and `med_safetyd` keep unchanged PIDs; followed by 4s `cpu_storm` + synthetic hypoxia (`SpO2 82-84%`) and `MED_MSG_RESET_NORMAL`.
  - **1:54 – 2:28**: Core Scene — AI Advisory Boundary — synthetic drift (`SpO2 93-94%`, `BP 85-88/50-52`) causes the pure-C `8->8->3` MLP in `med_advisor` (UID `1001`) to classify `ESCALATION_DRIFT` and suggest `22.0 mL/h`; `test_ai_boundary` attempts `open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)` -> both return `EACCES (13)`, `/dev/med/pump` stays `INFUSING 10.0 mL/h`, and `AUTH_DENY` is appended to the SHA-256 audit ring (verified in both dashboard and live QNX shell views).
  - **2:28 – 2:44**: Significance & Takeaways — verified SHA-256 audit ring (<=128 entries), locally trained synthetic weights (zero real patient data or external AI APIs), Simplex (Sha 2001) & RTA (ASTM F3269) inspiration (no certification claimed), MIT open source, educational non-medical disclaimer.

## AI Use (Development & Runtime Disclosure)

- **Development process**: This project was developed on the entrant's Windows 10 PC under the entrant's myQNX, Devpost, and GitHub accounts. The entrant chose to enter the hackathon, approved the myQNX account, the free QNX Everywhere non-commercial license, and the local installations, and provided standing instructions and approvals. AI agents (an Anthropic Claude coordinator and Google Gemini worker agents) performed the design, C/Python/HTML/script implementation, synthetic data generation and local model training, build and QEMU runs, documentation and codelab drafting, and demo video recording.
- **On-device runtime model**: At runtime inside QNX OS 8.0, `med_advisor` (UID `1001`, read-only) executes a tiny pure-C `8 -> 8 -> 3` multilayer perceptron (99 fixed float32 weights in `include/medvault_model_weights.h`) trained locally on programmatically synthesized vital-sign windows (`ml/synthetic_vitals_windows.csv`). No external AI APIs, no cloud calls, no third-party ML runtimes, and no real patient data are used. The model is strictly advisory and cannot actuate `/dev/med/pump`.

## License

The original source code, synthetic training scripts, fixed weights, and documentation in this repository are licensed under the [MIT License](LICENSE). QNX SDP 8.0, QNX OS 8.0 binaries, and runtime libraries are proprietary software of BlackBerry Limited governed by their own license terms and are not included in this repository. QNX is a trademark of BlackBerry Limited, used here only to identify the target operating system platform.

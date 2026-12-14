# MedVault

**AI advisory that cannot actuate `/dev/med/pump` — runs on QNX OS 8.0 (educational simulation, not a medical device).**

> **Educational Disclaimer**: MedVault is an educational multi-process architecture demonstration built for the QNX Global Hackathon. It uses **100% synthetic data** only, is **not** a certified medical device, and must **not** be used for clinical diagnosis, patient monitoring, or therapeutic infusion control.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Overview

**MedVault** is an educational multi-process infusion safety-interlock and read-only on-device AI advisory application **running on QNX OS 8.0.0 x86_64** inside **QEMU** on a Windows 10/11 PC (with no extra target hardware or WSL2 KVM required).

### Core Verified Behaviors (Video & Automated QNX 8.0 Tests)

1. **AI Advisory Cannot Actuate `/dev/med/pump` (`EACCES`)**: `med_advisor` drops privileges fail-closed to unprivileged UID/GID `1001` (exiting non-zero before service startup if privilege drop fails) and runs a pure-C `8 -> 8 -> 3` MLP on synthetic vitals (classifying from sample 1 over an up-to-8-sample rolling window). `/dev/med/pump` has a non-owner read-only ACL (`u::rw g::r o::r`); in the UID `1001` (and UID `2000`) boundary tests, `pump_rm` rejected both direct write attempts (`open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`) with `EACCES`, keeping simulated flow at `10.0 mL/h`.
2. **Safe Flow (`KVO_SAFE`, `1.0 mL/h`) on Driver Fault or Synthetic Hypoxia**: During regular supervision, `med_safetyd` (`SCHED_FIFO 30`) commands and verifies `KVO_SAFE` (`1.0 mL/h`) on `vitals_rm` crash (`SIGSEGV`), `SIGSTOP` timeout, `>= 1.0 s` frozen `seq` (`STALE_KVO`), or synthetic hypoxia (`SpO2 < 90%`). QNX `slm` restarts `vitals_rm` independently (while `pump_rm` and `med_safetyd` keep unchanged PIDs), and regular supervision resumes `10.0 mL/h` once live in-range vitals return with no failed reset latched.
3. **KVO Latch After Failed or Expired Accepted Reset (`reset_hold_kvo = 1`)**: When an accepted operator `MED_MSG_RESET_NORMAL` processed by `watchdog_thread` fails sensor verification or pump apply/verification (or expires), `med_safetyd` latches `KVO_SAFE` (`1.0 mL/h`) and suppresses automatic nominal resume until a subsequent accepted `MED_MSG_RESET_NORMAL` verifies cleanly.

> **Detailed concurrency state machine & per-line verification status**: See [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md) for the `med_safetyd`/`pump_rm` state diagrams, exact timeout/cancellation/latch-save ordering, and the line-by-line **`Verified` / `Code-backed` / `Unverified`** matrix for Steps 6c–6i.

### Multi-Process Architecture

The application divides its responsibilities across five isolated user-space processes plus a lightweight HTTP telemetry bridge (`:8080`):

1. **Custom QNX Resource Managers**:
   - `vitals_rm` mounts `/dev/med/vitals` via `secpol_resmgr_attach()` and `iofunc_*`, pre-populating nominal synthetic values at `seq=0` and generating synthetic ECG, SpO2, and blood pressure samples on a periodic `timer_create(CLOCK_MONOTONIC)` + `SIGEV_PULSE_INIT` pulse loop (supporting controlled synthetic hypoxia `SpO2 82-84%` and synthetic sensor-drift artifact injection).
   - `pump_rm` mounts `/dev/med/pump`, exposing `read()` and `devctl()` (`DCMD_MED_GET_PUMP`, `DCMD_MED_SET_PUMP`, `DCMD_MED_CANCEL_GEN`) with a `25.0 mL/h` flow cap, `KVO_SAFE` (`1.0 mL/h`) boot/fallback mode, caller `euid == 0` checks (`ConnectClientInfoExt()`), and monotonic generation + apply-point admission deadline checks on `INFUSING`.
   - `blackbox_rm` mounts `/dev/med/blackbox`, retaining the **most recent 128 received events in volatile memory** as a SHA-256 hash-chained ring buffer (with kernel-verified sender PIDs) while mirroring logged entries to QNX `slog2`.
2. **Native Synchronous Message Passing, Priorities & On-Device AI Boundary**:
   - `med_safetyd` runs `watchdog_thread` (`SCHED_FIFO 30`) as its sole owner of `/dev/med/vitals` and `/dev/med/pump` descriptors, offloads `/dev/med/blackbox` writes and policy-file checks to `audit_worker_thread` (`SCHED_RR 9`), and polls `med_advisor` on a separate `advisor_poll_thread` (`SCHED_RR 10`, requesting a bounded `TimerTimeout()`) for read-only display without ever routing advisory outputs to `/dev/med/pump`. See [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md) for full reset/latch/cancellation paths and unverified boundaries.
   - `med_advisor` drops privileges fail-closed to **UID/GID `1001`** (`setgid(1001)`, `setuid(1001)` verified before attaching IPC or starting threads), handles QNX unblock pulses (`_PULSE_CODE_UNBLOCK*`) with 64-bit `rcvid_t` + `MsgInfo()` + `MsgError(rcvid, -1)`, and runs pure-C zero-dependency MLP inference (`8 -> 8 -> 3`, 99 fixed float32 weights in `include/medvault_model_weights.h`) at `SCHED_RR 8` to classify `NOMINAL`, `HYPOXIA_ANOMALY`, or `ESCALATION_DRIFT` (the demo maps `ESCALATION_DRIFT` to a deliberately wrong `22.0 mL/h` recommendation to exercise the UID `1001` write-denial boundary).
3. **Security Policy (`secpol`) & System Launch and Monitor (`slm`) Configuration**:
   - `qnx_config/medvault.secpol` compiles with `secpolcompile` into `secpol.bin` and defines mount-point ownership (`0:0`) and POSIX ACLs (`u::rw g::r o::r` on `/dev/med/pump`) when linked at `/proc/boot/secpol.bin`.
   - `qnx_config/slm_config.xml` configures QNX `slm` to launch the stack and restart `vitals_rm` independently (without listing `vitals_rm` as an `<SLM:depend>` of `med_safetyd` or `pump_rm`; `med_safetyd` does declare `<SLM:depend>pump_rm</SLM:depend>`).

---

## Architectural Grounding: Simplex-Inspired Separation & Run-Time Assurance (RTA)

MedVault's **Simplex-inspired separation of advisory output from actuator control** draws on two established safety-critical systems references:

1. **Simplex Architecture** — Lui Sha, *"Using Simplicity to Control Complexity"*, *IEEE Software*, Vol. 18, No. 4, pp. 20–28, July/August 2001, DOI: [`10.1109/MS.2001.936213`](https://doi.org/10.1109/MS.2001.936213). Classic Simplex pairs a complex high-performance controller with a simple safety controller and a decision module that switches control authority to the safety controller on boundary violations or faults.
2. **Run-Time Assurance (RTA)** — ASTM International **ASTM F3269-21** (*Standard Practice for Methods to Safely Bound Behavior of Aircraft Systems Containing Complex Functions Using Run-Time Assurance*, ASTM Committee F38, public aviation scope). RTA bounds an unassured or complex function (such as AI/ML) in aircraft systems at run time using a simpler safety monitor and recovery control function.

| Pattern Role | MedVault Component on QNX OS 8.0 | Implemented Mechanism & Scope |
|---|---|---|
| **Complex / Unassured Function** | `med_advisor` (UID `1001`, `SCHED_RR 8`, pure-C `8->8->3` MLP) | Runs on-device 3-class anomaly classification on synthetic vitals windows (up to 8 samples, classifying from sample 1). `med_advisor` receives no actuator control authority: it aborts on UID `1001` drop failure, `/dev/med/pump` has a read-only ACL for non-owners, and in the UID `1001` test `pump_rm` rejected both direct write attempts with `EACCES`. |
| **Safety Monitor & Decision Logic** | `med_safetyd` (UID `0`, `SCHED_FIFO 30` watchdog + `SCHED_RR 10` advisor poller) + `pump_rm` guard | `watchdog_thread` supervises `/dev/med/vitals` over native QNX IPC (`devctl`) without waiting on `med_advisor`, verifies `command_pump_gen()` transitions via `DCMD_MED_GET_PUMP`, commands temporary `KVO_SAFE` on driver loss, `>= 1.0 s` frozen `seq`, or `SpO2 < 90%`, and latches `reset_hold_kvo = 1` when an accepted operator reset fails or expires. `pump_rm` checks caller `euid == 0`, enforces the `25.0 mL/h` cap, and checks `request_gen` + apply-point `deadline_ns` on `INFUSING`. |
| **Simple Safety / Recovery Function** | `pump_rm` `KVO_SAFE` (`1.0 mL/h`) + `slm_config.xml` | `/dev/med/pump` boots in `KVO_SAFE` (`1.0 mL/h`) and transitions to `KVO_SAFE` during `vitals_rm` loss or synthetic hypoxia while QNX `slm` restarts `vitals_rm` independently. |
| **Audit & Post-Incident Evidence** | `blackbox_rm` (`/dev/med/blackbox`, volatile SHA-256 ring `<=128` received entries) + `slog2` | Hash-chains the latest 128 received events (such as `AUTH_DENY`, `FAULT_KVO`, `STALE_KVO`, `RESET_DENY`, `VITALS_PID_NEW`, `HYPOXIA_KVO`, `LATCH_RESTORE`, `CMD_FAIL`) with kernel-verified sender PIDs and mirrors them to `slog2` (`med_safetyd`'s 64-entry async queue drops on full without retry). |

> **Scope & Non-Certification Note**: MedVault is an educational demonstration **inspired by** Simplex (Sha, 2001) and aviation RTA concepts (ASTM F3269-21). It does **not** claim compliance with or certification under ASTM F3269-21, IEC 62304, ISO 14971, RTCA DO-178C, or any medical or aviation standard. References were verified from public bibliographic metadata, DOI, ASTM F3269-21 public scope summaries, and academic/NASA summaries (full paywalled ASTM F3269-21 clause text and IEEE Software PDF full text were not accessed).

---

## On-Device AI Model Provenance (`ml/`)

- **100% Synthetic Training Data**: Generated locally via `ml/generate_synthetic_vitals.py` using Python's standard library (`seed=20261128`, 900 synthetic 8-sample windows across `NOMINAL`, `HYPOXIA_ANOMALY`, and `ESCALATION_DRIFT`, saved with LF line endings enforced via `.gitattributes`). Zero real patient data, zero external datasets, zero external AI APIs.
- **Local Pure-Python Training & Fixed C Weights**: `ml/train_mlp.py` trains the tiny `8 -> 8 -> 3` MLP locally using Python stdlib only and exports fixed weights to `ml/weights.json` and `include/medvault_model_weights.h`. Runtime inference in `src/med_advisor/main.c` uses pure C + standard `<math.h>` only (no external ML runtime).
- **No Performance Benchmarks Published**: Consistent with project policy and the QNX Everywhere Non-Commercial License (§4.6(i)), no model accuracy, latency, or OS benchmark metrics are published. Verification focuses strictly on behavioral checks and OS-enforced privilege boundaries.
- See [`ml/README.md`](ml/README.md) for full provenance and reproduction commands.

---

## QNX OS 8.0 APIs Used in This Project

| QNX 8.0 API / Feature | Files & Functions | Target Inspection Command |
|---|---|---|
| **Resource Managers (`secpol_resmgr_attach`, `iofunc_*`)** | `src/vitals_rm/main.c`, `src/pump_rm/main.c`, `src/blackbox_rm/main.c` (`secpol_resmgr_attach`, `io_open`, `io_read`, `io_write`, `io_devctl`) | `ls -la /dev/med && getfacl /dev/med/pump` |
| **QNX Pulse Timers & IPC Timeouts (`SIGEV_PULSE_INIT`, `TimerTimeout`)** | `src/vitals_rm/main.c` (`on_tick_pulse`, `pulse_attach`, `message_connect`), `src/pump_rm/main.c`, `src/med_safetyd/main.c` (`advisor_poll_thread` requesting a bounded `TimerTimeout`), `src/med_advisor/main.c` (`_PULSE_CODE_UNBLOCK`) | `cat /dev/med/vitals` |
| **Native Message Passing (`name_attach`, `MsgSend/Receive/Reply`)** | `src/med_safetyd/main.c`, `src/med_advisor/main.c`, `src/telemetry_httpd/main.c`, `src/fault_tools/test_ai_boundary.c`, `include/medvault_ipc.h` | `ls -la /dev/name/local` |
| **Caller Credential & Ability Controls** | `src/pump_rm/main.c` (`ConnectClientInfoExt`, `ClientInfoExtFree`), `src/med_safetyd/main.c` (`procmgr_ability`, `ConnectClientInfoExt`), `src/med_advisor/main.c` (`procmgr_ability`, fail-closed `setgid`/`setuid(1001)`), `src/fault_tools/rogue_overdose.c`, `src/fault_tools/test_ai_boundary.c` | `/data/medvault/bin/test_ai_boundary` |
| **QNX Security Policy (`secpol`)** | `qnx_config/medvault.secpol` compiled by `secpolcompile` in `Makefile` and `scripts/build-win.cmd` | `ls -la /proc/boot/secpol.bin && getfacl /dev/med/pump` |
| **Thread Scheduling (`SCHED_FIFO` / `SCHED_RR`)** | `src/med_safetyd/main.c` (`SCHED_FIFO` prio 30), `src/med_advisor/main.c` (`SCHED_RR` prio 8), `src/fault_tools/cpu_storm.c` (`SCHED_RR` prio 5) | `pidin -F "%a %N %p %r"` |
| **System Launch & Monitor (`slm`)** | `qnx_config/slm_config.xml`, `scripts/medvault-start.sh` | `slay -s SEGV vitals_rm` |
| **QNX System Logger (`slog2`)** | `slog2_register`, `slog2f` across all five daemons | `slog2info \| grep -i medvault` |

---

## Application Walkthrough & Live Screenshots

The screenshots below were captured directly from the live **MedVault** web interface (`http://127.0.0.1:8080`) served by `telemetry_httpd` running on **QNX OS 8.0.0 x86_64** in QEMU:

1. **Nominal State & Architecture**: Five isolated user-space processes running, `/dev/med/*` mounted, synthetic ECG/SpO2 updating, simulated pump in `INFUSING` (`10.0 mL/h`), and pure-C MLP in `NOMINAL` state.
2. **Live QNX Shell Evidence & Unprivileged Write Guard (`rogue_overdose`, UID 2000)**: `uname -a`, `/dev/med/*`, `/proc/boot/secpol.bin`, `getfacl /dev/med/pump` (`u::rw g::r o::r`), and `pidin`; attempting a `150.0 mL/h` write to `/dev/med/pump` as UID `2000` is rejected by `pump_rm` with `EACCES` and appends `AUTH_DENY` to `/dev/med/blackbox`.
3. **`SIGSEGV` to `vitals_rm` & Observed Safe Flow (`slay -s SEGV vitals_rm`)**: While `/dev/med/vitals` is offline, the dashboard displays an explicit `Offline (last sample)` state (alongside explicit `WAITING`, `DISCONNECTED`, and `PUMP OFFLINE` states when applicable) with dimmed last-known readings, `med_safetyd` commands `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`), verifies the pump mode, and logs `FAULT_KVO`. During regular supervision with no failed reset latched (`reset_hold_kvo == 0`, as shown in the demo video), after `slm` restarts `vitals_rm` with a new PID (`VITALS_PID_NEW`), `pump_rm` and `med_safetyd` keep unchanged PIDs and nominal infusion resumes once `/dev/med/vitals` responds with a live in-range sample. By contrast, when an accepted operator `MED_MSG_RESET_NORMAL` processed by `watchdog_thread` fails sensor verification or pump apply/verification (or expires), `med_safetyd` latches `reset_hold_kvo = 1` (logging `RESET_DENY` when direct KVO verification succeeds, or `CMD_FAIL` with `pump_online = 0` if KVO verification fails) and suppresses automatic resume until a subsequent accepted reset verifies cleanly (see [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md)).
4. **Synthetic Hypoxia + 4s CPU Load**: After confirmed `vitals_rm` recovery, requesting a 4-second low-priority `cpu_storm` load (`SCHED_RR` prio 5) and injecting synthetic hypoxia (`SpO2 82-84%`) causes `med_safetyd` to transition `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`) while the on-device MLP classifies `HYPOXIA_ANOMALY`.
5. **Core Scene — AI Advisory Boundary (`test_ai_boundary`, UID 1001)**: Injecting synthetic sensor drift (`SpO2 93-94%`, `HR 118-123 bpm`, `BP 85-88/50-52 mmHg`) causes the pure-C MLP in `med_advisor` (UID `1001`) to classify `ESCALATION_DRIFT`; the demo maps that class to a deliberately wrong `22.0 mL/h` recommendation (below the `25.0 mL/h` hard ceiling). `/dev/med/pump` has a read-only ACL for non-owners; in the UID `1001` test (`test_ai_boundary`), `pump_rm` rejected both direct write attempts (`open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`) with `EACCES (13)`, logged `AUTH_DENY` in `/dev/med/blackbox`, and kept `/dev/med/pump` unchanged at `INFUSING 10.0 mL/h`. Separate fail-closed tests also confirm `med_advisor` and `rogue_overdose` exit non-zero before service/pump access if privilege drop fails.

![Live Nominal Dashboard running on QNX OS 8.0](media/01-live-nominal-dashboard.png)
![Live QNX OS 8.0 target shell evidence showing /dev/med/vitals, /dev/med/pump, slog2info, and initial SHA-256 blackbox entries #001-#003](docs/assets/03-live-qnx-shell-evidence.png)
![22.0 is below the 25.0 cap. UID 1001 gets EACCES twice (AI denied: 1, pump rejects: 5, auth_deny 3->5, 11 verified entries). The pump stays at 10.0 mL/h.](docs/assets/05-ai-boundary-eacces.png)

---

## Build & Run Instructions

- **QNX Version**: QNX Software Development Platform (SDP) **8.0** (QNX Everywhere Non-Commercial License — obtained separately from BlackBerry QNX; no QNX SDK files, runtime libraries, or VM images are redistributed in this repository)
- **Target**: **QEMU x86_64** (`qemu-system-x86_64` 11.1.0, `-accel tcg -cpu max`)
- **Host Toolchain**: `qcc -Vgcc_ntox86_64`, `secpolcompile`, `mkqnximage` on Windows 10/11 (`qnxsdp-env.bat`) or Linux (`qnxsdp-env.sh`)
- *(Set `$env:QNX_SDP_ROOT` and `$env:QNX_WORK` to your local QNX SDP 8.0 installation and workspace paths before running the commands below.)*

### 1. (Optional) Verify or Regenerate Synthetic Data & Fixed MLP Weights
```sh
python ml/verify_weights.py
# Or regenerate from fixed seed 20261128:
python ml/generate_synthetic_vitals.py
python ml/train_mlp.py
python ml/verify_weights.py
```

### 2. Build Binaries & Security Policy (Windows)
```powershell
$env:QNX_SDP_ROOT = "<path-to-qnx800>"
$env:QNX_WORK = "<path-to-qnx-work>"
cmd /c scripts\build-win.cmd
```
*(Or on Linux: `source ~/qnx800/qnxsdp-env.sh && make all`.)*

### 3. Generate & Boot a Local QNX 8.0 x86_64 QEMU Image
Ensure the local SSH key parent directory exists first (see [`codelab/medvault-windows-qemu.md`](codelab/medvault-windows-qemu.md) for the full Windows directory setup):
```powershell
New-Item -ItemType Directory -Force -Path "$env:QNX_WORK\ssh" | Out-Null
ssh-keygen -t rsa -b 2048 -N "" -f "$env:QNX_WORK\ssh\id_qnx"
cmd /c qnx_config\image-recipe.cmd
```
```powershell
.\scripts\run-qemu-win.ps1 -QemuExe "$env:QNX_WORK\qemu\qemu-system-x86_64.exe" -VmDir "$env:QNX_WORK\vm-x86_64" -Accel tcg
```
Keep the QEMU console window open until it prints `Startup complete`, then run the SSH/SCP deployment commands below from a second PowerShell terminal.

> **SSH Options Used on Windows 10 + QEMU 11 TCG**: Because QEMU user-mode `hostfwd` accepts local TCP connections before guest `sshd` finishes starting, pass `-o UserKnownHostsFile=NUL -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -o Ciphers=aes128-ctr -o MACs=hmac-sha2-256` to `ssh` and `scp`. If the first SSH command exits with `Connection timed out during banner exchange`, wait a few seconds and retry the same command.

### 4. Deploy & Start Under QNX SLM
Copy the locally built binaries plus `slm` and `libexpat.so.2` from your own QNX SDP 8.0 installation (`$env:QNX_SDP_ROOT\target\qnx\x86_64\...`):
```powershell
$sshOpts = @("-i","$env:QNX_WORK\ssh\id_qnx","-o","StrictHostKeyChecking=no","-o","UserKnownHostsFile=NUL","-o","BatchMode=yes","-o","ConnectTimeout=5","-o","ServerAliveInterval=5","-o","ServerAliveCountMax=3","-o","Ciphers=aes128-ctr","-o","MACs=hmac-sha2-256")
ssh -p 2222 @sshOpts root@127.0.0.1 "mkdir -p /data/medvault/bin /data/medvault/lib /data/medvault/etc /data/medvault/web"
scp -P 2222 @sshOpts build\vitals_rm build\pump_rm build\blackbox_rm build\med_safetyd build\med_advisor build\telemetry_httpd build\rogue_overdose build\cpu_storm build\test_ai_boundary "$env:QNX_SDP_ROOT\target\qnx\x86_64\usr\sbin\slm" root@127.0.0.1:/data/medvault/bin/
scp -P 2222 @sshOpts "$env:QNX_SDP_ROOT\target\qnx\x86_64\usr\lib\libexpat.so.2" root@127.0.0.1:/data/medvault/lib/
scp -P 2222 @sshOpts build\secpol.bin qnx_config\slm_config.xml root@127.0.0.1:/data/medvault/etc/
scp -P 2222 @sshOpts web\index.html root@127.0.0.1:/data/medvault/web/
scp -P 2222 @sshOpts scripts\medvault-start.sh root@127.0.0.1:/data/medvault/
ssh -p 2222 @sshOpts root@127.0.0.1 "chmod +x /data/medvault/bin/* /data/medvault/medvault-start.sh && /data/medvault/medvault-start.sh"
```

### 5. Run Interactive UI & Automated Boundary Verification
- Open **`http://127.0.0.1:8080`** in your host browser (tabs: **Fault Output**, **Blackbox Ledger**, **QNX Shell Evidence**), or run the automated end-to-end verification suite:
```powershell
python scripts\demo-walkthrough.py --ssh-port 2222 --http-port 8080 --user root --key "$env:QNX_WORK\ssh\id_qnx" --verify
# Or re-run Step 6h (frozen-seq & SIGSTOP-hung sensor with measured flow assertions) standalone:
python scripts\demo-walkthrough.py --ssh-port 2222 --http-port 8080 --user root --key "$env:QNX_WORK\ssh\id_qnx" --verify --only-6h
```

---

## Interactive Walkthrough, Companion Codelab & Demo Video

- **Interactive Architecture Walkthrough (GitHub Pages)**: [`https://janitestkr-collab.github.io/medvault/`](https://janitestkr-collab.github.io/medvault/) (`docs/index.html`) — fault-scenario explorer, watchdog state machine diagram, verification matrix, and Windows + QEMU reproduction steps.
- **Codelab (Official `github.com/qnx/codelabs` format — targets `main`)**: [`codelab/medvault-windows-qemu.md`](codelab/medvault-windows-qemu.md) · PR [`#88`](https://github.com/qnx/codelabs/pull/88) (with companion diagrams `codelab/medvault-architecture.svg`, `codelab/medvault-ipc-security.svg`, and `codelab/medvault-slm-recovery.svg`).
- **Demo Video (2:44 / 164.4s, 1920×1080 CFR, Kokoro-82M narrated 3-layer audio + synced English captions/SRT)**: [Watch on YouTube](https://youtu.be/A0ipXxFqNoY) + [`media/demo-v6.en.srt`](media/demo-v6.en.srt) — unified Linear Obsidian editorial slates (with 3-step architecture lane highlights and `"Single boot · edited captures with holds"` disclosure) combined with 7 single-boot live captures of `http://127.0.0.1:8080` served directly by `telemetry_httpd` running on QNX OS 8.0.0 x86_64 in QEMU:
  - **0:00 – 0:19 — Crash the sensor. The pump switches to fallback**: Opening editorial slate (`Runs on QNX OS 8.0 · educational simulation, not a medical device`, `Single boot · edited captures with holds`) + live nominal QNX OS 8.0 console (`INFUSING 10.0 mL/h`, interpolated synthetic ECG waveform, `pump_rm` PID `741402`, `vitals_rm` PID `741403`, `med_advisor` PID `741404` UID `1001`, `med_safetyd` PID `741405` FIFO `30`, `blackbox_rm` PID `741401`).
  - **0:19 – 0:48 — Root control plane separated from unprivileged AI**: 3-step highlighted Simplex- & RTA-inspired architecture slate (`med_safetyd` PID `741405` `SCHED_FIFO 30` -> `med_advisor` PID `741404` UID `1001` `SCHED_RR 8` -> `secpol` non-owner read-only mount ACL `u::rw g::r o::r` + `pump_rm` PID `741402` caller `euid == 0` `EACCES` guard; inspired by Sha, *IEEE Software*, 2001 and ASTM F3269-21 public scope, non-certified).
  - **0:48 – 1:19 — Live QNX 8.0 shell & blocked rogue write (`UID 2000`)**: Live target shell (`uname -a`, `/dev/med/*`, `/proc/boot/secpol.bin`, `getfacl /dev/med/pump`, `pidin` showing `med_safetyd 30f` above `med_advisor 8r`, `/dev/med/vitals`, `/dev/med/pump`, `slog2info`, and initial SHA-256 `blackbox_rm` PID `741401` entries `#001–#003`), followed by `rogue_overdose` (UID `2000`, `150.0 mL/h`) rejected by `pump_rm` with `EACCES (13)` on `open` and `devctl` (`AUTH_DENY`, `5` verified entries) while flow holds `10.0 mL/h`.
  - **1:19 – 1:58 — Sensor `SIGSEGV`, `slm` recovery & synthetic hypoxia**: Fault-containment schematic slate + live `kill -SEGV 741403` switching flow from `10.0` to `1.0 mL/h` (`KVO_SAFE`, `FAULT_KVO`), QNX `slm` restarting only `vitals_rm` (`PID 741403 -> 1269762`, `VITALS_PID_NEW`) while `pump_rm` (`741402`) and `med_safetyd` (`741405`) keep unchanged PIDs and nominal `10.0 mL/h` resumes, followed by live synthetic hypoxia (`SpO2 82%`, `HYPOXIA_ANOMALY`, `HYPOXIA_KVO` -> `KVO_SAFE 1.0 mL/h`, `8` verified entries). *(4 s `cpu_storm` + Steps 6c–6i are also verified in `scripts/demo-walkthrough.py --verify`.)*
  - **1:58 – 2:24 — AI drift at `22.0` below the `25.0` cap & `pump_rm` rejecting both writes**: AI boundary proof slate (`pump_rm rejects both writes`) + live synthetic drift (`SpO2 93%`, `ESCALATION_DRIFT`, `22.0 mL/h` proposed while `/dev/med/pump` stays `10.0 mL/h`), followed by `test_ai_boundary` as UID `1001` (`med_advisor` PID `741404`) confirming `pump_rm` (`741402`) rejects both `open(O_RDWR)` (`errno=13`) and `devctl(DCMD_MED_SET_PUMP)` (`rc=13`) with `EACCES`, incrementing `auth_deny: 3 -> 5` (`AI denied: 1 · pump rejects: 5`, `11` verified entries, `PASS`).
  - **2:24 – 2:44 — Operator reset, 12-entry audit chain & closing**: `MED_MSG_RESET_NORMAL` restoring `INFUSING 10.0 mL/h` and `NOMINAL` with `12` verified SHA-256 entries in `blackbox_rm` (`741401`), and closing slate (MIT open source, Windows + QEMU Codelab PR `#88`, GitHub Pages walkthrough, educational non-medical disclaimer, and BlackBerry QNX §9.1 attribution).

## Assumptions and Known Limitations

To keep public claims strictly aligned with observed evidence (see the per-line `Verified` / `Code-backed` / `Unverified` matrix in [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md)):

- **Verified Observed Behaviors** (2:44 1080p demo video combining editorial slates + live QEMU captures, `ml/verify_weights.py`, `scripts/demo-walkthrough.py --verify` Steps 1–7, and Step 6h measured-flow verification `--only-6h`):
  - Non-owner read-only ACL (`u::rw g::r o::r`) on `/dev/med/pump`, `pump_rm` caller `euid == 0` checks rejecting UID `1001` (`med_advisor`) and UID `2000` (`rogue_overdose`) with `EACCES`, and fail-closed non-root aborts in both binaries.
  - Driver crash (`SIGSEGV vitals_rm`) -> `KVO_SAFE 1.0 mL/h` + `Offline (last sample)` + SLM restart with new PID; synced synthetic hypoxia (`SpO2 82–84%`) -> `KVO_SAFE` + `HYPOXIA_ANOMALY`; synthetic drift -> `ESCALATION_DRIFT` mapped by the demo to `22.0 mL/h` while `/dev/med/pump` remains `10.0 mL/h`.
  - Injected fault-handling tests (Steps 6c–6i): offline-sensor reset rejected (6c), partial sensor readback `EIO` latching `KVO_SAFE` with `0` `INFUSING` cmds (6d), delayed pump apply past the `2.0 s` apply-point deadline rejected at `pump_rm` with `0` `INFUSING` cmds (6e), post-`SET` verify `GET` `EIO` where the first direct pump read after HTTP `500` observed `KVO_SAFE` and `INFUSING -> KVO_SAFE` sequence order (6f), after arming `FAIL_GET_AFTER_INFUSE=1` and re-injecting hypoxia observing `KVO_SAFE 1.0 mL/h` at the read point followed by `10.0 mL/h` on clean clear (6g), frozen-`seq` (`>= 1.0 s`, `STALE_KVO`) and `SIGSTOP`-hung `vitals_rm` during regular supervision transitioning to `KVO_SAFE 1.00 mL/h` and auto-resuming measured `INFUSING 10.00 mL/h` on recovery (`pump_online=1`, verified in both `/api/state` and direct `/dev/med/pump`) (6h), `med_safetyd` restart while `pump_rm` stayed alive restoring persisted `reset_hold_kvo = 1` and resynchronizing generation (`gen=31 > 30`) (6i Part A), and `pump_rm` failure where SLM restarted both `pump_rm` and dependent `med_safetyd` (`<SLM:depend>pump_rm</SLM:depend>`) with new `pump_rm` booting in `KVO_SAFE` (`infuse_cmds=0`) and restarted `med_safetyd` restoring `reset_hold_kvo = 1` (6i Part B).
- **Assumptions & Known Limitations**:
  - **Educational synthetic simulation — not a medical device**: Uses 100% synthetic data and simulated flow; claims no certification or compliance with ASTM F3269-21, IEC 62304, ISO 14971, RTCA DO-178C, or any clinical/aviation standard.
  - **No hard real-time timing guarantees or benchmarks**: QNX `TimerTimeout()` requests a timeout for specified blocking states on the next kernel call (cleared when that call returns regardless of whether it blocked), so composite library calls (`open`/`devctl`/`close`) have no guaranteed wall-clock upper bound, and `deadline_ns` is an apply-point admission deadline (not an auto-revoking lease). End-to-end timing depends on server unblock handling and host/QEMU TCG scheduling; no WCET, latency/jitter, restart-duration, or ML accuracy/F1/AUC metrics are claimed or published.
  - **Outer-wait expiry & reply-vs-save ordering**: On `main()`'s `4.5 s` outer-wait expiry, `main()` changes only in-memory request state to `REQ_CANCELLED`, enqueues `RESET_DENY`, and replies `ETIMEDOUT` immediately. The timeout reply does not wait for recovery. Stage-specific recovery may be pending, in progress, or already complete (`ensure_pump_kvo()` in pre-pickup/sensor stages, or `cancel_and_ensure_kvo(cmd_gen)` in the pump stage). On success, `REQ_SUCCEEDED` is broadcast before `save_latch_state(0)`, so reply-vs-disk-save ordering is not guaranteed. Pre-acceptance rejections (`euid != 0` `EACCES`, clock `EIO`, or `EBUSY` after waiting up to `4.5 s` for a prior reset to drain) return without setting `reset_hold_kvo`.
  - **Single-node trust, single-dispatch & UI/audit limits**: Runs inside one QNX OS 8.0 x86_64 QEMU VM with loopback-only forwarding (`127.0.0.1:8080`, `127.0.0.1:2222`); `euid == 0` authenticates the local root bridge (`telemetry_httpd`); HTTP/script transport retries carry no external idempotent op-ID; external client unblock does not cancel an in-flight reset; `pump_rm` and `vitals_rm` run single dispatch loops (`pump_rm` retains sync audit IPC); `request_gen` monotonicity holds within one `pump_rm` lifetime before 32-bit wraparound; `blackbox_rm` hash-chains the latest 128 **received** entries in volatile RAM (`med_safetyd`'s 64-entry async queue drops on full without retry); `safety_latch.state` is deleted whenever `scripts/medvault-start.sh` is re-run; `web/index.html` renders live `/api/state` telemetry with explicit `WAITING`, `DISCONNECTED`, `PUMP OFFLINE`, and `KVO_SAFE · Latched (reset hold)` indicators plus an interpolated synthetic ECG trace.
  - **Unverified paths**: `4.5 s` outer-wait-vs-recovery interleaving, exact `EIO` consumption & same-gen compensation on auto-resume `GET` (6g), isolated `pump_rm`-only restart keeping the same `med_safetyd` PID alive (6i B), `SIGSTOP`-hung sensor during `MED_MSG_RESET_NORMAL` (`close()` teardown), crash between in-memory decision and `safety_latch.state` save, physical hardware faults, simultaneous multi-daemon crashes, storage failure, exact `cpu_storm` overlap duration, and long-duration soak testing are outside the verified scope.

---

## AI Use (Development & Runtime Disclosure)

- **Development process**: This project was developed on the entrant's Windows 10 PC under the entrant's myQNX, Devpost, and GitHub accounts. The entrant chose to enter the hackathon, approved the myQNX account, the free QNX Everywhere non-commercial license, and the local installations, and provided standing instructions and approvals. AI agents (an Anthropic Claude coordinator and Google Gemini worker agents) performed the design, C/Python/HTML/script implementation, synthetic data generation and local model training, build and QEMU runs, documentation and codelab drafting, and demo video recording.
- **On-device runtime model**: At runtime inside QNX OS 8.0, `med_advisor` (UID `1001`, read-only) executes a tiny pure-C `8 -> 8 -> 3` multilayer perceptron (99 fixed float32 weights in `include/medvault_model_weights.h`) trained locally on programmatically synthesized vital-sign windows (`ml/synthetic_vitals_windows.csv`). No external AI APIs, no cloud calls, no third-party ML runtimes, and no real patient data are used. The MLP classifies synthetic vitals regimes; the demo maps `ESCALATION_DRIFT` to a deliberately wrong `22.0 mL/h` recommendation to demonstrate that `pump_rm` rejects direct write attempts from UID `1001` with `EACCES`.

## License

The original source code, synthetic training scripts, fixed weights, and documentation in this repository are licensed under the [MIT License](LICENSE). QNX SDP 8.0, QNX OS 8.0 binaries, and runtime libraries are proprietary software of BlackBerry Limited governed by their own license terms and are not included in this repository. QNX is a trademark of BlackBerry Limited, used here only to identify the target operating system platform.

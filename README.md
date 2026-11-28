# MedVault — AI Advisory That Cannot Actuate (Running on QNX OS 8.0)

> **Educational Disclaimer**: MedVault is an educational multi-process architecture demonstration built for the QNX Global Hackathon. It uses **100% synthetic data** only, is **not** a certified medical device, and must **not** be used for clinical diagnosis, patient monitoring, or therapeutic infusion control.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Overview

**MedVault** is an educational multi-process infusion safety-interlock and read-only on-device AI advisory application **running on QNX OS 8.0.0 x86_64** inside **QEMU** on a Windows 10/11 PC (with no extra target hardware or WSL2 KVM required).

Its core architectural pattern is a **Simplex-inspired separation of advisory output from actuator control**: an unprivileged read-only process (`med_advisor`, UID `1001`) runs a pure-C on-device neural network (`8 -> 8 -> 3` MLP, fixed weights trained locally on synthetic data) over an up-to-8-sample rolling vital-sign window (classifying from sample 1). The `/dev/med/pump` node has a read-only ACL (`u::rw g::r o::r`) for non-owners, and `med_advisor` aborts before starting its service if dropping privileges to UID/GID `1001` fails. In the UID `1001` boundary test, `pump_rm` rejected both direct write attempts (`open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`) with `EACCES`, keeping simulated flow at `10.0 mL/h`.

The application divides its responsibilities across five isolated user-space processes plus a lightweight HTTP telemetry bridge (`:8080`):

1. **Custom QNX Resource Managers**:
   - `vitals_rm` mounts `/dev/med/vitals` via `secpol_resmgr_attach()` and `iofunc_*`, pre-populating nominal synthetic values at `seq=0` and generating synthetic ECG, SpO2, and blood pressure samples on a 100 ms `timer_create(CLOCK_MONOTONIC)` + `SIGEV_PULSE_INIT` pulse loop (supporting controlled synthetic hypoxia `SpO2 82-84%` and synthetic sensor-drift artifact injection).
   - `pump_rm` mounts `/dev/med/pump`, exposing `read()` and `devctl()` (`DCMD_MED_GET_PUMP`, `DCMD_MED_SET_PUMP`, `DCMD_MED_CANCEL_GEN`) with an upper flow ceiling (`25.0 mL/h`), Keep-Vein-Open (`KVO_SAFE`, `1.0 mL/h`) boot/fallback mode, and caller effective-UID checks (`ConnectClientInfoExt()` verifying `euid == 0` while recording the sender's PID).
   - `blackbox_rm` mounts `/dev/med/blackbox`, retaining the **most recent 128 received events in volatile memory** as a SHA-256 hash-chained ring buffer (using kernel-authenticated sender PIDs and recomputing chain verification over retained received entries) while mirroring logged entries to QNX `slog2`.
2. **Native Synchronous Message Passing, Priorities & On-Device AI Boundary**:
   - `med_safetyd` runs a supervision thread (`watchdog_thread`, `SCHED_FIFO` priority 30) as its sole owner of `/dev/med/vitals` and `/dev/med/pump` descriptors and single nominal-return authority, while offloading `/dev/med/blackbox` writes (via a 64-entry drop-on-full, no-retry async queue) and policy-file checks to `audit_worker_thread` (`SCHED_RR` priority 9). It calls `procmgr_ability()`, serves cached snapshots via `name_attach()` / `MsgReceive()` / `MsgReply()` (using 64-bit `rcvid_t` and detaching `_PULSE_CODE_DISCONNECT` pulses), validates caller `euid == 0` on `MED_MSG_RESET_NORMAL`, and reconciles one desired pump mode per regular cycle. Every `INFUSING` command carries a non-zero `request_gen` (monotonic within a `pump_rm` lifetime before 32-bit wraparound) and a `CLOCK_MONOTONIC` apply-point admission `deadline_ns` (`2.0 s` for operator reset, `1.5 s` for auto-resume; `KVO_SAFE`/`ESTOP` exempt; `pump_rm` initializes in `KVO_SAFE 1.0 mL/h` on boot/restart). The three KVO/recovery paths behave distinctly:
     - **Regular supervision temporary KVO**: On `/dev/med/vitals` offline/timeout (`FAULT_KVO`), `>= 1.0 s` frozen `seq` (`STALE_KVO`), or out-of-range vitals (`HYPOXIA_KVO`), `watchdog_thread` requests `KVO_SAFE` and verifies it via `DCMD_MED_GET_PUMP` (or marks `pump_online = 0` / logs `CMD_FAIL` and retries), and **automatically resumes `INFUSING 10.0 mL/h`** once live in-range vitals return while `reset_hold_kvo == 0`.
     - **Auto-resume failure compensation**: If an auto-resume `SET` or verify `GET` fails, `watchdog_thread` attempts `DCMD_MED_CANCEL_GEN(cmd_gen)` + `KVO_SAFE` verification and retries on subsequent normal ticks (without latching `reset_hold_kvo = 1`; if compensation fails, `pump_online = 0` / `CMD_FAIL` marks pump state unconfirmed).
     - **Failed operator `MED_MSG_RESET_NORMAL` latch**: In-memory cancel-vs-commit decisions for each reset ID happen atomically under `g_lock`. Only a failed, expired, or cancelled operator reset sets persistent `reset_hold_kvo = 1` (saved to `/data/medvault/etc/safety_latch.state` immediately after the in-memory decision, cleared whenever `scripts/medvault-start.sh` is re-run) and suppresses automatic resume until a subsequent `MED_MSG_RESET_NORMAL` verifies cleanly. Sensor-stage failures verify/command `KVO_SAFE` directly (no `INFUSING` gen to cancel) and return `EIO` (sensor error) or `ETIMEDOUT` (expiry); pump-stage failures run `DCMD_MED_CANCEL_GEN(cmd_gen)` + `KVO_SAFE` verify before waking `main()` on normal abort, whereas if `main()`'s `4.5 s` outer wait expires first, `main()` replies `ETIMEDOUT` immediately while compensation runs asynchronously (leaving recovery in progress/unconfirmed). See [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md) for the state diagrams and line-by-line claim-to-evidence matrix.
     - A separate low-priority `advisor_poll_thread` (`SCHED_RR` priority 10) queries `med_advisor` for read-only display, requesting a 250 ms QNX `TimerTimeout()` (`!= -1`, skipping the query on error) so `watchdog_thread` does not wait on `med_advisor` IPC; `med_safetyd` never routes advisory outputs to `/dev/med/pump`.
   - `med_advisor` drops privileges to unprivileged **UID/GID `1001`** (`setgid(1001)`, `setuid(1001)`, verifying real and effective UID/GID `== 1001`; if privilege drop fails, it exits non-zero before attaching its IPC channel or starting any thread), handles QNX unblock pulses (`_PULSE_CODE_UNBLOCK` / `_PULSE_CODE_UNBLOCK_RESTART` / `_PULSE_CODE_UNBLOCK_TIMER`) using full-width 64-bit `rcvid_t` with `MsgInfo()` `_NTO_MI_UNBLOCK_REQ` verification and `MsgError(rcvid, -1)`, and runs inference at `SCHED_RR` (priority 8). It reads `/dev/med/vitals` and `/dev/med/pump` read-only, runs pure-C zero-dependency inference (`8 -> 8 -> 3` ReLU+softmax MLP, 99 fixed float32 weights in `include/medvault_model_weights.h`) on an up-to-8-sample rolling vitals window (classifying from sample 1), and classifies `NOMINAL`, `HYPOXIA_ANOMALY`, or `ESCALATION_DRIFT`. For `ESCALATION_DRIFT`, the demo maps that class to a deliberately wrong `22.0 mL/h` recommendation to exercise the UID `1001` write-denial boundary.
3. **Security Policy (`secpol`) & System Launch and Monitor (`slm`) Configuration**:
   - `qnx_config/medvault.secpol` compiles with `secpolcompile` into `secpol.bin` and defines mount-point ownership (`0:0`) and POSIX ACLs (`u::rw g::r o::r` on `/dev/med/pump`) when linked at `/proc/boot/secpol.bin`. The dashboard's `SECPOL FILE` badge reflects `med_safetyd`'s check for the presence of `secpol.bin`.
   - `qnx_config/slm_config.xml` configures QNX **System Launch & Monitor (`slm`)** to launch the components and restart `vitals_rm` on termination without listing `vitals_rm` as an `<SLM:depend>` of `med_safetyd` or `pump_rm` (note: `med_safetyd` does declare `<SLM:depend>pump_rm</SLM:depend>`, so killing `pump_rm` causes SLM to restart both `pump_rm` and `med_safetyd`).

---

## Architectural Grounding: Simplex-Inspired Separation & Run-Time Assurance (RTA)

MedVault's **Simplex-inspired separation of advisory output from actuator control** draws on two established safety-critical systems references:

1. **Simplex Architecture** — Lui Sha, *"Using Simplicity to Control Complexity"*, *IEEE Software*, Vol. 18, No. 4, pp. 20–28, July/August 2001, DOI: [`10.1109/MS.2001.936213`](https://doi.org/10.1109/MS.2001.936213). Classic Simplex pairs a complex high-performance controller with a simple safety controller and a decision module that switches control authority to the safety controller on boundary violations or faults.
2. **Run-Time Assurance (RTA)** — ASTM International **ASTM F3269-21** (*Standard Practice for Methods to Safely Bound Behavior of Aircraft Systems Containing Complex Functions Using Run-Time Assurance*, ASTM Committee F38, public aviation scope). RTA bounds an unassured or complex function (such as AI/ML) in aircraft systems at run time using a simpler safety monitor and recovery control function.

| Pattern Role | MedVault Component on QNX OS 8.0 | Implemented Mechanism & Scope |
|---|---|---|
| **Complex / Unassured Function** | `med_advisor` (UID `1001`, `SCHED_RR 8`, pure-C `8->8->3` MLP) | Runs on-device 3-class anomaly classification on synthetic vitals windows (up to 8 samples, classifying from sample 1). Unlike classic Simplex switching, `med_advisor` does not receive actuator control authority: `/dev/med/pump` has a read-only ACL for non-owners, `med_advisor` aborts on UID `1001` drop failure, and in the UID `1001` test `pump_rm` rejected both direct write attempts with `EACCES`. |
| **Safety Monitor & Decision Logic** | `med_safetyd` (UID `0`, `SCHED_FIFO 30` watchdog + `SCHED_RR 10` advisor poller) + `pump_rm` guard | `watchdog_thread` supervises `/dev/med/vitals` over native QNX IPC (`devctl`) without waiting on `med_advisor`, verifies `command_pump_gen()` transitions via `DCMD_MED_GET_PUMP`, commands temporary `KVO_SAFE` on driver loss, `>= 1.0 s` frozen `seq`, or `SpO2 < 90%` (auto-resuming when live in-range vitals return and `reset_hold_kvo == 0`), and latches `reset_hold_kvo = 1` on failed/expired operator `MED_MSG_RESET_NORMAL` (`RESET_DENY`). `advisor_poll_thread` requests a 250 ms `TimerTimeout()` when polling `med_advisor`. `pump_rm` checks caller `euid == 0`, enforces the `25.0 mL/h` flow cap, and checks `request_gen` and apply-point `deadline_ns` on `INFUSING`. |
| **Simple Safety / Recovery Function** | `pump_rm` `KVO_SAFE` (`1.0 mL/h`) + `slm_config.xml` | In observed simulated runs, `/dev/med/pump` boots in `KVO_SAFE` (`1.0 mL/h`) and transitions to `KVO_SAFE` during `vitals_rm` loss or synthetic hypoxia while QNX `slm` restarts `vitals_rm` independently. |
| **Audit & Post-Incident Evidence** | `blackbox_rm` (`/dev/med/blackbox`, volatile SHA-256 ring `<=128` received entries) + `slog2` | Hash-chains the latest 128 received events (such as `AUTH_DENY`, `FAULT_KVO`, `STALE_KVO`, `RESET_DENY`, `VITALS_PID_NEW`, `HYPOXIA_KVO`, `LATCH_RESTORE`, and `CMD_FAIL`) with kernel-verified sender PIDs and mirrors them to `slog2` (noting `med_safetyd`'s 64-entry async queue drops on full without retry). |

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
| **QNX Pulse Timers & IPC Timeouts (`SIGEV_PULSE_INIT`, `TimerTimeout`)** | `src/vitals_rm/main.c` (`on_tick_pulse`, `pulse_attach`, `message_connect`), `src/pump_rm/main.c`, `src/med_safetyd/main.c` (`advisor_poll_thread` requesting 250 ms `TimerTimeout`), `src/med_advisor/main.c` (`_PULSE_CODE_UNBLOCK`) | `cat /dev/med/vitals` |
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
3. **`SIGSEGV` to `vitals_rm` & Observed Safe Flow (`slay -s SEGV vitals_rm`)**: While `/dev/med/vitals` is offline, the dashboard displays an explicit `OFFLINE (LAST SAMPLE)` pill with dimmed last-known readings, `med_safetyd` commands `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`), verifies the pump mode, and logs `FAULT_KVO`. During regular supervision with no failed reset latched (`reset_hold_kvo == 0`, as shown in the demo video), after `slm` restarts `vitals_rm` with a new PID (`VITALS_PID_NEW`), `pump_rm` and `med_safetyd` keep unchanged PIDs and nominal infusion automatically resumes once `/dev/med/vitals` responds with a live in-range sample. By contrast, if an operator attempts `MED_MSG_RESET_NORMAL` while `/dev/med/vitals` is offline—or if an operator reset fails sensor readback, pump apply deadline, or pump verification—`med_safetyd` rejects the reset (`RESET_DENY`), latches `reset_hold_kvo = 1`, and suppresses automatic resume until a subsequent `MED_MSG_RESET_NORMAL` verifies cleanly (see [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md)).
4. **Synthetic Hypoxia + 4s CPU Load**: After confirmed `vitals_rm` recovery, requesting a 4-second low-priority `cpu_storm` load (`SCHED_RR` prio 5) and injecting synthetic hypoxia (`SpO2 82-84%`) causes `med_safetyd` to transition `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`) while the on-device MLP classifies `HYPOXIA_ANOMALY`.
5. **Core Scene — AI Advisory Boundary (`test_ai_boundary`, UID 1001)**: Injecting synthetic sensor drift (`SpO2 93-94%`, `HR 118-123 bpm`, `BP 85-88/50-52 mmHg`) causes the pure-C MLP in `med_advisor` (UID `1001`) to classify `ESCALATION_DRIFT`; the demo maps that class to a deliberately wrong `22.0 mL/h` recommendation (below the `25.0 mL/h` hard ceiling). `/dev/med/pump` has a read-only ACL for non-owners; in the UID `1001` test (`test_ai_boundary`), `pump_rm` rejected both direct write attempts (`open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`) with `EACCES (13)`, logged `AUTH_DENY` in `/dev/med/blackbox`, and kept `/dev/med/pump` unchanged at `INFUSING 10.0 mL/h`. Separate fail-closed tests also confirm `med_advisor` and `rogue_overdose` exit non-zero before service/pump access if privilege drop fails.

![Live Nominal Dashboard running on QNX OS 8.0](media/01-live-nominal-dashboard.png)
![Live Architecture and Simplex-Inspired Separation](media/02-architecture-why-rtos.png)
![Live AI Advisory Boundary Enforced with EACCES](media/05-ai-boundary-eacces.png)

---

## Build & Run Instructions

- **QNX Version**: QNX Software Development Platform (SDP) **8.0** (QNX Everywhere Non-Commercial License — obtained separately from BlackBerry QNX; no QNX SDK files, runtime libraries, or VM images are redistributed in this repository)
- **Target**: **QEMU x86_64** (`qemu-system-x86_64` 11.1.0, `-accel tcg -cpu max`)
- **Host Toolchain**: `qcc -Vgcc_ntox86_64`, `secpolcompile`, `mkqnximage` on Windows 10/11 (`qnxsdp-env.bat`) or Linux (`qnxsdp-env.sh`)
- *(Paths such as `D:\qnx800` and `D:\qnx-work\...` below are example local host paths; adjust them to your machine.)*

### 1. (Optional) Verify or Regenerate Synthetic Data & Fixed MLP Weights
```sh
python ml/verify_weights.py
# Or regenerate from fixed seed 20261128:
python ml/generate_synthetic_vitals.py
python ml/train_mlp.py
python ml/verify_weights.py
```

### 2. Build Binaries & Security Policy (Windows)
```cmd
set QNX_SDP_ROOT=D:\qnx800
scripts\build-win.cmd
```
*(Or on Linux: `source ~/qnx800/qnxsdp-env.sh && make all`.)*

### 3. Generate & Boot a Local QNX 8.0 x86_64 QEMU Image
Ensure the local SSH key parent directory exists first (see [`codelab/medvault-windows-qemu.md`](codelab/medvault-windows-qemu.md) for the full Windows directory setup):
```cmd
mkdir D:\qnx-work\ssh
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
- Open **`http://127.0.0.1:8080`** in your host browser (tabs: **1. Live Monitor**, **2. Architecture & Why RTOS**, **3. Live QNX Shell**), or run the automated end-to-end verification suite (covering normal UID `1001` denials, fail-closed privilege-drop aborts, offline-sensor `MED_MSG_RESET_NORMAL` fail-safe retention of `KVO_SAFE`, driver crash recovery, hypoxia KVO, and audit ring verification):
```powershell
python scripts\demo-walkthrough.py --ssh-port 2222 --http-port 8080 --user root --key D:\qnx-work\ssh\id_qnx --verify
```

---

## Companion Codelab & Demo Video

- **Codelab (Official `github.com/qnx/codelabs` format — baseline `main` commit `576a6a9`)**: [`codelab/medvault-windows-qemu.md`](codelab/medvault-windows-qemu.md)
- **Demo Video (2:38 / 158.16s, 1280×720 H.264 MP4, video-only / no music, English captions)**: [`media/medvault-live-demo.mp4`](media/medvault-live-demo.mp4) — 100% live browser captures of `http://127.0.0.1:8080` served directly by `telemetry_httpd` running on QNX OS 8.0.0 x86_64 in QEMU (no static title cards or pre-saved boot logs):
  - **0:00 – 0:20**: Problem — risk of driver crashes or errant advisory outputs sharing address space or actuator write privilege.
  - **0:20 – 0:44**: Architecture, Why RTOS & Simplex-Inspired Separation — 5 isolated user-space processes with live PIDs/status, `secpol_resmgr_attach()`, configured `SCHED_FIFO 30` vs `SCHED_RR 8` roles (with live thread priorities inspected via `pidin` in the Shell tab), inspired by Sha (*IEEE Software*, 2001) and aviation RTA concepts (ASTM F3269-21).
  - **0:44 – 1:10**: Live QNX Shell Evidence — `date -u`, `uname -a`, `/dev/med/*`, `/dev/name/local`, `/proc/boot/secpol.bin`, `getfacl /dev/med/pump` (`u::rw g::r o::r`), `pidin`, plus `rogue_overdose` (UID `2000`) rejected by `pump_rm` with `EACCES`.
  - **1:10 – 1:46**: Driver Crash Fail-Safe, Verified SLM Recovery & Synced Hypoxia — `SIGSEGV` to `vitals_rm` shows `OFFLINE (LAST SAMPLE)` and triggers verified `KVO_SAFE` (`1.0 mL/h`, `FAULT_KVO`) (`1:10–1:12`); on the exact recovery frame (`1:12–1:28`), SLM restarts `vitals_rm` with a new highlighted PID (`VITALS_PID_NEW`) while `pump_rm` and `med_safetyd` keep unchanged PIDs and nominal `10.0 mL/h` resumes; after confirmed recovery, requesting a 4s low-priority `cpu_storm` load and injecting synthetic hypoxia (`DCMD_MED_SET_HYPOXIA`) shows `SpO2 82–84%`, `HYPOXIA_ANOMALY`, and `KVO_SAFE` (`1.0 mL/h`) live together (`1:28–1:40`), followed by `MED_MSG_RESET_NORMAL` restoring `10.0 mL/h` and `NOMINAL` (`1:40–1:46`).
  - **1:46 – 2:20**: Core Scene — AI Advisory Boundary — synthetic drift (`SpO2 93–94%`, `BP 85–88/50–52`) causes the MLP in `med_advisor` (UID `1001`) to classify `ESCALATION_DRIFT`; the demo maps that class to a deliberately wrong `22.0 mL/h` recommendation while `/dev/med/pump` stays `10.0 mL/h`. `/dev/med/pump` has a read-only ACL for non-owners; in the UID `1001` test (`test_ai_boundary`), `pump_rm` rejected both direct write attempts (`open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`) with `EACCES (13)`, logged `AUTH_DENY`, and kept simulated flow at `10.0 mL/h` (shown in both dashboard and refreshed live QNX shell views with `date -u`, `pidin` priorities, and `VITALS_PID_NEW` matching the recovered `vitals_rm` PID in the top card).
  - **2:20 – 2:38**: Significance & Takeaways — nominal `10.0 mL/h` and `NOMINAL` class restored, verified SHA-256 audit ring (`<=128` received entries), locally trained synthetic fixed weights (zero patient data or external AI APIs), Simplex-inspired separation / ASTM F3269-21 reference with explicit non-certification disclaimer, MIT open source.

## Assumptions and Known Limitations

To keep documentation strictly aligned with observed behavior (see the line-by-line claim-to-evidence matrix in [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md)):

- **Verified Observed Behaviors** (demonstrated in the live 2:38 QEMU video and/or automated QNX OS 8.0 suite `scripts/demo-walkthrough.py --verify` + `ml/verify_weights.py`):
  - Non-owner read-only ACL (`u::rw g::r o::r`) on `/dev/med/pump`, `pump_rm` caller `euid == 0` checks rejecting UID `1001` (`med_advisor`) and UID `2000` (`rogue_overdose`) with `EACCES`, and fail-closed non-root aborts in both binaries.
  - Driver crash (`SIGSEGV vitals_rm`) -> `KVO_SAFE 1.0 mL/h` + `OFFLINE (LAST SAMPLE)` + SLM restart with new PID; synced synthetic hypoxia (`SpO2 82–84%`) -> `KVO_SAFE` + `HYPOXIA_ANOMALY`; synthetic drift -> `ESCALATION_DRIFT` mapped by the demo to `22.0 mL/h` while `/dev/med/pump` remains `10.0 mL/h`.
  - Injected fault tests in `scripts/demo-walkthrough.py --verify` (Steps 6c–6i):
    - **6c**: Offline-sensor operator reset rejected (HTTP `500`, `KVO_SAFE` held) until follow-up reset after recovery.
    - **6d**: Partial sensor readback `EIO` (`r_hyp=0 r_drf=0 r_get=5`) latched `KVO_SAFE` with `0` `INFUSING` cmds until follow-up reset.
    - **6e**: Delayed pump apply (`2600 ms` > `2.0 s` apply-point deadline) rejected at `pump_rm` (`PUMP_REJECT EXPIRED`, `0` `INFUSING` cmds), latched `KVO_SAFE`, and resumed on follow-up reset with fresh generation.
    - **6f**: Operator reset post-`SET` verification `GET` `EIO` returned HTTP `500`; the first pump query after HTTP `500` observed `KVO_SAFE` (`CANCEL_GEN` raised `active_gen`, command order `INFUSING -> KVO_SAFE`), held `KVO_SAFE` across 2.0 s, and resumed on follow-up reset.
    - **6g**: Armed `FAIL_GET_AFTER_INFUSE=1`, cleared and re-injected hypoxia, observed `KVO_SAFE 1.0 mL/h`, and then observed automatic resume to `10.0 mL/h` on clean hypoxia clear.
    - **6h**: Frozen-`seq` (`>= 1.0 s`, `STALE_KVO`) and `SIGSTOP`-hung `vitals_rm` (`slay_rc=1`) during regular supervision transitioned to temporary `KVO_SAFE 1.0 mL/h` (`vitals_online=0`) and auto-resumed `10.0 mL/h` on recovery.
    - **6i Part A**: Solo `med_safetyd` restart while `pump_rm` stayed alive preserved persisted `reset_hold_kvo = 1` (`0` `INFUSING` cmds) and resynchronized generation (`gen=28 > active_gen=27`) on follow-up reset.
    - **6i Part B**: Killing `pump_rm` caused SLM to restart both `pump_rm` and dependent `med_safetyd` (`<SLM:depend>pump_rm</SLM:depend>`); the new `pump_rm` booted directly in `KVO_SAFE (1.0 mL/h)` with `infuse_cmds=0`, restarted `med_safetyd` restored `reset_hold_kvo = 1`, and follow-up reset issued `seq=1 gen=1 INFUSING 10.0`.
- **Assumptions & Known Limitations**:
  - **Educational synthetic simulation — not a medical device**: Uses 100% synthetic data and simulated flow; claims no certification or compliance with ASTM F3269-21, IEC 62304, ISO 14971, RTCA DO-178C, or any clinical/aviation standard.
  - **No hard real-time timing guarantees or benchmarks**: `TimerTimeout()` requests per-kernel-call timeouts on `CLOCK_MONOTONIC` and `pump_rm` enforces `deadline_ns` as an apply-point admission deadline (not an auto-revoking lease), but end-to-end timing depends on server unblock handling and host/QEMU TCG CPU scheduling. No WCET, OS latency/jitter, restart-duration, or ML accuracy/F1/AUC metrics are claimed or published.
  - **Compensation ordering & `4.5 s` outer-wait expiry**: While normal watchdog abort runs `cancel_and_ensure_kvo()` before waking `main()`, if `main()`'s `4.5 s` outer wait expires first it replies `ETIMEDOUT` immediately while KVO recovery runs asynchronously (pump state may still be in progress or unconfirmed if compensation fails). Step 6e tested the `2.0 s` apply-point deadline, not the `4.5 s` outer-wait interleaving, and Step 6f's first pump query ran after HTTP `500` returned.
  - **Single-node local trust boundary & no idempotent external op-ID**: All daemons and `telemetry_httpd` run inside one QNX OS 8.0 x86_64 QEMU guest with loopback-only port forwarding (`127.0.0.1:8080`, `127.0.0.1:2222`). `euid == 0` on `MED_MSG_RESET_NORMAL` authenticates the local root bridge (`telemetry_httpd`), not a multi-user operator identity. HTTP/script transport retries do not carry an external idempotent operation ID, and external client unblock does not cancel an in-flight operator reset.
  - **Single-threaded dispatch, generation lifetime & UI cache scope**: `pump_rm` and `vitals_rm` run single dispatch loops (an injected pump delay pauses concurrent `pump_rm` requests and the 200 ms volume pulse, and `pump_rm` retains synchronous audit IPC), and `telemetry_httpd` serves one request at a time. `request_gen` monotonicity holds within one `pump_rm` lifetime prior to 32-bit wraparound. `med_safetyd` caches the last successful advisory snapshot and last read pump mode on transient read errors, and `web/index.html` renders cached mode/class without a separate `pump_online` or `reset_hold_kvo` badge.
  - **Volatile audit ring, async queue drops & local latch file**: `blackbox_rm` hash-chains the most recent 128 **received** entries in volatile RAM (ring validity verifies integrity of retained entries, not lossless delivery; `med_safetyd`'s 64-entry async queue drops events when full and does not retry failed appends). `safety_latch.state` is written right after the in-memory `g_lock` decision (a crash in that narrow window recovers the last persisted value) and is deleted whenever `scripts/medvault-start.sh` is re-run.
  - **Unverified paths**: Exact `EIO` consumption and compensation sequence on auto-resume `GET` (6g), isolated `pump_rm`-only restart keeping the same `med_safetyd` PID alive (6i B), `SIGSTOP`-hung sensor during `MED_MSG_RESET_NORMAL` (error-path `close()` teardown), `4.5 s` outer-wait-vs-recovery interleaving, crash between in-memory latch decision and file save, physical hardware faults, simultaneous multi-daemon crashes, storage failure, exact `cpu_storm` overlap duration inside the recorded video, and long-duration soak testing are outside the verified scope.

---

## AI Use (Development & Runtime Disclosure)

- **Development process**: This project was developed on the entrant's Windows 10 PC under the entrant's myQNX, Devpost, and GitHub accounts. The entrant chose to enter the hackathon, approved the myQNX account, the free QNX Everywhere non-commercial license, and the local installations, and provided standing instructions and approvals. AI agents (an Anthropic Claude coordinator and Google Gemini worker agents) performed the design, C/Python/HTML/script implementation, synthetic data generation and local model training, build and QEMU runs, documentation and codelab drafting, and demo video recording.
- **On-device runtime model**: At runtime inside QNX OS 8.0, `med_advisor` (UID `1001`, read-only) executes a tiny pure-C `8 -> 8 -> 3` multilayer perceptron (99 fixed float32 weights in `include/medvault_model_weights.h`) trained locally on programmatically synthesized vital-sign windows (`ml/synthetic_vitals_windows.csv`). No external AI APIs, no cloud calls, no third-party ML runtimes, and no real patient data are used. The MLP classifies synthetic vitals regimes; the demo maps `ESCALATION_DRIFT` to a deliberately wrong `22.0 mL/h` recommendation to demonstrate that `pump_rm` rejects direct write attempts from UID `1001` with `EACCES`.

## License

The original source code, synthetic training scripts, fixed weights, and documentation in this repository are licensed under the [MIT License](LICENSE). QNX SDP 8.0, QNX OS 8.0 binaries, and runtime libraries are proprietary software of BlackBerry Limited governed by their own license terms and are not included in this repository. QNX is a trademark of BlackBerry Limited, used here only to identify the target operating system platform.

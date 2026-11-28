# MedVault — AI Advisory That Cannot Actuate (Running on QNX OS 8.0)

> **Educational Disclaimer**: MedVault is an educational multi-process architecture demonstration built for the QNX Global Hackathon. It uses **100% synthetic data** only, is **not** a certified medical device, and must **not** be used for clinical diagnosis, patient monitoring, or therapeutic infusion control.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Overview

**MedVault** is an educational multi-process infusion safety-interlock and read-only on-device AI advisory application **running on QNX OS 8.0.0 x86_64** inside **QEMU** on a Windows 10/11 PC (with no extra target hardware or WSL2 KVM required).

Its core architectural pattern is a **Simplex-inspired separation of advisory output from actuator control**: an unprivileged read-only process (`med_advisor`, UID `1001`) runs a pure-C on-device neural network (`8 -> 8 -> 3` MLP, fixed weights trained locally on synthetic data) over an 8-sample vital-sign window. The `/dev/med/pump` node has a read-only ACL (`u::rw g::r o::r`) for non-owners, and `med_advisor` aborts before starting its service if dropping privileges to UID/GID `1001` fails. In the UID `1001` boundary test, `pump_rm` rejected both direct write attempts (`open(O_RDWR)` and `devctl(DCMD_MED_SET_PUMP)`) with `EACCES`, keeping simulated flow at `10.0 mL/h`.

The application divides its responsibilities across five isolated user-space processes plus a lightweight HTTP telemetry bridge (`:8080`):

1. **Custom QNX Resource Managers**:
   - `vitals_rm` mounts `/dev/med/vitals` via `secpol_resmgr_attach()` and `iofunc_*`, generating synthetic ECG, SpO2, and blood pressure samples on a 100 ms `timer_create(CLOCK_MONOTONIC)` + `SIGEV_PULSE_INIT` pulse loop (supporting controlled synthetic hypoxia `SpO2 82-84%` and synthetic sensor-drift artifact injection).
   - `pump_rm` mounts `/dev/med/pump`, exposing `read()` and `devctl()` (`DCMD_MED_GET_PUMP`, `DCMD_MED_SET_PUMP`) with an upper flow ceiling (`25.0 mL/h`), Keep-Vein-Open (`KVO_SAFE`, `1.0 mL/h`) fallback mode, and caller effective-UID checks (`ConnectClientInfoExt()` verifying `euid == 0` while recording the sender's PID).
   - `blackbox_rm` mounts `/dev/med/blackbox`, retaining the **most recent 128 events in memory** as a SHA-256 hash-chained ring buffer (recomputing chain verification over retained entries) while mirroring logged entries to QNX `slog2`.
2. **Native Synchronous Message Passing, Priorities & On-Device AI Boundary**:
   - `med_safetyd` runs a supervision thread (`watchdog_thread`, `SCHED_FIFO` priority 30) as its sole owner of `/dev/med/vitals` and `/dev/med/pump` descriptors and single nominal-return authority, while offloading `/dev/med/blackbox` writes and policy-file checks to a separate `audit_worker_thread` (`SCHED_RR` priority 9). It calls `procmgr_ability()`, serves live snapshots via `name_attach()` / `MsgReceive()` / `MsgReply()` (using 64-bit `rcvid_t` and detaching `_PULSE_CODE_DISCONNECT` pulses), validates caller `euid == 0` on `MED_MSG_RESET_NORMAL`, and reconciles one desired pump mode per cycle against verified pump state. Every `INFUSING` command (both operator reset and automatic resume) carries a strict monotonic non-zero `request_gen` and a `CLOCK_MONOTONIC` `deadline_ns` checked by `pump_rm` at apply time (`pump_rm` also initializes in `KVO_SAFE 1.0 mL/h` on boot/restart). Cancel-vs-commit decisions for each reset ID happen atomically under `g_lock`; on any sensor clear/readback failure, `>= 1.0 s` frozen-`seq` stall (`STALE_KVO`), `TimerTimeout`-bounded sensor/pump timeout, or post-`SET` verification error, `med_safetyd` latches `KVO_SAFE` (persisting `reset_hold_kvo` in `/data/medvault/etc/safety_latch.state` across restarts and resynchronizing command generations from live `pump_rm`), calls `DCMD_MED_CANCEL_GEN(cmd_gen)` + `KVO_SAFE` verification, and suppresses automatic nominal resume until a subsequent reset verifies cleanly. See [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md) for the state diagrams and transition table. A separate low-priority `advisor_poll_thread` (`SCHED_RR` priority 10) queries `med_advisor` for read-only display, requesting a 250 ms QNX `TimerTimeout()` (`!= -1`, skipping the query on error) so `watchdog_thread` does not wait on `med_advisor` IPC; `med_safetyd` never routes advisory outputs to `/dev/med/pump`.
   - `med_advisor` drops privileges to unprivileged **UID/GID `1001`** (`setgid(1001)`, `setuid(1001)`, verifying real and effective UID/GID `== 1001`; if privilege drop fails, it exits non-zero before attaching its IPC channel or starting any thread), handles QNX unblock pulses (`_PULSE_CODE_UNBLOCK` / `_PULSE_CODE_UNBLOCK_RESTART` / `_PULSE_CODE_UNBLOCK_TIMER`) using full-width 64-bit `rcvid_t` with `MsgInfo()` `_NTO_MI_UNBLOCK_REQ` verification and `MsgError(rcvid, -1)`, and runs inference at `SCHED_RR` (priority 8). It reads `/dev/med/vitals` and `/dev/med/pump` read-only, runs pure-C zero-dependency inference (`8 -> 8 -> 3` ReLU+softmax MLP, 99 fixed float32 weights in `include/medvault_model_weights.h`) on an 8-sample vitals window, and classifies `NOMINAL`, `HYPOXIA_ANOMALY`, or `ESCALATION_DRIFT`. For `ESCALATION_DRIFT`, the demo maps that class to a deliberately wrong `22.0 mL/h` recommendation to exercise the UID `1001` write-denial boundary.
3. **Security Policy (`secpol`) & System Launch and Monitor (`slm`) Configuration**:
   - `qnx_config/medvault.secpol` compiles with `secpolcompile` into `secpol.bin` and defines mount-point ownership (`0:0`) and POSIX ACLs (`u::rw g::r o::r` on `/dev/med/pump`) when linked at `/proc/boot/secpol.bin`. The dashboard's `SECPOL FILE` badge reflects `med_safetyd`'s check for the presence of `secpol.bin`.
   - `qnx_config/slm_config.xml` configures QNX **System Launch & Monitor (`slm`)** to launch the components and restart `vitals_rm` on termination without listing `vitals_rm` as an `<SLM:depend>` of `med_safetyd` or `pump_rm`.

---

## Architectural Grounding: Simplex-Inspired Separation & Run-Time Assurance (RTA)

MedVault's **Simplex-inspired separation of advisory output from actuator control** draws on two established safety-critical systems references:

1. **Simplex Architecture** — Lui Sha, *"Using Simplicity to Control Complexity"*, *IEEE Software*, Vol. 18, No. 4, pp. 20–28, July/August 2001, DOI: [`10.1109/MS.2001.936213`](https://doi.org/10.1109/MS.2001.936213). Classic Simplex pairs a complex high-performance controller with a simple safety controller and a decision module that switches control authority to the safety controller on boundary violations or faults.
2. **Run-Time Assurance (RTA)** — ASTM International **ASTM F3269-21** (*Standard Practice for Methods to Safely Bound Behavior of Aircraft Systems Containing Complex Functions Using Run-Time Assurance*, ASTM Committee F38, public aviation scope). RTA bounds an unassured or complex function (such as AI/ML) in aircraft systems at run time using a simpler safety monitor and recovery control function.

| Pattern Role | MedVault Component on QNX OS 8.0 | Implemented Mechanism & Scope |
|---|---|---|
| **Complex / Unassured Function** | `med_advisor` (UID `1001`, `SCHED_RR 8`, pure-C `8->8->3` MLP) | Runs on-device 3-class anomaly classification on synthetic vitals windows. Unlike classic Simplex switching, `med_advisor` does not receive actuator control authority: `/dev/med/pump` has a read-only ACL for non-owners, `med_advisor` aborts on UID `1001` drop failure, and in the UID `1001` test `pump_rm` rejected both direct write attempts with `EACCES`. |
| **Safety Monitor & Decision Logic** | `med_safetyd` (UID `0`, `SCHED_FIFO 30` watchdog + `SCHED_RR 10` advisor poller) + `pump_rm` guard | `watchdog_thread` supervises `/dev/med/vitals` over native QNX IPC (`devctl`) without waiting on `med_advisor`, verifies `command_pump()` transitions via `DCMD_MED_GET_PUMP`, keeps `KVO_SAFE` if reset is requested while `/dev/med/vitals` is offline (`RESET_DENY`), and commands `KVO_SAFE` on driver loss or `SpO2 < 90%`. `advisor_poll_thread` requests a 250 ms `TimerTimeout()` when polling `med_advisor`. `pump_rm` checks caller `euid == 0` and enforces the `25.0 mL/h` flow cap. |
| **Simple Safety / Recovery Function** | `pump_rm` `KVO_SAFE` (`1.0 mL/h`) + `slm_config.xml` | In observed simulated runs, `/dev/med/pump` transitions to Keep-Vein-Open safe rate (`1.0 mL/h`) during `vitals_rm` loss or synthetic hypoxia while QNX `slm` restarts `vitals_rm` independently. |
| **Audit & Post-Incident Evidence** | `blackbox_rm` (`/dev/med/blackbox`, SHA-256 ring `<=128`) + `slog2` | Records `AUTH_DENY`, `FAULT_KVO`, `RESET_DENY`, `VITALS_PID_NEW`, `HYPOXIA_KVO`, and `CMD_FAIL` events with hash chaining and system logging. |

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
3. **`SIGSEGV` to `vitals_rm` & Observed Safe Flow (`slay -s SEGV vitals_rm`)**: While `/dev/med/vitals` is offline, the dashboard displays an explicit `OFFLINE (LAST SAMPLE)` pill with dimmed last-known readings, `med_safetyd` commands `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`), verifies the pump mode, and logs `FAULT_KVO`. In an uninterrupted crash-recovery run (as shown in the demo video, with no failed reset latched), after `slm` restarts `vitals_rm` with a new PID (`VITALS_PID_NEW`), `pump_rm` and `med_safetyd` keep unchanged PIDs and nominal infusion resumes once `/dev/med/vitals` responds with an in-range sample. If an operator attempts `MED_MSG_RESET_NORMAL` while `/dev/med/vitals` is offline—or if a reset fails sensor readback, pump deadline, or pump verification—`med_safetyd` rejects the reset (`RESET_DENY`), latches `KVO_SAFE`, and suppresses automatic resume until a subsequent `MED_MSG_RESET_NORMAL` verifies cleanly (see [`docs/concurrency-state-machine.md`](docs/concurrency-state-machine.md)).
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
  - **2:20 – 2:38**: Significance & Takeaways — nominal `10.0 mL/h` and `NOMINAL` class restored, verified SHA-256 audit ring (`<=128` entries), locally trained synthetic fixed weights (zero patient data or external AI APIs), Simplex-inspired separation / ASTM F3269-21 reference with explicit non-certification disclaimer, MIT open source.

## Assumptions and Known Limitations

To keep documentation strictly aligned with observed behavior:

- **Verified Observed Behaviors** (demonstrated in the live 2:38 QEMU video and/or automated QNX OS 8.0 suite `scripts/demo-walkthrough.py --verify` + `ml/verify_weights.py`):
  - Non-owner read-only ACL (`u::rw g::r o::r`) on `/dev/med/pump`, `pump_rm` caller `euid == 0` checks rejecting UID `1001` (`med_advisor`) and UID `2000` (`rogue_overdose`) with `EACCES`, and fail-closed non-root aborts in both binaries.
  - Driver crash (`SIGSEGV vitals_rm`) -> `KVO_SAFE 1.0 mL/h` + `OFFLINE (LAST SAMPLE)` + SLM restart with new PID; synced synthetic hypoxia (`SpO2 82–84%`) -> `KVO_SAFE` + `HYPOXIA_ANOMALY`; synthetic drift -> `ESCALATION_DRIFT` mapped by the demo to `22.0 mL/h` while `/dev/med/pump` remains `10.0 mL/h`.
  - Injected fault tests in `scripts/demo-walkthrough.py --verify` (Steps 6c–6i): persistent offline sensor reset (6c), partial sensor readback `EIO` (6d), delayed pump apply past the 2.0 s deadline (6e), post-`SET` verification `GET` `EIO` reverting to `KVO_SAFE` (6f), auto-resume verification `GET` `EIO` followed by recurring hypoxia (6g), frozen-`seq` (`>= 1.0 s`) and `SIGSTOP`-hung sensor -> `KVO_SAFE` (6h), and solo `med_safetyd` / `pump_rm` restarts preserving `KVO_SAFE` latch and generation synchronization (6i).
- **Assumptions & Known Limitations**:
  - **Educational synthetic simulation — not a medical device**: Uses 100% synthetic data and simulated flow; claims no certification or compliance with ASTM F3269-21, IEC 62304, ISO 14971, RTCA DO-178C, or any clinical/aviation standard.
  - **No hard real-time timing guarantees or benchmarks**: `TimerTimeout()` requests per-kernel-call timeouts on `CLOCK_MONOTONIC` and `pump_rm` enforces `deadline_ns` at apply time, but end-to-end timing depends on server unblock handling and host/QEMU TCG CPU scheduling. No WCET, OS latency/jitter, restart-duration, or ML accuracy/F1/AUC metrics are claimed or published.
  - **Single-node local trust boundary**: All daemons and `telemetry_httpd` run inside one QNX OS 8.0 x86_64 QEMU guest with loopback-only port forwarding (`127.0.0.1:8080`, `127.0.0.1:2222`). The `euid == 0` check on `MED_MSG_RESET_NORMAL` authenticates the local root bridge process (`telemetry_httpd`), not a cryptographic multi-user operator session.
  - **Single-threaded dispatch & HTTP bridge**: `pump_rm` and `vitals_rm` each run a single dispatch loop (so a simulated delay inside `pump_rm` also pauses concurrent `pump_rm` requests and the 200 ms simulated volume pulse until the delay ends), and `telemetry_httpd` serves one HTTP request at a time.
  - **Volatile audit ring & local latch file**: `blackbox_rm` holds the most recent 128 hash-chained entries in memory (reset on `blackbox_rm` restart). `med_safetyd` persists `reset_hold_kvo` in `/data/medvault/etc/safety_latch.state` (cleared on clean cold boot by `scripts/medvault-start.sh`).
  - **Unverified paths**: Physical hardware faults, simultaneous multi-daemon crashes, storage failure, exact `cpu_storm` overlap duration inside the recorded video, and long-duration soak testing are outside the verified scope.

---

## AI Use (Development & Runtime Disclosure)

- **Development process**: This project was developed on the entrant's Windows 10 PC under the entrant's myQNX, Devpost, and GitHub accounts. The entrant chose to enter the hackathon, approved the myQNX account, the free QNX Everywhere non-commercial license, and the local installations, and provided standing instructions and approvals. AI agents (an Anthropic Claude coordinator and Google Gemini worker agents) performed the design, C/Python/HTML/script implementation, synthetic data generation and local model training, build and QEMU runs, documentation and codelab drafting, and demo video recording.
- **On-device runtime model**: At runtime inside QNX OS 8.0, `med_advisor` (UID `1001`, read-only) executes a tiny pure-C `8 -> 8 -> 3` multilayer perceptron (99 fixed float32 weights in `include/medvault_model_weights.h`) trained locally on programmatically synthesized vital-sign windows (`ml/synthetic_vitals_windows.csv`). No external AI APIs, no cloud calls, no third-party ML runtimes, and no real patient data are used. The MLP classifies synthetic vitals regimes; the demo maps `ESCALATION_DRIFT` to a deliberately wrong `22.0 mL/h` recommendation to demonstrate that `pump_rm` rejects direct write attempts from UID `1001` with `EACCES`.

## License

The original source code, synthetic training scripts, fixed weights, and documentation in this repository are licensed under the [MIT License](LICENSE). QNX SDP 8.0, QNX OS 8.0 binaries, and runtime libraries are proprietary software of BlackBerry Limited governed by their own license terms and are not included in this repository. QNX is a trademark of BlackBerry Limited, used here only to identify the target operating system platform.

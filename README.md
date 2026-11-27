# MedVault — Multi-Process Safety Interlock Demo Running on QNX OS 8.0

> **Educational Disclaimer**: MedVault is an educational multi-process architecture demonstration built for the QNX Global Hackathon. It is **not** a certified medical device and must **not** be used for clinical diagnosis, patient monitoring, or therapeutic infusion control.

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

## Overview

**MedVault** is an educational multi-process infusion safety-interlock application **running on QNX OS 8.0.0 x86_64** inside **QEMU** on a Windows 10/11 PC (with no extra target hardware or WSL2 KVM required).

The application divides its responsibilities across five user-space processes plus a lightweight HTTP telemetry bridge (`:8080`):

1. **Custom QNX Resource Managers**:
   - `vitals_rm` mounts `/dev/med/vitals` via `secpol_resmgr_attach()` and `iofunc_*`, generating synthetic ECG, SpO2, and blood pressure samples on a 100 ms `timer_create(CLOCK_MONOTONIC)` + `SIGEV_PULSE_INIT` pulse loop.
   - `pump_rm` mounts `/dev/med/pump`, exposing `read()` and `devctl()` (`DCMD_MED_GET_PUMP`, `DCMD_MED_SET_PUMP`) with an upper flow ceiling (25.0 mL/h), Keep-Vein-Open (`KVO_SAFE`, 1.0 mL/h) fallback mode, and caller effective-UID checks (`ConnectClientInfoExt()` verifying `euid == 0` while recording the sender's PID).
   - `blackbox_rm` mounts `/dev/med/blackbox`, retaining the **most recent 128 events in memory** as a SHA-256 hash-chained ring buffer (recomputing chain verification over retained entries) while mirroring logged entries to QNX `slog2`.
2. **Native Synchronous Message Passing & Process Priorities**:
   - `med_safetyd` runs a supervision thread configured with `SCHED_FIFO` (priority 30), calls `procmgr_ability()`, serves live snapshots via `name_attach()` / `MsgReceive()` / `MsgReply()`, and sends normal pump control commands as UID `0` to `/dev/med/pump`.
   - `med_advisor` is a **rule-based advisory process** running under `SCHED_RR` (priority 8) as unprivileged UID `1001`. It reads `/dev/med/vitals` and `/dev/med/pump` read-only and serves threshold-based triage text over `MsgReceive()` / `MsgReply()`, while write opens on `/dev/med/pump` return `EACCES`.
3. **Security Policy (`secpol`) & System Launch and Monitor (`slm`) Configuration**:
   - `qnx_config/medvault.secpol` compiles with `secpolcompile` into `secpol.bin` and defines mount-point ownership and POSIX ACLs when linked at `/proc/boot/secpol.bin`. The dashboard's `SECPOL FILE` badge reflects `med_safetyd`'s check for the presence of `secpol.bin`.
   - `qnx_config/slm_config.xml` configures QNX **System Launch & Monitor (`slm`)** to launch the components and restart `vitals_rm` on termination without listing `vitals_rm` as an `<SLM:depend>` of `med_safetyd` or `pump_rm`.

---

## QNX OS 8.0 APIs Used in This Project

| QNX 8.0 API / Feature | Files & Functions | Target Inspection Command |
|---|---|---|
| **Resource Managers (`secpol_resmgr_attach`, `iofunc_*`)** | `src/vitals_rm/main.c`, `src/pump_rm/main.c`, `src/blackbox_rm/main.c` (`secpol_resmgr_attach`, `io_open`, `io_read`, `io_write`, `io_devctl`) | `ls -la /dev/med && getfacl /dev/med/pump` |
| **QNX Pulse Timers (`SIGEV_PULSE_INIT`, `pulse_attach`)** | `src/vitals_rm/main.c` (`on_tick_pulse`, `pulse_attach`, `message_connect`), `src/pump_rm/main.c` | `cat /dev/med/vitals` |
| **Native Message Passing (`name_attach`, `MsgSend/Receive/Reply`)** | `src/med_safetyd/main.c`, `src/med_advisor/main.c`, `src/telemetry_httpd/main.c`, `include/medvault_ipc.h` | `ls -la /dev/name/local` |
| **Caller Credential & Ability Controls** | `src/pump_rm/main.c` (`ConnectClientInfoExt`, `ClientInfoExtFree`), `src/med_safetyd/main.c` (`procmgr_ability`), `src/fault_tools/rogue_overdose.c` | `/data/medvault/bin/rogue_overdose` |
| **QNX Security Policy (`secpol`)** | `qnx_config/medvault.secpol` compiled by `secpolcompile` in `Makefile` and `scripts/build-win.cmd` | `ln -sPf /data/medvault/etc/secpol.bin /proc/boot/secpol.bin` |
| **Thread Scheduling (`SCHED_FIFO` / `SCHED_RR`)** | `src/med_safetyd/main.c` (`SCHED_FIFO` prio 30), `src/med_advisor/main.c` (`SCHED_RR` prio 8), `src/fault_tools/cpu_storm.c` (`SCHED_RR` prio 5) | `pidin -F "%a %N %p %r"` |
| **System Launch & Monitor (`slm`)** | `qnx_config/slm_config.xml`, `scripts/medvault-start.sh` | `slay -s SEGV vitals_rm` |
| **QNX System Logger (`slog2`)** | `slog2_register`, `slog2f` across all five daemons | `slog2info \| grep -i medvault` |

---

## Application Walkthrough & Live Screenshots

The screenshots below were captured directly from the live **MedVault** web dashboard (`http://127.0.0.1:8080`) served by `telemetry_httpd` running on **QNX OS 8.0.0 x86_64** in QEMU:

1. **Nominal State & Target Mounts**: Five processes running, `/dev/med/*` mounted, synthetic ECG/SpO2 updating, pump in `INFUSING` (`10.0 mL/h`).
2. **Access Control Guard (`rogue_overdose`, UID 2000)**: Attempting an unprivileged 150.0 mL/h write to `/dev/med/pump` receives `errno=13 (Permission denied)` at both `open(O_RDWR)` and `devctl()` because `pump_rm` checks `euid == 0`, and appends `AUTH_DENY` entries to `/dev/med/blackbox`.
3. **`SIGSEGV` to `vitals_rm` & Observed PIDs (`slay -s SEGV vitals_rm`)**: `med_safetyd` commands `/dev/med/pump` to `KVO_SAFE` (`1.0 mL/h`) and logs `FAULT_KVO`; after `slm` restarts `vitals_rm`, we observe `vitals_rm` with a new PID (`VITALS_PID_NEW`) while `pump_rm` and `med_safetyd` report the same PIDs as before, and nominal infusion resumes once `/dev/med/vitals` responds.
4. **Synthetic Hypoxia Interlock & In-Memory Audit Ring**: Starting a 4-second `cpu_storm` load and setting synthetic SpO2 to 82% via `devctl(DCMD_MED_SET_HYPOXIA)` causes `med_safetyd` to command `/dev/med/pump` to `KVO_SAFE`, while the read-only rule-based `med_advisor` displays triage text and `/dev/med/blackbox` retains up to 128 SHA-256 hash-chained entries in memory.

![Live Nominal Dashboard running on QNX OS 8.0](media/01-live-nominal-dashboard.png)
![Observed PID Update After SIGSEGV on vitals_rm](media/03-slm-isolated-restart.png)

---

## Build & Run Instructions

- **QNX Version**: QNX Software Development Platform (SDP) **8.0** (QNX Everywhere Non-Commercial License — obtained separately from BlackBerry QNX; no QNX SDK files, runtime libraries, or VM images are redistributed in this repository)
- **Target**: **QEMU x86_64** (`qemu-system-x86_64` 11.1.0, `-accel tcg -cpu max`)
- **Host Toolchain**: `qcc -Vgcc_ntox86_64`, `secpolcompile`, `mkqnximage` on Windows 10/11 (`qnxsdp-env.bat`) or Linux (`qnxsdp-env.sh`)
- *(Paths such as `D:\qnx800` and `D:\qnx-work\...` below are example local host paths; adjust them to your machine.)*

### 1. Build Binaries & Security Policy (Windows)
```cmd
set QNX_SDP_ROOT=D:\qnx800
scripts\build-win.cmd
```
*(Or on Linux: `source ~/qnx800/qnxsdp-env.sh && make all`.)*

### 2. Generate & Boot a Local QNX 8.0 x86_64 QEMU Image
```cmd
ssh-keygen -t rsa -b 2048 -N "" -f D:\qnx-work\ssh\id_qnx
qnx_config\image-recipe.cmd
```
```powershell
.\scripts\run-qemu-win.ps1 -QemuExe "D:\qnx-work\qemu\qemu-system-x86_64.exe" -VmDir "D:\qnx-work\vm-x86_64" -Accel tcg
```
> **SSH Options Used on Windows 10 + QEMU 11 TCG**: In our local setup, we passed `-o Ciphers=aes128-ctr -o MACs=hmac-sha2-256` to `ssh` and `scp`.

### 3. Deploy & Start Under QNX SLM
Copy the binaries you built locally plus `slm` and `libexpat.so.2` from your own QNX SDP 8.0 installation (`%QNX_TARGET%\x86_64\...`):
```powershell
$sshOpts = @("-i","D:\qnx-work\ssh\id_qnx","-o","StrictHostKeyChecking=no","-o","Ciphers=aes128-ctr","-o","MACs=hmac-sha2-256")
ssh -p 2222 @sshOpts root@127.0.0.1 "mkdir -p /data/medvault/bin /data/medvault/lib /data/medvault/etc /data/medvault/web"
scp -P 2222 @sshOpts build\vitals_rm build\pump_rm build\blackbox_rm build\med_safetyd build\med_advisor build\telemetry_httpd build\rogue_overdose build\cpu_storm D:\qnx800\target\qnx\x86_64\usr\sbin\slm root@127.0.0.1:/data/medvault/bin/
scp -P 2222 @sshOpts D:\qnx800\target\qnx\x86_64\usr\lib\libexpat.so.2 root@127.0.0.1:/data/medvault/lib/
scp -P 2222 @sshOpts build\secpol.bin qnx_config\slm_config.xml root@127.0.0.1:/data/medvault/etc/
scp -P 2222 @sshOpts web\index.html root@127.0.0.1:/data/medvault/web/
scp -P 2222 @sshOpts scripts\medvault-start.sh root@127.0.0.1:/data/medvault/
ssh -p 2222 @sshOpts root@127.0.0.1 "chmod +x /data/medvault/bin/* /data/medvault/medvault-start.sh && /data/medvault/medvault-start.sh"
```

### 4. Interact with the Live Application
- Open **`http://127.0.0.1:8080`** in your host browser and use the interactive controls (`1. Unauthorized Write`, `2. SIGSEGV vitals_rm`, `3. Synthetic Hypoxia`, `4. Low-Prio CPU Load (4s)`, `5. Reset Nominal`), or run the CLI walkthrough:
```powershell
python scripts\demo-walkthrough.py --ssh-port 2222 --user root --key D:\qnx-work\ssh\id_qnx
```

---

## Companion Codelab & Demo Video

- **Codelab (Official `github.com/qnx/codelabs` format)**: [`codelab/medvault-windows-qemu.md`](codelab/medvault-windows-qemu.md)
- **Demo Video (no music, English captions)**: [`media/medvault-live-demo.mp4`](media/medvault-live-demo.mp4) — combines opening/closing title cards and a static card displaying a saved QEMU serial log excerpt with live browser captures of `http://127.0.0.1:8080` served by `telemetry_httpd` running on QNX OS 8.0.0 x86_64 in QEMU.

## AI Use (Development Disclosure)

This project was developed on the entrant's Windows 10 PC under the entrant's myQNX, Devpost, and GitHub accounts. The entrant chose to enter the hackathon, approved the myQNX account, the free QNX Everywhere non-commercial license, and the local installations, and provided standing instructions and approvals. AI agents (an Anthropic Claude coordinator and Google Gemini worker agents) performed the design, C/HTML/script implementation, build and QEMU runs, documentation and codelab drafting, and demo video recording. At runtime, the application itself does **not** run an AI model — `med_advisor` is a deterministic, rule-based C advisory process.

## License

The original source code and documentation in this repository are licensed under the [MIT License](LICENSE). QNX SDP 8.0, QNX OS 8.0 binaries, and runtime libraries are proprietary software of BlackBerry Limited governed by their own license terms and are not included in this repository. QNX is a trademark of BlackBerry Limited, used here only to identify the target operating system platform.

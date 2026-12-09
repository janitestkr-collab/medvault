# MedVault Concurrency, Recovery & Verification Matrix

This document details the supervision, timeout, cancellation, stale-sensor, and restart-recovery state machines across `med_safetyd`, `pump_rm`, and `med_advisor` running on **QNX OS 8.0** in QEMU, followed by a line-by-line **`Verified` / `Code-backed` / `Unverified`** matrix for the **Steps 6c–6i** recovery and concurrency paths.

> **Other core claims outside Steps 6c–6i**: UID `1001`/`2000` direct-write rejections (`EACCES`) and fail-closed privilege drops are reproducible via `python scripts/demo-walkthrough.py --verify` (Steps 1–5; local run archive `verify-v7.log` lines 21–27, 48–55, 72–105); live dashboard synchronization is demonstrated in the public YouTube demo ([`https://youtu.be/hcWSK4uTl5o`](https://youtu.be/hcWSK4uTl5o)) alongside the archived baseline capture `media/medvault-live-demo.mp4` (`2:38`, SHA-256 `73331bf5466d66fddaaccebe9c8567a8396edc25ca7a0dd3cf95bce9a1129031`); deterministic synthetic weights are verified by `python -B ml/verify_weights.py`.

---

## 1. Unified Watchdog & Operator-Reset State Machine (`med_safetyd`)

`watchdog_thread` (`SCHED_FIFO 30`) is the sole owner of `g_vitals_fd` and `g_pump_fd`, computes **one desired mode per regular cycle**, and shares `g_lock` with `main()` so request outcomes are decided atomically per request ID: `main()` is the writer of `REQ_CANCELLED` (`med_safetyd:1097-1103`), while `watchdog_thread` is the writer of `REQ_SUCCEEDED` / `REQ_FAILED` (`med_safetyd:766,801`). `/dev/med/blackbox` and `secpol.bin` I/O are offloaded to `audit_worker_thread` (`SCHED_RR 9`).

### 1.1 Three Distinct KVO / Recovery Paths & Acceptance Boundary

1. **Regular Supervision Temporary KVO (`KVO_FAULT`)**: On `/dev/med/vitals` offline/timeout (`FAULT_KVO`), `>= 1.0 s` frozen `seq` (`STALE_KVO`), or out-of-range vitals read during a cycle (`HYPOXIA_KVO`), `watchdog_thread` requests `KVO_SAFE` and verifies via `DCMD_MED_GET_PUMP` (or logs `CMD_FAIL` with `pump_online = 0` and retries). When live in-range vitals return and `reset_hold_kvo == 0`, regular supervision **automatically resumes `INFUSING 10.0 mL/h`** (`1.5 s` apply-point deadline).
2. **Auto-Resume Failure Compensation**: If an automatic resume `SET` or verify `GET` fails, `watchdog_thread` attempts `cancel_and_ensure_kvo(cmd_gen)` (`DCMD_MED_CANCEL_GEN` + `KVO_SAFE` verify) and retries on subsequent normal cycles; it does **not** set `reset_hold_kvo = 1`. If both compensation attempts fail, `watchdog_thread` logs `CMD_FAIL` (`pump_online = 0`, pump state unconfirmed) and later cycles reconcile current desired mode against current pump mode without retaining the original cancelled generation.
3. **Accepted Operator `MED_MSG_RESET_NORMAL` Latch (`KVO_LATCHED`)**:
   - **Pre-acceptance rejections (`med_safetyd` lines 1056–1094)**: Rejections before request acceptance (`euid != 0` -> `EACCES`, clock read error -> `EIO`, or prior reset still draining after waiting up to `4.5 s` -> `EBUSY`) return **without** assigning a request ID or setting `reset_hold_kvo`.
   - **Accepted resets processed by `watchdog_thread`** (`2.0 s` apply-point deadline): Failure or expiry sets `reset_hold_kvo = 1` and suppresses automatic resume until a subsequent accepted reset verifies cleanly. Direct KVO verification success logs **`RESET_DENY`**; KVO verification failure logs **`CMD_FAIL`** with `pump_online = 0` (distinct from `main()`'s separate `RESET_DENY` enqueue on outer timeout).

### 1.2 Exact Ordering: Outer-Wait Expiry (`4.5 s`) vs Normal Abort vs Success

- **`4.5 s` outer-wait expiry (`main()`, lines 1097–1116)**: `main()` transitions **only the in-memory request state** (`g_req_state = REQ_CANCELLED`) under `g_lock`, enqueues `RESET_DENY`, and replies `ETIMEDOUT` immediately. **The timeout reply does not wait for recovery. Stage-specific recovery may be pending, in progress, or already complete** (so at reply time, both `safety_latch.state` disk persistence and pump state are undetermined/unconfirmed):
  - **Pre-pickup (`REQ_PENDING`, lines 569–590)**: saves `reset_hold_kvo = 1` and calls **`ensure_pump_kvo()` directly** (no `DCMD_MED_CANCEL_GEN`).
  - **Sensor stage (lines 644–669, 707–733)**: saves `reset_hold_kvo = 1` and takes the **direct KVO verification path** (no `INFUSING` generation to cancel).
  - **Pump stage (lines 788–812)**: saves `reset_hold_kvo = 1` and attempts **`cancel_and_ensure_kvo(cmd_gen)`**.
- **Normal watchdog abort (before `4.5 s` outer expiry)**: `watchdog_thread` runs the stage-appropriate `ensure_pump_kvo()` or `cancel_and_ensure_kvo(cmd_gen)` before waking `main()` on `g_reset_cv`.
- **Success path (lines 758–785)**: `watchdog_thread` publishes `REQ_SUCCEEDED` and broadcasts `g_reset_cv` under `g_lock` **before** calling `save_latch_state(0)`. **Ordering between `MsgReply(EOK)` / HTTP `200` and `safety_latch.state` disk persistence is not guaranteed** (and `save_latch_state` does not report write/fsync/rename errors back to the caller).

```mermaid
stateDiagram-v2
    [*] --> KVO_BOOT : pump_rm boots in KVO_SAFE; med_safetyd loads safety_latch.state & syncs gen from pump_rm

    KVO_BOOT --> KVO_LATCHED : persisted reset_hold_kvo==1
    KVO_BOOT --> NOMINAL_INFUSING : reset_hold_kvo==0 & live in-range vitals -> 1.5s-deadline INFUSING verified

    NOMINAL_INFUSING --> KVO_FAULT : offline/timeout (FAULT_KVO), seq>=1.0s stall (STALE_KVO), or hypoxic sample read (HYPOXIA_KVO) -> KVO_SAFE
    KVO_FAULT --> NOMINAL_INFUSING : live in-range vitals & reset_hold_kvo==0 -> auto-resume 1.5s-deadline INFUSING verified
    KVO_FAULT --> KVO_FAULT : auto-resume SET/GET fails -> CANCEL_GEN + KVO verify (or CMD_FAIL/pump_online=0); retries next tick (no latch)

    KVO_FAULT --> RESET_RUNNING : accepted MED_MSG_RESET_NORMAL (euid==0, my_id, 2.0s deadline)
    NOMINAL_INFUSING --> RESET_RUNNING : accepted MED_MSG_RESET_NORMAL (euid==0, my_id, 2.0s deadline)
    KVO_LATCHED --> RESET_RUNNING : follow-up accepted MED_MSG_RESET_NORMAL (new my_id)

    state RESET_RUNNING {
        [*] --> CHECK_PRE
        CHECK_PRE --> ABORT_DIRECT_KVO : pre-cancelled (REQ_PENDING) or now >= deadline_ns
        CHECK_PRE --> CLEAR_VITALS : within 2.0s deadline
        CLEAR_VITALS --> ABORT_DIRECT_KVO : SET_HYPOXIA/SET_DRIFT/GET_VITALS != EOK or flags != 0
        CLEAR_VITALS --> WAIT_FRESH : readback verified (flags==0)
        WAIT_FRESH --> ABORT_DIRECT_KVO : read EIO, out-of-range, or deadline expired
        WAIT_FRESH --> PUMP_APPLY : sample (seq > chk.seq OR vitals_pid changed) in safe range
        PUMP_APPLY --> ATOMIC_DECIDE : command_pump_gen(INFUSING, cmd_gen, 2.0s deadline) returns prc
        ATOMIC_DECIDE --> COMMIT_OK : under g_lock: prc==0 & state==REQ_RUNNING & now<=deadline
        ATOMIC_DECIDE --> ABORT_PUMP_CANCEL : under g_lock: cancelled, expired, or prc!=0
    }

    COMMIT_OK --> NOMINAL_INFUSING : publish REQ_SUCCEEDED & wake main() (EOK), then attempt save_latch(0) [reply-vs-save order unguaranteed]
    ABORT_DIRECT_KVO --> KVO_LATCHED : reset_hold_kvo=1, save_latch(1), ensure_pump_kvo() [RESET_DENY if KVO ok; CMD_FAIL+pump_online=0 if failed]
    ABORT_PUMP_CANCEL --> KVO_LATCHED : reset_hold_kvo=1, save_latch(1), cancel_and_ensure_kvo(cmd_gen) [RESET_DENY or CMD_FAIL+pump_online=0]
    KVO_LATCHED --> KVO_LATCHED : regular ticks hold KVO_SAFE (auto-resume suppressed; retry on CMD_FAIL)
```

> **Note on sensor sample & latch file**: `vitals_rm` pre-populates nominal values at `seq=0`; regular supervision treats a new `vitals_pid` or initial read as live progress, and `MED_MSG_RESET_NORMAL` accepts `seq > chk.seq` **or** a `vitals_pid` change on the synthetic sample read at reset time (no sensor-version re-check at pump apply). `scripts/medvault-start.sh` deletes `/data/medvault/etc/safety_latch.state` every time the startup script is re-run.

---

## 2. Pump Generation, Apply-Point Deadline & Safe-Boot Contract (`pump_rm`)

`pump_rm` initializes in **`PUMP_MODE_KVO_SAFE` (`1.0 mL/h`)** on every start or restart. Every `INFUSING` command must supply a non-zero `request_gen` (strictly monotonic within one `pump_rm` lifetime prior to 32-bit unsigned wraparound) and a non-zero `CLOCK_MONOTONIC` **apply-point admission `deadline_ns`** (`2.0 s` for operator reset, `1.5 s` for auto-resume; `deadline_ns` gates command admission and does not auto-revoke an already-applied flow). `KVO_SAFE` and `ESTOP` commands are exempt from `deadline_ns` expiry and stale-gen rejection.

```mermaid
stateDiagram-v2
    [*] --> KVO_INIT : boot/restart in KVO_SAFE (1.0 mL/h, gen=0, active_gen=0)
    KVO_INIT --> AUTH_CHECK : DCMD_MED_SET_PUMP / DCMD_MED_CANCEL_GEN
    AUTH_CHECK --> REJECT_EACCES : euid != 0 (log AUTH_DENY)
    AUTH_CHECK --> VALIDATE_SET : euid == 0 (SET_PUMP)
    AUTH_CHECK --> APPLY_CANCEL : euid == 0 (CANCEL_GEN)

    VALIDATE_SET --> REJECT_EINVAL : invalid mode, NaN/Inf/out-of-range rate, or INFUSING with gen==0 or deadline==0
    VALIDATE_SET --> APPLY_SAFETY : mode == KVO_SAFE or ESTOP (exempt from deadline)
    VALIDATE_SET --> INFUSE_GUARD : mode == INFUSING

    INFUSE_GUARD --> REJECT_EIO : clock_gettime(CLOCK_MONOTONIC) fails
    INFUSE_GUARD --> REJECT_ETIMEDOUT : now_ns > deadline_ns (log PUMP_REJECT EXPIRED)
    INFUSE_GUARD --> REJECT_ESTALE : request_gen <= active_gen or request_gen <= last_applied_gen (log PUMP_REJECT STALE_GEN)
    INFUSE_GUARD --> APPLY_INFUSING : monotonic gen (pre-32-bit wrap) & within deadline (inc infuse_cmds, log PUMP_CMD)

    APPLY_SAFETY --> [*] : always accepted; raise active_gen if request_gen > active_gen
    APPLY_CANCEL --> [*] : raise active_gen = max(active_gen, cancel_gen); if INFUSING with last_applied_gen <= active_gen revert to KVO_SAFE
```

---

## 3. Read-Only AI Advisory, Audit Queue & `TimerTimeout()` Semantics

- **QNX `TimerTimeout()` semantics**: Per QNX OS 8.0 documentation, `TimerTimeout()` **requests a timeout for specified blocking states on the next kernel call, and the kernel clears that timer when that next kernel call returns regardless of whether it entered a blocking state**. Multi-call library routines (`open`, `devctl`, `close`) therefore do not have a guaranteed composite wall-clock upper bound, and `bounded_close` does not check `TimerTimeout()`'s return value.
- **Advisory isolation**: `advisor_poll_thread` (`SCHED_RR 10`) performs `MsgSend()` IPC outside `g_lock` (requesting a `250 ms` `TimerTimeout()`, `!= -1` check), acquires `g_lock` briefly only to publish the cached advisory snapshot (`med_safetyd:483-485`), and never feeds `med_safetyd` pump control decisions. `med_advisor` begins classifying from sample 1 (up to an 8-sample rolling window); while its receive thread executes boundary-test device I/O, unblock pulses wait until that I/O finishes.
- **Disconnect/Unblock & Audit Queue**: Both `med_safetyd` and `med_advisor` store `MsgReceive()` return values in 64-bit `rcvid_t` and call `ConnectDetach(pulse.scoid)` on `_PULSE_CODE_DISCONNECT`. `med_advisor` verifies `_NTO_MI_UNBLOCK_REQ` via `MsgInfo()` and calls `MsgError(blocked_rcvid, -1)`. `med_safetyd` uses a 64-entry drop-on-full, no-retry async queue (`audit_worker_thread`); `pump_rm` still performs synchronous audit IPC in its single dispatch loop. `blackbox_rm` retains and hash-chains the **most recent 128 received entries** in volatile RAM with kernel-verified sender PIDs (`ctp->info.pid`).

---

## 4. Steps 6c–6i Recovery & Concurrency Evidence Matrix

This table maps the **Steps 6c–6i** recovery and concurrency claims against reproducible runs of `python scripts/demo-walkthrough.py --verify` (local capture `verify-v7.log`, `SHA-256 8a9ff9c134c1f6c29da16a7f99ffc3cf8512edd13c3ab1c977b87e67f139f047`, 73 PASS / 0 FAIL) and `python scripts/demo-walkthrough.py --verify --only-6h` (local Step 6h measured-flow capture `verify-6h-v8.log`, `SHA-256 1b4c8aea18e733539bceb157ebf1ad94309d5f31b4f4f7416cc52842e99f6205`, 5 PASS / 0 FAIL, identical 6 deployed binary SHA-256s). Every row tags what is **`Verified`**, **`Code-backed`**, and **`Unverified`**.

| Step | Claim Scope | Status | Observed Evidence (`verify-v7.log` / `verify-6h-v8.log`) | Unverified / Scoped Boundary |
|---|---|---|---|---|
| **6c · Offline-sensor operator reset** | Accepted `MED_MSG_RESET_NORMAL` while `/dev/med/vitals` is offline returns HTTP `500` (`EIO`) and keeps `KVO_SAFE 1.0`; follow-up reset after recovery returns HTTP `200` and `10.0 mL/h`. | **`Verified`** (rejection + post-reset `10.0`); **`Code-backed`** (pre-reset auto-resume exclusion) | `verify-v7.log:107-117`: `slay -s STOP slm; slay -s SEGV vitals_rm` -> `vitals_online=0`, `mode=1`, HTTP `500` (`errno=5`), pump `KVO_SAFE 1.0`; after `SIGCONT`, follow-up reset -> HTTP `200`, `mode=0`, `10.0 mL/h`. | **`Unverified`**: Script does not inspect pump mode/counts *before* sending the recovery reset (auto-resume exclusion is code-backed in `med_safetyd:625-669,862-865`). Tested with `SIGSEGV` dead sensor, not `SIGSTOP`-hung sensor during reset. |
| **6d · Partial-reset sensor readback `EIO`** | Clear OK (`r_hyp=0 r_drf=0`) + readback `EIO` (`r_get=5`) returns HTTP `500`, issues `0` `INFUSING` cmds across 2.5 s of nominal vitals (direct KVO path, no `INFUSING` gen to cancel), and resumes on follow-up reset. | **`Verified`** (HTTP `500`, `0` `INFUSING` cmds, follow-up `5->6`); **`Code-backed`** (`reset_hold_kvo=1` field) | `verify-v7.log:119-138`: `FAIL_GET_AFTER_CLEAR=1` (caller-PID scoped) -> HTTP `500` (`errno=5`), blackbox `r_hyp=0 r_drf=0 r_get=5`, 2.5 s later `pid=6463510` `KVO_SAFE 1.0` `infuse_cmds: 5->5` (`PUMP_CMD` baseline `seq=10`, `0` new `INFUSING`); follow-up reset -> HTTP `200`, `infuse_cmds: 5->6`, `gen=11`. | **`Unverified`**: Script searches last 8 blackbox lines for stage string (not bound by request ID) and does not directly assert the `reset_hold_kvo` field in 6d (`Code-backed` in `med_safetyd:644-669`). |
| **6e · Delayed pump apply past `2.0 s` deadline** | Operator reset delayed past its `2.0 s` apply-point deadline is rejected at `pump_rm` (`EXPIRED`), applies `0` `INFUSING` cmds, latches `hold=1`, and resumes with fresh generation on follow-up reset. | **`Verified`** (`2.0 s` apply-point deadline); **`Unverified`** (`4.5 s` outer-wait expiry) | `verify-v7.log:140-157`: `DELAY_NEXT_INFUSE_MS=2600` (> `2000 ms`) -> HTTP `500` (`errno=260` `ETIMEDOUT`), `pump_rm` rejected `gen=13` (`EXPIRED`), `active_gen=13`, `v_on=1 p_on=1 hold=1`, `infuse_cmds: 6->6` (baseline `seq=12`, `0` new `INFUSING`); follow-up reset -> HTTP `200`, `hold=0`, `infuse_cmds: 6->7`, `gen=14 > 13`. | **`Unverified`**: Does **not** test `main()`'s `4.5 s` outer-wait expiry (`REQ_CANCELLED` returning `ETIMEDOUT` while file save & pump recovery are still undetermined). |
| **6f · Operator reset pump `SET` OK + verify `GET` `EIO`** | Post-`SET` verify `GET` `EIO` returns HTTP `500`; first direct pump query *after* HTTP `500` observed `KVO_SAFE`, `active_gen 15->16`, command seq `15 INFUSING -> 16 KVO_SAFE`, and 2.0 s latch (`hold=1`) until follow-up reset. | **`Verified`** (post-`500` `KVO_SAFE` & seq order); **`Unverified`** (pre-reply physical timestamp / `CMD_FAIL`) | `verify-v7.log:159-172`: `FAIL_GET_AFTER_INFUSE=1` -> HTTP `500` (`errno=5`); first pump read after HTTP `500` showed `KVO_SAFE 1.0`, `active_gen 15->16`, `CANCEL_GEN 16 -> KVO_SAFE`, `PUMP_CMD` seq `[(15, 'INFUSING'), (16, 'KVO_SAFE')]`, `hold=1`, `infuse_cmds: 8->8` across 2.0 s; follow-up reset -> HTTP `200`, `hold=0`, `10.0`. | **`Unverified`**: First `cat /dev/med/pump` occurred *after* HTTP `500` returned (no pre-reply timestamp instrumentation); failed compensation (`CMD_FAIL` / `pump_online=0`) not exercised. |
| **6g · Auto-resume fault arm + recurring hypoxia** | In regular cycles, a read hypoxic sample targets `KVO_SAFE`; after arming `FAIL_GET_AFTER_INFUSE=1` and re-injecting hypoxia, the observed state at the read point was `KVO_SAFE 1.0 mL/h`, and a subsequent clean clear returned `10.0 mL/h`. | **`Verified`** (observed `KVO_SAFE 1.0` at read point & clean auto-resume `10.0`); **`Unverified`** (`EIO` consumption / continuous polling) | `verify-v7.log:174-178`: Armed `FAIL_GET_AFTER_INFUSE=1`, cleared and re-injected hypoxia -> direct pump read `mode=KVO_SAFE actual=1.00` (hypoxia reason); subsequent clean clear -> `mode=0`, `10.0 mL/h`. *(Note: legacy PASS label on `verify-v7.log:177` mentions `verify-GET EIO`, which that assertion did not verify; narrowed in updated `scripts/demo-walkthrough.py`.)* | **`Unverified`**: Intermediate auto-resume `GET` `EIO` consumption, same-generation compensation sequence, and transient hypoxia occurring between 150 ms supervision reads. |
| **6h · Frozen-`seq` (`>= 1.0 s`) & `SIGSTOP`-hung sensor (regular supervision)** | During regular supervision, frozen `seq` (`STALE_KVO`) and `SIGSTOP`-hung `vitals_rm` (`slay_rc=1`) transition to `KVO_SAFE 1.00 mL/h` (`vitals_online=0`, `pump_online=1`), and unfreeze/`SIGCONT` auto-resumes `INFUSING 10.00 mL/h` (`vitals_online=1`, `pump_online=1`). | **`Verified`** (regular supervision fault KVO + measured `10.00 mL/h` recovery); **`Unverified`** (hung sensor during operator reset) | `verify-v7.log:180-187` (original snapshot KVO + `INFUSING` mode) + **`verify-6h-v8.log`** (fixed `demo-walkthrough.py --verify --only-6h`, 5/5 PASS): Frozen-seq `vitals_online=0 pump_online=1 snap_rate=1.00` & direct `KVO_SAFE actual=1.00` + `STALE_KVO`; Unfrozen `vitals_online=1 pump_online=1 snap_rate=10.00` & direct `INFUSING actual=10.00`; `SIGSTOP` (`slay_rc=1`) `snap_rate=1.00` & direct `KVO_SAFE actual=1.00`; `SIGCONT` `snap_rate=10.00` & direct `INFUSING actual=10.00`. | **`Unverified`**: `SIGSTOP`-hung `vitals_rm` during operator `MED_MSG_RESET_NORMAL` (error-path `close()` teardown without bounded timeout) and composite wall-clock upper bound on `open`/`devctl`/`close`. |
| **6i Part A · `med_safetyd` restart while `pump_rm` stays alive** | Killing `med_safetyd` while `reset_hold_kvo=1` and `pump_rm` stays alive (`PID 6463510`) restarts `med_safetyd` via SLM, restores persisted `reset_hold_kvo=1` (`LATCH_RESTORE`), issues `0` `INFUSING` cmds, and resyncs generation (`gen=28 > 27`) on follow-up reset. | **`Verified`** (persisted latch recovery + gen resync); **`Unverified`** (crash mid-save / full-stack PID continuity) | `verify-v7.log:190-192,196-199,205-207`: `pump_rm` PID unchanged `6463510`; `med_safetyd` `6471705->8654871`, `LATCH_RESTORE`, `hold=1`, `KVO_SAFE`, `infuse_cmds: 14->14` after 2.0 s; follow-up reset -> HTTP `200`, `writer=8654871`, `gen=28 > active_gen=27`, `infuse_cmds: 14->15`. | **`Unverified`**: Crash during the window between in-memory `g_lock` decision and `save_latch_state()` completion; other SLM dependents (`telemetry_httpd` declares `<SLM:depend>med_safetyd</SLM:depend>`). |
| **6i Part B · `pump_rm` failure under SLM `<SLM:depend>`** | Killing `pump_rm` while latched causes SLM to restart both `pump_rm` and dependent `med_safetyd` (`<SLM:depend>pump_rm</SLM:depend>`); new `pump_rm` boots in `KVO_SAFE` (`infuse_cmds=0`), restarted `med_safetyd` restores `reset_hold_kvo=1`, and follow-up reset issues `seq=1 gen=1 INFUSING 10.0`. | **`Verified`** (SLM co-restart + safe KVO boot); **`Unverified`** (isolated `pump_rm`-only restart) | `verify-v7.log:193-195,200-202,212-215`: `pump_rm` `6463510->8912919` (`KVO_SAFE`, `infuse_cmds=0`, `gen=0`, `active_gen=0`); dependent `med_safetyd` `8654871->8925210` logged `LATCH_RESTORE` (`hold=1`); follow-up reset -> HTTP `200`, `writer=8925210`, `PUMP_CMD seq=1 gen=1 INFUSING 10.0`, `infuse_cmds=1`. | **`Unverified`**: Isolated `pump_rm`-only restart keeping the same `med_safetyd` PID alive. |

---

## 5. Additional Concurrency & System Boundaries (`Code-backed` vs `Unverified`)

| Area | Status | Exact Implemented Behavior & Limit |
|---|---|---|
| **`4.5 s` outer-wait expiry & post-timeout cleanup** | **`Code-backed` / `Unverified`** | `main()` marks only `REQ_CANCELLED`, enqueues `RESET_DENY`, and replies `ETIMEDOUT` immediately. **The timeout reply does not wait for recovery. Stage-specific recovery may be pending, in progress, or already complete** (`ensure_pump_kvo()` in pre-pickup/sensor stages or `cancel_and_ensure_kvo(cmd_gen)` in pump stage). Exact interleaving timing is **`Unverified`**. |
| **Success reply vs latch-file save ordering** | **`Code-backed` / `Unverified`** | `watchdog_thread` broadcasts `REQ_SUCCEEDED` before `save_latch_state(0)`, and `save_latch_state` does not return write/fsync/rename errors to callers. Crash in that window is **`Unverified`**; `medvault-start.sh` deletes `safety_latch.state` on every run. |
| **Pre-acceptance reset rejections** | **`Code-backed` / `Unverified`** | `euid != 0` (`EACCES`), clock error (`EIO`), and prior-reset drain timeout (after waiting up to `4.5 s`, `EBUSY`) return before request acceptance without setting `reset_hold_kvo`. |
| **QNX `TimerTimeout()` & composite I/O** | **`Code-backed` / `Unverified`** | Applies to the next kernel call only (cleared on return regardless of blocking); composite library calls (`open`/`devctl`/`close`) have no guaranteed wall-clock bound, and `bounded_close` does not check `TimerTimeout()`'s return value. |
| **Audit queue drops & single-dispatch pump** | **`Code-backed` / `Unverified`** | `med_safetyd` 64-entry async queue drops on full without retry; `blackbox_rm` hash-chains the latest 128 **received** entries in volatile RAM; `pump_rm` retains synchronous audit IPC inside its single dispatch loop (delays pause concurrent pump requests and the 200 ms simulated volume pulse). |
| **UI display cache & external retries** | **`Code-backed` / `Unverified`** | `med_safetyd` caches last successful advisory snapshot and last read pump mode on transient read errors; `web/index.html` renders cached mode/class (mapping empty class to `NOMINAL`) without a separate `pump_online`/`reset_hold_kvo` badge; `telemetry_httpd` serves one request at a time; HTTP/script transport retries carry no external idempotent op-ID; external client unblock does not cancel an in-flight reset. |
| **Hardware, soak & multi-daemon faults** | **`Unverified`** | Physical hardware/actuator faults, persistent storage failures, simultaneous multi-daemon crashes, exact `cpu_storm` overlap duration inside the recorded video, and long-duration soak tests are outside the verified scope. |

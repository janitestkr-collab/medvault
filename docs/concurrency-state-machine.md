# MedVault Concurrency, Recovery & Evidence Matrix

This document describes the implemented supervision, timeout, late-reply, cancellation, stale-sensor, and restart-recovery state machines across `med_safetyd`, `pump_rm`, and `med_advisor` running on **QNX OS 8.0** in QEMU, followed by a line-by-line claim-to-evidence cross-reference against `scripts/demo-walkthrough.py --verify` (`verify-v7.log`, 73 PASS / 0 FAIL).

---

## 1. Unified Watchdog & Operator-Reset State Machine (`med_safetyd`)

`watchdog_thread` (`SCHED_FIFO 30`) is the sole owner of `g_vitals_fd` and `g_pump_fd`, computes **one desired mode per regular cycle** against the pump state, and decides each operator reset's in-memory outcome (`REQ_SUCCEEDED` vs `REQ_CANCELLED`/`REQ_FAILED`) atomically under `g_lock` (with `/dev/med/blackbox` and `secpol.bin` I/O offloaded to `audit_worker_thread`, `SCHED_RR 9`).

Three distinct KVO/recovery paths exist and must not be conflated:
1. **Regular Supervision Temporary KVO (`KVO_FAULT`)**: When `/dev/med/vitals` is offline/timed out (`FAULT_KVO`), `seq` stops advancing for `>= 1.0 s` (`STALE_KVO`), or `SpO2`/`HR` is out of range (`HYPOXIA_KVO`), `watchdog_thread` commands `KVO_SAFE`, verifies via `DCMD_MED_GET_PUMP` (or marks `pump_online = 0` / logs `CMD_FAIL` and retries), and **automatically resumes `INFUSING 10.0 mL/h`** (`1.5 s` apply-point deadline) once live in-range vitals return and `reset_hold_kvo == 0`.
2. **Auto-Resume Failure Compensation**: If an automatic resume `SET` or verify `GET` fails, `watchdog_thread` attempts `cancel_and_ensure_kvo(cmd_gen)` (`DCMD_MED_CANCEL_GEN` + `KVO_SAFE` verify) and retries on subsequent normal cycles; it does **not** set `reset_hold_kvo = 1`. If compensation fails both attempts, `pump_online` is set to `0` (`CMD_FAIL`, pump state unconfirmed) and later ticks reconcile desired mode without retaining the original cancelled generation.
3. **Failed Operator `MED_MSG_RESET_NORMAL` Latch (`KVO_LATCHED`)**: Only a failed/expired/cancelled operator reset (`2.0 s` apply-point deadline) sets `reset_hold_kvo = 1` (saved to `/data/medvault/etc/safety_latch.state` immediately after the in-memory `g_lock` decision) and suppresses automatic nominal resume until a subsequent `MED_MSG_RESET_NORMAL` verifies cleanly.
   - On a **sensor-stage failure** (offline sensor, clear/readback failure, out-of-range sample, or pre-apply expiry), no `INFUSING` command generation was issued, so `med_safetyd` verifies/commands `KVO_SAFE` directly (no `DCMD_MED_CANCEL_GEN`) and replies `EIO` (sensor error) or `ETIMEDOUT` (expiry).
   - On a **pump-stage failure** (`command_pump_gen` failure/expiry or post-`SET` verify `GET` error) during normal watchdog completion, `watchdog_thread` runs `cancel_and_ensure_kvo(cmd_gen)` before waking `main()` to reply.
   - On **`main()`'s `4.5 s` outer-wait expiry**, `main()` publishes `REQ_CANCELLED` under `g_lock` and **replies `ETIMEDOUT` immediately** while `watchdog_thread` runs `cancel_and_ensure_kvo()` asynchronously afterward (so at reply time, KVO recovery may still be in progress or unconfirmed).

```mermaid
stateDiagram-v2
    [*] --> KVO_BOOT : pump_rm boots in KVO_SAFE; med_safetyd loads safety_latch.state & syncs gen from pump_rm

    KVO_BOOT --> KVO_LATCHED : persisted reset_hold_kvo==1
    KVO_BOOT --> NOMINAL_INFUSING : reset_hold_kvo==0 & live in-range vitals -> 1.5s-deadline INFUSING verified

    NOMINAL_INFUSING --> KVO_FAULT : offline/timeout (FAULT_KVO), seq>=1.0s stall (STALE_KVO), or out-of-range vitals -> KVO_SAFE requested/verified
    KVO_FAULT --> NOMINAL_INFUSING : live in-range vitals & reset_hold_kvo==0 -> auto-resume 1.5s-deadline INFUSING verified
    KVO_FAULT --> KVO_FAULT : auto-resume SET/GET fails -> CANCEL_GEN + KVO verify (or CMD_FAIL/unconfirmed); retries next tick (no latch)

    KVO_FAULT --> RESET_RUNNING : MED_MSG_RESET_NORMAL (euid==0, my_id, 2.0s deadline)
    NOMINAL_INFUSING --> RESET_RUNNING : MED_MSG_RESET_NORMAL (euid==0, my_id, 2.0s deadline)
    KVO_LATCHED --> RESET_RUNNING : follow-up MED_MSG_RESET_NORMAL (new my_id)

    state RESET_RUNNING {
        [*] --> CHECK_PRE
        CHECK_PRE --> ABORT_SENSOR : pre-cancelled or now >= deadline_ns
        CHECK_PRE --> CLEAR_VITALS : within 2.0s deadline
        CLEAR_VITALS --> ABORT_SENSOR : SET_HYPOXIA/SET_DRIFT/GET_VITALS != EOK or flags != 0
        CLEAR_VITALS --> WAIT_FRESH : readback verified (flags==0)
        WAIT_FRESH --> ABORT_SENSOR : read EIO, out-of-range, or deadline expired
        WAIT_FRESH --> PUMP_APPLY : sample (seq > chk.seq OR vitals_pid changed) in safe range
        PUMP_APPLY --> ATOMIC_DECIDE : command_pump_gen(INFUSING, cmd_gen, 2.0s deadline) returns prc
        ATOMIC_DECIDE --> COMMIT_OK : under g_lock: prc==0 & state==REQ_RUNNING & now<=deadline
        ATOMIC_DECIDE --> ABORT_PUMP : under g_lock: cancelled, expired, or prc!=0
    }

    COMMIT_OK --> NOMINAL_INFUSING : atomic REQ_SUCCEEDED, reset_hold_kvo=0, save_latch(0), reply EOK (HTTP 200)
    ABORT_SENSOR --> KVO_LATCHED : reset_hold_kvo=1, save_latch(1), KVO_SAFE verify (no INFUSING gen to cancel), reply EIO/ETIMEDOUT
    ABORT_PUMP --> KVO_LATCHED : reset_hold_kvo=1, save_latch(1), CANCEL_GEN(cmd_gen) + KVO verify (or CMD_FAIL/unconfirmed)
    KVO_LATCHED --> KVO_LATCHED : regular ticks hold KVO_SAFE (auto-resume suppressed; retry on CMD_FAIL)
```

> **Note on `4.5 s` outer-wait timeout (`main()`)**: If `main()`'s `4.5 s` timed wait on `g_reset_cv` expires before `watchdog_thread` completes, `main()` sets `REQ_CANCELLED` under `g_lock` and returns `ETIMEDOUT` immediately without waiting for `cancel_and_ensure_kvo()` to finish; `watchdog_thread` subsequently observes `REQ_CANCELLED` under `g_lock`, latches `reset_hold_kvo = 1`, and performs `cancel_and_ensure_kvo()` asynchronously.

> **Note on sensor sample & pump read semantics**: `vitals_rm` pre-populates nominal values at `seq=0`; regular supervision treats a new `vitals_pid` or initial read as live progress, and `MED_MSG_RESET_NORMAL` accepts `seq > chk.seq` **or** a `vitals_pid` change on the synthetic sample read at reset time (without re-checking sensor version across pump apply). If a regular-tick `DCMD_MED_GET_PUMP` fails, `watchdog_thread` still attempts the desired pump command and verifies the result via `SET` + `GET` readback (mode and generation). `save_latch_state()` writes `/data/medvault/etc/safety_latch.state` right after the in-memory `g_lock` decision; a crash in that narrow window recovers the last persisted file value, and `scripts/medvault-start.sh` deletes `safety_latch.state` whenever the full-stack startup script is re-run.

---

## 2. Pump Generation, Apply-Point Deadline & Safe-Boot Contract (`pump_rm`)

`pump_rm` initializes in **`PUMP_MODE_KVO_SAFE` (`1.0 mL/h`)** on every start or restart. Every `INFUSING` command must supply a non-zero `request_gen` (strictly monotonic within one `pump_rm` lifetime prior to 32-bit unsigned wraparound) and a non-zero `CLOCK_MONOTONIC` **apply-point admission `deadline_ns`** (`2.0 s` for operator reset, `1.5 s` for auto-resume; `deadline_ns` gates command admission and is not a lease that auto-revokes an already-applied flow). `KVO_SAFE` and `ESTOP` commands are exempt from `deadline_ns` expiry checks.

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

## 3. Read-Only AI Advisory, Audit Queue & Disconnect/Unblock Handling

- `advisor_poll_thread` (`SCHED_RR 10`) runs outside `g_lock`, requests a `250 ms` `TimerTimeout()` (`!= -1` check; skips `MsgSend` on error), caches the last successful advisory snapshot, and reconnects on error/timeout without blocking `watchdog_thread`.
- `med_advisor` begins classifying from sample 1 (up to an 8-sample rolling window). Both `med_safetyd` and `med_advisor` store `MsgReceive()` return values in 64-bit `rcvid_t` and call `ConnectDetach(pulse.scoid)` on `_PULSE_CODE_DISCONNECT`.
- `med_advisor` handles `_PULSE_CODE_UNBLOCK`, `_PULSE_CODE_UNBLOCK_RESTART`, and `_PULSE_CODE_UNBLOCK_TIMER` via full-width `sival_ptr`, verifies `(uinfo.flags & _NTO_MI_UNBLOCK_REQ) != 0` via `MsgInfo()`, and calls `MsgError(blocked_rcvid, -1)` (note: while its single receive thread is blocked in boundary-test device I/O, unblock pulses wait until that I/O finishes).
- `med_safetyd` offloads audit writes to `audit_worker_thread` via a 64-entry async queue (drops new events if full and does not retry failed appends); `pump_rm` still calls synchronous audit IPC inside its single dispatch loop. `blackbox_rm` retains and hash-chains the **most recent 128 received entries** in volatile RAM using the kernel-authenticated sender PID (`ctp->info.pid`).

---

## 4. Claim-to-Evidence Cross-Reference Matrix (`verify-v7.log` Steps 6c–6i)

Every public claim in [`README.md`](../README.md), `update-draft.md`, and Sections 1–3 above is mapped below to the exact observed evidence in `verify-v7.log` (`SHA-256 8a9ff9c134c1f6c29da16a7f99ffc3cf8512edd13c3ab1c977b87e67f139f047`, 73 PASS / 0 FAIL on commit `65366de`) and explicit unverified boundaries.

| Step & Scenario | Public Claim Scope (`README.md` / `update-draft.md` / State Machine) | Exact Observed Evidence (`verify-v7.log`) | Unverified / Scoped Boundary |
|---|---|---|---|
| **6c · Offline-sensor operator reset** | `MED_MSG_RESET_NORMAL` while `/dev/med/vitals` is offline fails closed with HTTP `500` (`EIO`), keeps `KVO_SAFE`, and resumes `10.0 mL/h` only on follow-up reset after recovery. | Lines 107–117: `slay -s STOP slm; slay -s SEGV vitals_rm` -> `vitals_online=0`, `mode=1`, HTTP `500` (`errno=5`), pump stayed `KVO_SAFE 1.0 mL/h`; after `SIGCONT`, follow-up reset returned HTTP `200`, `mode=0`, `10.0 mL/h`. | Tested with dead (`SIGSEGV`) `vitals_rm`, not `SIGSTOP`-hung `vitals_rm` during operator reset (see 6h boundary below). |
| **6d · Partial-reset sensor readback `EIO`** | If clearing synthetic flags succeeds (`r_hyp=0 r_drf=0`) but readback returns `EIO` (`r_get=5`), `med_safetyd` latches `reset_hold_kvo=1`, issues `0` `INFUSING` cmds (no `INFUSING` gen to cancel), logs `RESET_DENY`, and resumes only on a clean follow-up reset. | Lines 119–138: `FAIL_GET_AFTER_CLEAR=1` (scoped to caller PID) -> HTTP `500` (`errno=5`), blackbox logged `r_hyp=0 r_drf=0 r_get=5`, sensor returned nominal (`spo2=98`), pump stayed `KVO_SAFE 1.0` after 2.5 s (`pid=6463510`, `infuse_cmds: 5 -> 5`, `PUMP_CMD` baseline `seq=10` with `0` new `INFUSING`); follow-up reset -> HTTP `200`, `infuse_cmds: 5 -> 6`, `gen=11`. | `EIO` injection is scoped to the clearing caller PID; test searches the last 8 blackbox entries for the stage string rather than binding by request ID. |
| **6e · Delayed pump apply past `2.0 s` reset deadline** | An operator reset whose pump apply is delayed past its `2.0 s` `CLOCK_MONOTONIC` deadline is rejected at `pump_rm` apply time (`PUMP_REJECT EXPIRED`), applies `0` `INFUSING` cmds, latches `reset_hold_kvo=1`, and allows a fresh follow-up reset with higher generation. | Lines 140–157: `DELAY_NEXT_INFUSE_MS=2600` (> `2000 ms`) -> HTTP `500` (`errno=260` `ETIMEDOUT`), `pump_rm` rejected `gen=13` (`EXPIRED`), `active_gen=13`, `v_on=1 p_on=1 hold=1`, `infuse_cmds: 6 -> 6` (baseline `seq=12`, `0` new `INFUSING`); follow-up reset -> HTTP `200`, `hold=0`, `infuse_cmds: 6 -> 7`, `gen=14 > active_gen=13`. | Tests the **`2.0 s` apply-point deadline**, **not** `main()`'s `4.5 s` outer-wait expiry (`REQ_CANCELLED` returning `ETIMEDOUT` before async `cancel_and_ensure_kvo()` finishes). |
| **6f · Operator reset pump `SET` OK + verify `GET` `EIO`** | When `DCMD_MED_SET_PUMP(INFUSING)` succeeds but the verification `DCMD_MED_GET_PUMP` fails with `EIO`, normal watchdog abort calls `cancel_and_ensure_kvo(cmd_gen)` before waking `main()`, latches `reset_hold_kvo=1`, and holds `KVO_SAFE` until a follow-up reset. | Lines 159–172: `FAIL_GET_AFTER_INFUSE=1` -> HTTP `500` (`errno=5`); **first pump query after HTTP `500`** observed `KVO_SAFE 1.0`, `active_gen: 15 -> 16`, reason `CANCEL_GEN 16 -> KVO_SAFE`, `PUMP_CMD` order `[(15, 'INFUSING'), (16, 'KVO_SAFE')]`, `hold=1`, stayed `KVO_SAFE` across 2.0 s (`infuse_cmds: 8 -> 8`); follow-up reset -> HTTP `200`, `hold=0`, `10.0 mL/h`. | First `cat /dev/med/pump` check ran **after** HTTP `500` returned (did not instrument pre-reply timestamp ordering); does not cover `4.5 s` outer-wait expiry or failed compensation (`CMD_FAIL` / unconfirmed pump state). |
| **6g · Auto-resume fault arm + recurring hypoxia** | Unified single-desired-mode supervision never skips `KVO_SAFE` on recurring hypoxia after an auto-resume window, and auto-resumes `10.0 mL/h` on a subsequent clean hypoxia clear (without operator reset). | Lines 174–178: Entered hypoxia `KVO_SAFE`, armed `FAIL_GET_AFTER_INFUSE=1`, cleared and re-injected hypoxia -> observed `mode=KVO_SAFE (1.0 mL/h)`; subsequent clean hypoxia clear auto-resumed `INFUSING 10.0 mL/h`. | Did **not** assert whether that specific auto-resume `GET` consumed the injected `EIO` or verify that generation's compensating `CANCEL_GEN` sequence. |
| **6h · Frozen-`seq` (`>= 1.0 s`) & `SIGSTOP`-hung sensor (regular supervision)** | During regular supervision, both a `>= 1.0 s` frozen `seq` (`STALE_KVO`) and a `SIGSTOP`-hung `vitals_rm` (`TimerTimeout`) transition to temporary `KVO_SAFE 1.0 mL/h` (`vitals_online=0`) and **auto-resume `10.0 mL/h`** once live vitals return (without operator reset). | Lines 180–187: `FREEZE_SEQ=1` -> `vitals_online=0`, `mode=1`, `rate=1.0`, blackbox `STALE_KVO`; unfreeze -> `vitals_online=1`, `10.0 mL/h`. `slay -s STOP vitals_rm` (`slay_rc=1`) -> `vitals_online=0`, `mode=1`, `rate=1.0`; `SIGCONT` -> `vitals_online=1`, `10.0 mL/h`. | Covers **regular supervision** (which retains FD on read timeout). Operator-reset error teardown (`close()` on non-normal reset error paths) with a `SIGSTOP`-hung sensor is **unverified**. |
| **6i Part A · `med_safetyd` solo restart while latched** | Killing `med_safetyd` while `reset_hold_kvo=1` and `pump_rm` stays alive restarts `med_safetyd` via SLM, restores `reset_hold_kvo=1` from `/data/medvault/etc/safety_latch.state`, issues `0` `INFUSING` cmds, resyncs generation from live `pump_rm`, and resumes on follow-up reset. | Lines 190–192, 196–199, 205–207: `pump_rm` PID stayed `6463510`; `med_safetyd` restarted `6471705 -> 8654871`, logged `LATCH_RESTORE`, kept `hold=1` & `KVO_SAFE` after 2.0 s (`infuse_cmds: 14 -> 14`); follow-up reset -> HTTP `200`, `writer=8654871`, `gen=28 > active_gen=27`, `infuse_cmds: 14 -> 15`. | Crash in the narrow window between in-memory `g_lock` decision and `save_latch_state()` file write is unverified; `scripts/medvault-start.sh` deletes the file on every run. |
| **6i Part B · `pump_rm` failure under SLM `<SLM:depend>`** | When `pump_rm` is killed while latched, SLM restarts both `pump_rm` and dependent `med_safetyd` (`<SLM:depend>pump_rm</SLM:depend>` in `qnx_config/slm_config.xml`); the new `pump_rm` boots directly in `KVO_SAFE (1.0 mL/h)` (`infuse_cmds=0`), restarted `med_safetyd` restores `reset_hold_kvo=1`, and follow-up reset issues `gen=1 INFUSING 10.0`. | Lines 193–195, 200–202, 212–215: `pump_rm` restarted `6463510 -> 8912919` (`mode=KVO_SAFE`, `infuse_cmds=0`, `gen=0`, `active_gen=0`); dependent `med_safetyd` also restarted `8654871 -> 8925210` and logged `LATCH_RESTORE` (`hold=1`); follow-up reset -> HTTP `200`, `writer=8925210`, `PUMP_CMD seq=1 gen=1 INFUSING 10.0`, `infuse_cmds=1`. | An **isolated `pump_rm`-only restart** keeping the same `med_safetyd` PID alive was **not** observed/verified because SLM restarts dependent `med_safetyd`. |

> **Scope Note**: Under QNX OS 8.0 semantics, `TimerTimeout()` applies to the next blocking kernel call and depends on server unblock behavior and host/QEMU TCG CPU scheduling; it does not prove hard worst-case real-time latency bounds. See **Assumptions and Known Limitations** in [`README.md`](../README.md).

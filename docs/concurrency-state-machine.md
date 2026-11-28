# MedVault Concurrency & Reset State Machine

This document describes the implemented timeout, late-reply, cancellation, retry, stale-sensor, and restart-recovery paths across `med_safetyd`, `pump_rm`, and `med_advisor` running on **QNX OS 8.0** in QEMU.

---

## 1. Unified Watchdog & Atomic Reset State Machine (`med_safetyd`)

`watchdog_thread` (`SCHED_FIFO 30`) is the sole owner of `g_vitals_fd` and `g_pump_fd`, computes **one desired mode per regular cycle** against the verified pump state, and decides each reset's final outcome (`REQ_SUCCEEDED` vs `REQ_CANCELLED`/`REQ_FAILED`) atomically under `g_lock` (with audit I/O offloaded to `audit_worker_thread`).

```mermaid
stateDiagram-v2
    [*] --> KVO_BOOT : pump_rm starts in KVO_SAFE; med_safetyd loads safety_latch.state & syncs gen from pump_rm

    KVO_BOOT --> KVO_LATCHED : persisted reset_hold_kvo==1
    KVO_BOOT --> NOMINAL_INFUSING : reset_hold_kvo==0 & live fresh in-range vitals -> verified INFUSING

    NOMINAL_INFUSING --> KVO_FAULT : vitals offline/timeout, seq stalled (>=1.0s), or SpO2/HR out of range -> KVO_SAFE
    KVO_FAULT --> NOMINAL_INFUSING : live fresh in-range vitals & reset_hold_kvo==0 -> deadline-bounded INFUSING verified
    KVO_FAULT --> KVO_FAULT : auto-resume SET/GET fails -> DCMD_MED_CANCEL_GEN + KVO_SAFE verify (retries next tick)

    KVO_FAULT --> RESET_RUNNING : MED_MSG_RESET_NORMAL (euid==0, my_id)
    NOMINAL_INFUSING --> RESET_RUNNING : MED_MSG_RESET_NORMAL (euid==0, my_id)
    KVO_LATCHED --> RESET_RUNNING : follow-up MED_MSG_RESET_NORMAL (new my_id)

    state RESET_RUNNING {
        [*] --> CHECK_PRE
        CHECK_PRE --> ABORT_LATCH : pre-cancelled or now >= deadline_ns
        CHECK_PRE --> CLEAR_VITALS : within deadline
        CLEAR_VITALS --> ABORT_LATCH : SET_HYPOXIA/SET_DRIFT/GET_VITALS != EOK or flags != 0
        CLEAR_VITALS --> WAIT_FRESH : readback verified (flags==0)
        WAIT_FRESH --> ABORT_LATCH : fresh read EIO, out-of-range, or deadline expired
        WAIT_FRESH --> PUMP_APPLY : fresh sample (seq > chk.seq) in safe range
        PUMP_APPLY --> ATOMIC_DECIDE : command_pump_gen(INFUSING, cmd_gen, deadline_ns) returns prc
        ATOMIC_DECIDE --> COMMIT_OK : under g_lock: prc==0 & state==REQ_RUNNING & now<=deadline
        ATOMIC_DECIDE --> ABORT_CANCEL_KVO : under g_lock: cancelled, expired, or prc!=0
    }

    COMMIT_OK --> NOMINAL_INFUSING : atomic REQ_SUCCEEDED, reset_hold_kvo=0, save_latch(0), reply EOK (HTTP 200)
    ABORT_LATCH --> KVO_LATCHED : reset_hold_kvo=1, save_latch(1), KVO_SAFE verify, reply EIO/ETIMEDOUT
    ABORT_CANCEL_KVO --> KVO_LATCHED : reset_hold_kvo=1, save_latch(1), CANCEL_GEN(cmd_gen) + KVO_SAFE verify (active_gen>=cmd_gen)
    KVO_LATCHED --> KVO_LATCHED : regular ticks hold KVO_SAFE (auto-resume suppressed; retry on CMD_FAIL)
```

---

## 2. Pump Generation, Apply-Point Deadline & Safe-Boot Contract (`pump_rm`)

`pump_rm` initializes in **`PUMP_MODE_KVO_SAFE` (`1.0 mL/h`)** on every start or restart. Every `INFUSING` command must supply a non-zero `request_gen` and non-zero `CLOCK_MONOTONIC` `deadline_ns`.

```mermaid
stateDiagram-v2
    [*] --> KVO_INIT : boot/restart in KVO_SAFE (1.0 mL/h, gen=0, active_gen=0)
    KVO_INIT --> AUTH_CHECK : DCMD_MED_SET_PUMP / DCMD_MED_CANCEL_GEN
    AUTH_CHECK --> REJECT_EACCES : euid != 0 (log AUTH_DENY)
    AUTH_CHECK --> VALIDATE_SET : euid == 0 (SET_PUMP)
    AUTH_CHECK --> APPLY_CANCEL : euid == 0 (CANCEL_GEN)

    VALIDATE_SET --> REJECT_EINVAL : invalid mode, NaN/Inf/out-of-range rate, or INFUSING with gen==0 or deadline==0
    VALIDATE_SET --> APPLY_SAFETY : mode == KVO_SAFE or ESTOP
    VALIDATE_SET --> INFUSE_GUARD : mode == INFUSING

    INFUSE_GUARD --> REJECT_EIO : clock_gettime(CLOCK_MONOTONIC) fails
    INFUSE_GUARD --> REJECT_ETIMEDOUT : now_ns > deadline_ns (log PUMP_REJECT EXPIRED)
    INFUSE_GUARD --> REJECT_ESTALE : request_gen <= active_gen or request_gen <= last_applied_gen (log PUMP_REJECT STALE_GEN)
    INFUSE_GUARD --> APPLY_INFUSING : valid strict monotonic gen & within deadline (inc infuse_cmds, log PUMP_CMD)

    APPLY_SAFETY --> [*] : always accepted; raise active_gen if request_gen > active_gen
    APPLY_CANCEL --> [*] : raise active_gen = max(active_gen, cancel_gen); if INFUSING with last_applied_gen <= active_gen revert to KVO_SAFE
```

---

## 3. Read-Only AI Advisory & Disconnect/Unblock Handling (`med_advisor` & `med_safetyd`)

- `advisor_poll_thread` (`SCHED_RR 10`) runs outside `g_lock`, requests a `250 ms` `TimerTimeout()` (`!= -1` check; skips `MsgSend` on error), and reconnects on error/timeout without blocking `watchdog_thread`.
- Both `med_safetyd` and `med_advisor` store `MsgReceive()` return values in 64-bit `rcvid_t` and call `ConnectDetach(pulse.scoid)` on `_PULSE_CODE_DISCONNECT`.
- `med_advisor` handles `_PULSE_CODE_UNBLOCK`, `_PULSE_CODE_UNBLOCK_RESTART`, and `_PULSE_CODE_UNBLOCK_TIMER` via full-width `sival_ptr`, verifies `(uinfo.flags & _NTO_MI_UNBLOCK_REQ) != 0` via `MsgInfo()`, and calls `MsgError(blocked_rcvid, -1)` so the kernel delivers its saved unblock reason.

---

## 4. Verified Paths vs Scoped Boundaries

| Path | Implemented Mechanism | Automated QNX 8.0 Test Coverage |
|---|---|---|
| **Offline sensor reset** | `bounded_open`/`bounded_devctl` fails -> `reset_hold_kvo=1`, KVO verified, `RESET_DENY` | Step 6c (`slay -s STOP slm; slay -s SEGV vitals_rm`) |
| **Partial sensor reset (clear OK, readback EIO)** | `watchdog_thread` checks all 3 devctls -> `reset_hold_kvo=1`, KVO verified, logs `r_hyp=0 r_drf=0 r_get=5` | Step 6d (`FAIL_GET_AFTER_CLEAR=1` scoped to caller PID; `0` `INFUSING` cmds; validated `slog2`) |
| **Delayed pump apply past reset deadline** | `TimerTimeout` + apply-point `now > deadline_ns` (`PUMP_REJECT EXPIRED`) + `CANCEL_GEN` + atomic `g_lock` decision | Step 6e (`DELAY_NEXT_INFUSE_MS=2600` > `2000 ms`; `0` `INFUSING` cmds; follow-up gen > `active_gen`) |
| **Pump SET OK + verify GET EIO (reset & auto-resume)** | `cancel_and_ensure_kvo(cmd_gen)` verifies `mode==KVO_SAFE` & `active_gen>=cmd_gen`; unified desired-mode reconciliation never skips recurring hypoxia | Step 6f (reset path) & Step 6g (auto-resume + recurring hypoxia) |
| **Frozen-`seq` or `SIGSTOP`-hung sensor** | 1.0 s `seq` progress check (`STALE_KVO`) + 350 ms `TimerTimeout` on vitals open/devctl; async `audit_worker_thread` | Step 6h (`FREEZE_SEQ=1` and `slay -s STOP vitals_rm`) |
| **`med_safetyd` or `pump_rm` solo restart during latch** | `pump_rm` boots in `KVO_SAFE`; `med_safetyd` persists `safety_latch.state` and resyncs `g_pump_cmd_gen` from live `pump_rm` | Step 6i (`slay -s SEGV med_safetyd` & `slay -s SEGV pump_rm` while latched; `0` `INFUSING` cmds) |

> **Scope Note**: Under QNX OS 8.0 semantics, `TimerTimeout()` applies to the next blocking kernel call and depends on server unblock behavior and host/QEMU scheduling; it does not prove hard worst-case real-time latency bounds. See the **Assumptions and Known Limitations** section in [`README.md`](../README.md).

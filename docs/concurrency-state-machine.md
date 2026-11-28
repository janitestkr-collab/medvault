# MedVault Concurrency & Reset State Machine

This document specifies the timeout, late-reply, cancellation, retry, and fault-recovery paths across `med_safetyd`, `pump_rm`, and `med_advisor` running on **QNX OS 8.0**.

---

## 1. End-to-End Reset & Interlock State Machine (`med_safetyd`)

`watchdog_thread` (`SCHED_FIFO 30`) is the **sole owner** of `g_vitals_fd` and `g_pump_fd`, the sole actuator writer, and the single authority that clears `reset_hold_kvo` and commands `PUMP_MODE_INFUSING`.

```mermaid
stateDiagram-v2
    [*] --> NOMINAL_INFUSING : startup (reset_hold_kvo=0)

    NOMINAL_INFUSING --> FAULT_KVO : vitals offline (devctl != EOK) -> KVO_SAFE verified
    NOMINAL_INFUSING --> HYPOXIA_KVO : SpO2 < 90 or HR out of range -> KVO_SAFE verified
    FAULT_KVO --> NOMINAL_INFUSING : vitals_rm returns in-range & reset_hold_kvo==0
    HYPOXIA_KVO --> NOMINAL_INFUSING : vitals return in-range & reset_hold_kvo==0

    FAULT_KVO --> RESET_IN_PROGRESS : MED_MSG_RESET_NORMAL (euid==0, my_id)
    HYPOXIA_KVO --> RESET_IN_PROGRESS : MED_MSG_RESET_NORMAL (euid==0, my_id)
    NOMINAL_INFUSING --> RESET_IN_PROGRESS : MED_MSG_RESET_NORMAL (euid==0, my_id)
    KVO_LATCHED --> RESET_IN_PROGRESS : follow-up MED_MSG_RESET_NORMAL (new my_id)

    state RESET_IN_PROGRESS {
        [*] --> CHECK_DEADLINE
        CHECK_DEADLINE --> ABORT_KVO : cancelled or now >= deadline_ns
        CHECK_DEADLINE --> CLEAR_VITALS : within deadline
        CLEAR_VITALS --> ABORT_KVO : SET_HYPOXIA/SET_DRIFT/GET_VITALS != EOK or flags != 0
        CLEAR_VITALS --> WAIT_FRESH_SAMPLE : readback verified (flags==0)
        WAIT_FRESH_SAMPLE --> ABORT_KVO : fresh read EIO, out-of-range, or deadline expired
        WAIT_FRESH_SAMPLE --> PUMP_SET_GET : fresh sample (seq > chk.seq) in safe range
        PUMP_SET_GET --> ABORT_CANCEL_KVO : SET failed/ETIMEDOUT/ESTALE, GET verify failed, or cancelled/late
        PUMP_SET_GET --> COMMIT_NOMINAL : SET==EOK & GET mode==INFUSING & last_applied_gen==cmd_gen & !cancelled & now<=deadline
    }

    COMMIT_NOMINAL --> NOMINAL_INFUSING : reset_hold_kvo=0, log RESET, reply EOK (HTTP 200)
    ABORT_KVO --> KVO_LATCHED : reset_hold_kvo=1, verify KVO_SAFE, log RESET_DENY/CMD_FAIL, reply EIO/ETIMEDOUT
    ABORT_CANCEL_KVO --> KVO_LATCHED : reset_hold_kvo=1, DCMD_MED_CANCEL_GEN(cmd_gen) + KVO_SAFE verify BEFORE reply
    KVO_LATCHED --> KVO_LATCHED : regular ticks hold KVO_SAFE (auto-resume suppressed; retry on CMD_FAIL)
```

---

## 2. Pump Command Generation & Apply-Point Guard (`pump_rm`)

Every `DCMD_MED_SET_PUMP` carries a monotonic `request_gen` and `CLOCK_MONOTONIC` `deadline_ns` (both zero for unconditional safety fallbacks).

```mermaid
stateDiagram-v2
    [*] --> AUTH_CHECK : DCMD_MED_SET_PUMP / DCMD_MED_CANCEL_GEN
    AUTH_CHECK --> REJECT_EACCES : euid != 0 (log AUTH_DENY)
    AUTH_CHECK --> CLAMP_CHECK : euid == 0 (SET_PUMP)
    AUTH_CHECK --> APPLY_CANCEL : euid == 0 (CANCEL_GEN)

    CLAMP_CHECK --> REJECT_EINVAL : rate < 0 or rate > 25.0 (log CLAMP_BLOCK)
    CLAMP_CHECK --> APPLY_SAFETY : mode == KVO_SAFE or ESTOP
    CLAMP_CHECK --> INFUSE_GUARD : mode == INFUSING

    INFUSE_GUARD --> REJECT_ETIMEDOUT : deadline_ns != 0 and now > deadline_ns (log PUMP_REJECT EXPIRED)
    INFUSE_GUARD --> REJECT_ESTALE : request_gen != 0 and request_gen <= active_gen (log PUMP_REJECT STALE_GEN)
    INFUSE_GUARD --> APPLY_INFUSING : valid generation and within deadline (inc infuse_cmds, log PUMP_CMD)

    APPLY_SAFETY --> [*] : always accepted; raise active_gen if request_gen > active_gen
    APPLY_CANCEL --> [*] : raise active_gen = max(active_gen, cancel_gen); if INFUSING with gen <= active_gen revert to KVO_SAFE
```

---

## 3. Read-Only AI Advisory & Unblock Path (`med_safetyd::advisor_poll_thread` <-> `med_advisor`)

```mermaid
stateDiagram-v2
    [*] --> POLL_CONNECT : SCHED_RR 10 (no g_lock held during IPC)
    POLL_CONNECT --> ARM_TIMEOUT : name_open(medvault_advisor) >= 0
    ARM_TIMEOUT --> POLL_SLEEP : TimerTimeout(250 ms) == -1 (skip MsgSend)
    ARM_TIMEOUT --> MSG_SEND : TimerTimeout(250 ms) != -1 (0 or prior flags)
    MSG_SEND --> UPDATE_CACHE : MsgSend == EOK -> brief g_lock copy to g_latest_adv
    MSG_SEND --> RECONNECT : MsgSend == -1 (ETIMEDOUT / disconnect) -> name_close & retry next cycle
    UPDATE_CACHE --> POLL_SLEEP
    RECONNECT --> POLL_SLEEP
    POLL_SLEEP --> POLL_CONNECT : usleep(200 ms)
```

Inside `med_advisor` (`UID 1001`, 64-bit `rcvid_t`):
- Regular `MED_MSG_GET_SNAPSHOT` copies `g_adv` under `g_lock` and replies immediately (`MsgReply`).
- On `_PULSE_CODE_UNBLOCK`, `_PULSE_CODE_UNBLOCK_RESTART`, or `_PULSE_CODE_UNBLOCK_TIMER`, `med_advisor` extracts the full 64-bit `rcvid_t` from `msg.pulse.value.sival_ptr`, calls `MsgInfo(blocked_rcvid, &uinfo)`, verifies `(uinfo.flags & _NTO_MI_UNBLOCK_REQ) != 0`, and calls `MsgError(blocked_rcvid, -1)` so the kernel delivers its saved unblock reason (`ETIMEDOUT` or `EINTR`). Stale pulses for already-replied messages fail `MsgInfo()` cleanly and are ignored.

---

## 4. Timeout, Late-Reply, Cancellation & Retry Transition Table

| Scenario | Trigger | Exact Handling | Pump State & Command History | Caller / UI Result |
|---|---|---|---|---|
| **Offline sensor reset** | `/dev/med/vitals` closed during `MED_MSG_RESET_NORMAL` | `watchdog_thread` fails `open`/`devctl`, latches `reset_hold_kvo = 1`, verifies `KVO_SAFE`, logs `RESET_DENY` | Stays `KVO_SAFE 1.0 mL/h`; `0` `INFUSING` cmds | HTTP `500` (`EIO`); UI shows `OFFLINE (LAST SAMPLE)` |
| **Partial sensor reset (clear OK, readback EIO)** | `SET_HYPOXIA(0)` + `SET_DRIFT(0)` succeed, `GET_VITALS` returns `EIO` | `watchdog_thread` latches `reset_hold_kvo = 1`, verifies `KVO_SAFE`, logs `RESET_DENY (r_hyp=0 r_drf=0 r_get=5)`, suppresses auto-resume even when nominal samples flow | Stays `KVO_SAFE 1.0 mL/h`; `0` `INFUSING` cmds until next verified reset | HTTP `500` (`EIO`); `vitals_online` updates as soon as sensor responds |
| **Delayed pump response exceeding reset deadline** | `pump_rm` delays `INFUSING` past `deadline_ns` (`2.0 s`) | `watchdog_thread` `TimerTimeout` fires at `2.0 s`, `pump_rm` rejects expired command at apply point (`PUMP_REJECT EXPIRED`, `ETIMEDOUT`), `watchdog_thread` sends `DCMD_MED_CANCEL_GEN(cmd_gen)` + verifies `KVO_SAFE` **before** waking `main()` | `0` `INFUSING` cmds applied; `KVO_SAFE 1.0 mL/h` latched | HTTP `500` (`ETIMEDOUT`); `vitals_online == 1` preserved |
| **Outer caller timeout / late pump reply** | Outer wait (`4.5 s`) expires before watchdog finishes | `main()` sets `g_cancelled_req_id = my_id` and returns `ETIMEDOUT`; subsequent resets wait on `g_wd_busy_req_id == 0`; when `watchdog_thread` finishes `my_id`, it sees `g_cancelled_req_id == my_id`, never clears `reset_hold_kvo`, runs `cancel_and_ensure_kvo(cmd_gen)`, and completes only `my_id` | Superseded generation rejected (`ESTALE`) or reverted to `KVO_SAFE` | Caller 1 gets `ETIMEDOUT`; Caller 2 gets its own fresh `my_id` & `cmd_gen` |
| **Pump SET succeeds, verification GET fails** | `DCMD_MED_SET_PUMP(INFUSING)` returns `EOK`, follow-up `DCMD_MED_GET_PUMP` fails (`EIO`) or mismatches `last_applied_gen` | In the **same** reset handler before waking `main()`, `watchdog_thread` latches `reset_hold_kvo = 1`, sends `DCMD_MED_CANCEL_GEN(cmd_gen)`, and verifies `KVO_SAFE` (logging `CMD_FAIL` & `pump_online = 0` if pump unresponsive, retrying on subsequent ticks) | Reverted to `KVO_SAFE 1.0 mL/h` **before** HTTP `500` reply | HTTP `500` (`EIO`); `vitals_online == 1` preserved |
| **Advisor IPC timeout** | `med_advisor` takes > 250 ms | `advisor_poll_thread` unblocks on `TimerTimeout`, closes/reopens connection next cycle; `watchdog_thread` (`SCHED_FIFO 30`) is completely unaffected | Unaffected (`watchdog_thread` never waits on `med_advisor`) | Advisory resumes updating after reconnect |

---

## 5. Concurrency Self-Audit Checklist

1. **Shared-FD isolation**: `g_vitals_fd` and `g_pump_fd` are touched exclusively by `watchdog_thread`; `g_bb_fd` inside `post_audit()` and audit-verify is protected by dedicated `g_audit_lock` (never acquired while holding `g_lock`, eliminating lock-order inversion).
2. **Per-request completion isolation**: `watchdog_thread` clears `g_pending_req_id` only if `g_pending_req_id == my_id` and clears `g_wd_busy_req_id` only after KVO recovery finishes; `main()` drains `g_wd_busy_req_id == 0` before queuing a new reset request.
3. **Independent status publishing**: `vitals_online` is derived strictly from actual `DCMD_MED_GET_VITALS` results (including during rejected resets), and `pump_online` is derived independently from `DCMD_MED_GET_PUMP`.
4. **Full-width QNX 8.0 `rcvid_t`**: Both `med_safetyd` and `med_advisor` store `MsgReceive()` returns in 64-bit `rcvid_t`, and `med_advisor` reads full-width `sival_ptr` on all three QNX unblock pulse codes.

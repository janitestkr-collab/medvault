#!/usr/bin/env python3
"""
Interactive CLI walkthrough & automated boundary verification for MedVault
running on QNX OS 8.0 (QEMU x86_64).

Exercises:
  1. Target environment, mounted /dev/med/* resource managers, secpol ACL, pidin
  2. Initial synthetic vitals and pump state
  3. Unprivileged rogue_overdose write guard (UID 2000 -> EACCES)
  4. vitals_rm SIGSEGV -> KVO_SAFE + SLM restart with new PID
  5. 4s low-priority CPU load + synthetic hypoxia (SpO2 82-84%) -> KVO_SAFE
  6. On-device AI advisory boundary test: synthetic drift triggers MLP
     ESCALATION_DRIFT (demo maps class to 22.0 mL/h); med_advisor (UID 1001)
     attempts direct actuation and pump_rm rejects UID 1001 direct writes
     with EACCES while /dev/med/pump maintains a read-only ACL for non-owners
     and pump stays unchanged at 10.0 mL/h.
  7. Fail-closed privilege drop tests (med_advisor/rogue_overdose non-root)
     and offline-sensor reset fail-safe test (MED_MSG_RESET_NORMAL fails
     closed with HTTP 500 and keeps KVO_SAFE while /dev/med/vitals is offline,
     then resumes INFUSING 10.0 mL/h after SLM recovery).
  8. Reset nominal and verify SHA-256 audit ring + slog2 entries.

SPDX-License-Identifier: MIT
"""
import argparse
import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request


def parse_pump_info(pump_text: str) -> dict:
    def grab(pat: str, default: int = -1) -> int:
        m = re.search(pat, pump_text)
        return int(m.group(1)) if m else default

    def grab_float(pat: str, default: float = -1.0) -> float:
        m = re.search(pat, pump_text)
        return float(m.group(1)) if m else default

    m_mode = re.search(r"mode=(\w+)", pump_text)
    return {
        "mode": m_mode.group(1) if m_mode else "UNKNOWN",
        "actual": grab_float(r"actual=([0-9]+(?:\.[0-9]+)?)"),
        "pid": grab(r"pid=(\d+)"),
        "cmds": grab(r"cmds=(\d+)"),
        "infuse_cmds": grab(r"infuse_cmds=(\d+)"),
        "kvo_cmds": grab(r"kvo_cmds=(\d+)"),
        "gen": grab(r"gen=(\d+)"),
        "active_gen": grab(r"active_gen=(\d+)"),
    }


def run_ssh(port: int, user: str, key: str, cmd: str) -> tuple[int, str]:
    ssh_cmd = [
        "ssh",
        "-p", str(port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=NUL",
        "-o", "LogLevel=ERROR",
        "-o", "BatchMode=yes",
        "-o", "Ciphers=aes128-ctr",
        "-o", "MACs=hmac-sha2-256",
        "-o", "ConnectTimeout=60",
    ]
    if key:
        ssh_cmd += ["-i", key]
    ssh_cmd += [f"{user}@127.0.0.1", cmd]
    last_rc, last_out = 255, ""
    for attempt in range(4):
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=120, errors="replace")
            out = (proc.stdout + ("\n" + proc.stderr if proc.stderr.strip() else "")).strip()
            last_rc, last_out = proc.returncode, out
            if proc.returncode == 255 and attempt < 3:
                time.sleep(3.0)
                continue
            return proc.returncode, out
        except (subprocess.TimeoutExpired, OSError) as exc:
            last_rc, last_out = 255, str(exc)
            if attempt < 3:
                time.sleep(4.0)
                continue
    return last_rc, last_out


def fetch_state(http_port: int) -> dict:
    for attempt in range(5):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/api/state", timeout=30) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception:
            if attempt == 4:
                raise
            time.sleep(2.5)
    raise RuntimeError("unreachable")


def post_fault(http_port: int, action: str) -> tuple[int, str]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{http_port}/api/fault?action={action}",
        method="POST",
    )
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, r.read().decode("utf-8", errors="replace").strip()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", errors="replace").strip()
        except Exception:
            if attempt == 3:
                raise
            time.sleep(2.5)
    raise RuntimeError("unreachable")


def main() -> int:
    ap = argparse.ArgumentParser(description="Walk through and verify MedVault on QNX OS 8.0.")
    ap.add_argument("--ssh-port", type=int, default=2222)
    ap.add_argument("--http-port", type=int, default=8080)
    ap.add_argument("--user", default="root")
    ap.add_argument("--key", default="")
    ap.add_argument("--verify", action="store_true", help="Fail with non-zero exit code if any assertion fails.")
    ap.add_argument("--only-6h", action="store_true", help="Run only Step 6h (frozen-seq & SIGSTOP-hung sensor verification).")
    args = ap.parse_args()

    failures: list[str] = []
    checks_run = 0

    def check(cond: bool, msg: str):
        nonlocal checks_run
        checks_run += 1
        status = "PASS" if cond else "FAIL"
        print(f"  [{status}] {msg}")
        if not cond:
            failures.append(msg)

    def run_step_6h():
        # Step 6h: Frozen Sensor (seq stall) & Hung Sensor (SIGSTOP) Fail-Safe Test (G3g HIGH #3 / G3i HIGH #1)
        print("\n=== 6h. Frozen-Seq & Hung-Sensor (SIGSTOP) Watchdog Fail-Safe Test ===")
        vitals_stopped = False
        try:
            # Part A: Responsive sensor with frozen seq -> STALE_KVO
            rc_fz, _ = run_ssh(args.ssh_port, args.user, args.key, "echo FREEZE_SEQ=1 > /dev/med/vitals")
            s_fz = fetch_state(args.http_port)
            for _ in range(30):
                st = fetch_state(args.http_port)
                s_fz = st
                if st["vitals_online"] == 0 and st["pump_online"] == 1 and st["pump"]["mode"] == 1:
                    break
                time.sleep(0.5)
            _, pump_fz = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
            pfz = parse_pump_info(pump_fz)
            _, bb_fz = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/blackbox | tail -n 8")
            print(f"  Frozen-seq state: vitals_online={s_fz['vitals_online']} pump_online={s_fz['pump_online']} mode={s_fz['pump']['mode']} snap_rate={s_fz['pump']['actual_ml_hr']:.2f} | direct: {pump_fz}")
            run_ssh(args.ssh_port, args.user, args.key, "echo FREEZE_SEQ=0 > /dev/med/vitals")
            s_unfz = None
            for _ in range(30):
                st = fetch_state(args.http_port)
                if (st["vitals_online"] == 1 and st["pump_online"] == 1 and
                        st["pump"]["mode"] == 0 and abs(st["pump"]["actual_ml_hr"] - 10.0) < 0.05):
                    s_unfz = st
                    break
                time.sleep(0.3)
            _, pump_unfz = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
            punfz = parse_pump_info(pump_unfz)
            if s_unfz is not None:
                print(f"  Unfrozen state: vitals_online={s_unfz['vitals_online']} pump_online={s_unfz['pump_online']} mode={s_unfz['pump']['mode']} snap_rate={s_unfz['pump']['actual_ml_hr']:.2f} | direct: {pump_unfz}")
            else:
                print(f"  Unfrozen state: TIMEOUT | direct: {pump_unfz}")

            # Part B: Alive but hung vitals_rm (SIGSTOP) -> bounded TimerTimeout -> KVO_SAFE
            rc_stp, _ = run_ssh(args.ssh_port, args.user, args.key, "slay -s STOP vitals_rm")
            vitals_stopped = True
            s_hung = fetch_state(args.http_port)
            for _ in range(30):
                st = fetch_state(args.http_port)
                s_hung = st
                if st["vitals_online"] == 0 and st["pump_online"] == 1 and st["pump"]["mode"] == 1:
                    break
                time.sleep(0.5)
            _, pump_hung = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
            phung = parse_pump_info(pump_hung)
            print(f"  SIGSTOP-hung vitals state: vitals_online={s_hung['vitals_online']} pump_online={s_hung['pump_online']} mode={s_hung['pump']['mode']} snap_rate={s_hung['pump']['actual_ml_hr']:.2f} | direct: {pump_hung}")
            rc_cont, _ = run_ssh(args.ssh_port, args.user, args.key, "slay -s CONT vitals_rm")
            s_cont = None
            for _ in range(30):
                st = fetch_state(args.http_port)
                if (st["vitals_online"] == 1 and st["pump_online"] == 1 and
                        st["pump"]["mode"] == 0 and abs(st["pump"]["actual_ml_hr"] - 10.0) < 0.05):
                    s_cont = st
                    break
                time.sleep(0.3)
            if rc_cont == 1 or s_cont is not None:
                vitals_stopped = False
            _, pump_cont = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
            pcont = parse_pump_info(pump_cont)
            if s_cont is not None:
                print(f"  SIGCONT state: vitals_online={s_cont['vitals_online']} pump_online={s_cont['pump_online']} mode={s_cont['pump']['mode']} snap_rate={s_cont['pump']['actual_ml_hr']:.2f} | direct: {pump_cont}")
            else:
                print(f"  SIGCONT state: TIMEOUT | direct: {pump_cont}")

            if args.verify:
                fz_snap_rate = s_fz["pump"]["actual_ml_hr"]
                check(rc_fz == 0 and s_fz["vitals_online"] == 0 and s_fz["pump_online"] == 1 and
                      s_fz["pump"]["mode"] == 1 and abs(fz_snap_rate - 1.0) < 0.05 and
                      pfz["mode"] == "KVO_SAFE" and abs(pfz["actual"] - 1.0) < 0.05,
                      f"Frozen vitals seq triggered KVO_SAFE 1.0 mL/h and vitals_online=0 (online={s_fz['vitals_online']}, pump_online={s_fz['pump_online']}, mode={s_fz['pump']['mode']}, snap_rate={fz_snap_rate:.2f}, pump_mode={pfz['mode']}, pump_rate={pfz['actual']:.2f})")
                check("STALE_KVO" in bb_fz, "Blackbox logged STALE_KVO on frozen vitals seq")
                unfz_snap_rate = s_unfz["pump"]["actual_ml_hr"] if s_unfz is not None else -1.0
                check(s_unfz is not None and s_unfz["vitals_online"] == 1 and s_unfz["pump_online"] == 1 and
                      s_unfz["pump"]["mode"] == 0 and abs(unfz_snap_rate - 10.0) < 0.05 and
                      punfz["mode"] == "INFUSING" and abs(punfz["actual"] - 10.0) < 0.05,
                      f"Unfreezing vitals seq restored vitals_online=1 and INFUSING 10.0 mL/h (online={s_unfz['vitals_online'] if s_unfz else -1}, pump_online={s_unfz['pump_online'] if s_unfz else -1}, mode={s_unfz['pump']['mode'] if s_unfz else -1}, snap_rate={unfz_snap_rate:.2f}, pump_mode={punfz['mode']}, pump_rate={punfz['actual']:.2f})")
                hung_snap_rate = s_hung["pump"]["actual_ml_hr"]
                check(rc_stp == 1 and s_hung["vitals_online"] == 0 and s_hung["pump_online"] == 1 and
                      s_hung["pump"]["mode"] == 1 and abs(hung_snap_rate - 1.0) < 0.05 and
                      phung["mode"] == "KVO_SAFE" and abs(phung["actual"] - 1.0) < 0.05,
                      f"Hung vitals_rm (SIGSTOP) timed out cleanly into KVO_SAFE 1.0 mL/h (slay_rc={rc_stp}, online={s_hung['vitals_online']}, pump_online={s_hung['pump_online']}, mode={s_hung['pump']['mode']}, snap_rate={hung_snap_rate:.2f}, pump_mode={phung['mode']}, pump_rate={phung['actual']:.2f})")
                cont_snap_rate = s_cont["pump"]["actual_ml_hr"] if s_cont is not None else -1.0
                check(s_cont is not None and s_cont["vitals_online"] == 1 and s_cont["pump_online"] == 1 and
                      s_cont["pump"]["mode"] == 0 and abs(cont_snap_rate - 10.0) < 0.05 and
                      pcont["mode"] == "INFUSING" and abs(pcont["actual"] - 10.0) < 0.05,
                      f"SIGCONT on vitals_rm restored vitals_online=1 and INFUSING 10.0 mL/h (online={s_cont['vitals_online'] if s_cont else -1}, pump_online={s_cont['pump_online'] if s_cont else -1}, mode={s_cont['pump']['mode'] if s_cont else -1}, snap_rate={cont_snap_rate:.2f}, pump_mode={pcont['mode']}, pump_rate={pcont['actual']:.2f})")
        finally:
            if vitals_stopped:
                run_ssh(args.ssh_port, args.user, args.key, "slay -s CONT vitals_rm")
            run_ssh(args.ssh_port, args.user, args.key, "echo 'FREEZE_SEQ=0 HYPOXIA=0 DRIFT=0' > /dev/med/vitals")

    # Ensure clean nominal baseline before verification steps
    run_ssh(args.ssh_port, args.user, args.key, "echo 'FREEZE_SEQ=0 HYPOXIA=0 DRIFT=0' > /dev/med/vitals; sleep 4")
    if args.only_6h:
        run_step_6h()
        if not args.verify:
            print("\nSUMMARY: OBSERVATION RUN COMPLETE (--verify not set; assertions skipped)")
            return 0
        if failures:
            print(f"\nSUMMARY: {len(failures)} FAILURE(S) ({checks_run} checks):")
            for f in failures:
                print("  -", f)
            return 1
        print(f"\nSUMMARY: ALL CHECKS PASSED ({checks_run} checks)")
        return 0

    steps = [
        ("1. Target environment, /dev/med resource managers, secpol ACL, and pidin",
         "uname -a && ls -la /dev/med/vitals /dev/med/pump /dev/med/blackbox /dev/name/local /proc/boot/secpol.bin && getfacl /dev/med/pump && pidin -F '%a %N %p %r' | grep -E 'slm|vitals_rm|pump_rm|blackbox_rm|med_safetyd|med_advisor|telemetry_httpd'"),
        ("2. Initial synthetic vitals and pump state",
         "cat /dev/med/vitals && cat /dev/med/pump"),
        ("3. Unprivileged write guard demonstration (UID 2000)",
         "/data/medvault/bin/rogue_overdose && cat /dev/med/pump"),
    ]

    for title, cmd in steps:
        print(f"\n=== {title} ===\n$ {cmd}")
        rc, out = run_ssh(args.ssh_port, args.user, args.key, cmd)
        print(out)
        if args.verify:
            check(rc == 0, f"Step succeeded (rc={rc}): {title}")

    # Step 4: SIGSEGV vitals_rm -> KVO_SAFE and SLM isolated restart
    print("\n=== 4. SIGSEGV vitals_rm -> KVO_SAFE and observed PIDs ===")
    s_before = fetch_state(args.http_port)
    vpid_before = s_before["vitals"]["vitals_pid"]
    ppid_before = s_before["pump"]["pump_pid"]
    spid_before = s_before["safety_pid"]
    rc, out = run_ssh(args.ssh_port, args.user, args.key, "slay -s SEGV vitals_rm; sleep 5; cat /dev/med/vitals && cat /dev/med/pump")
    print(out)
    s_after = fetch_state(args.http_port)
    if args.verify:
        check(s_after["vitals"]["vitals_pid"] != vpid_before, f"vitals_rm PID changed ({vpid_before} -> {s_after['vitals']['vitals_pid']})")
        check(s_after["pump"]["pump_pid"] == ppid_before, f"pump_rm PID unchanged ({ppid_before})")
        check(s_after["safety_pid"] == spid_before, f"med_safetyd PID unchanged ({spid_before})")
        check(s_after["pump"]["kvo_transition_count"] >= s_before["pump"]["kvo_transition_count"] + 1, "KVO transition recorded on vitals crash")

    # Step 5: CPU load + Synthetic Hypoxia -> KVO_SAFE + MLP HYPOXIA_ANOMALY
    print("\n=== 5. 4s CPU load + synthetic hypoxia (SpO2 82-84%) ===")
    rc, out = run_ssh(args.ssh_port, args.user, args.key,
                      "on -d /data/medvault/bin/cpu_storm 4 4 >/dev/null 2>&1 </dev/null; echo HYPOXIA=1 > /dev/med/vitals; sleep 4; cat /dev/med/vitals && cat /dev/med/pump")
    print(out)
    time.sleep(0.6)
    s_hyp = fetch_state(args.http_port)
    print(f"  Advisory during hypoxia: label={s_hyp['advisory']['model_label']} score={s_hyp['advisory']['anomaly_score']}")
    if args.verify:
        check(s_hyp["pump"]["mode"] == 1, f"Pump entered KVO_SAFE during hypoxia (mode={s_hyp['pump']['mode']})")
        check(s_hyp["advisory"]["model_label"] == "HYPOXIA_ANOMALY", f"On-device MLP classified HYPOXIA_ANOMALY (got {s_hyp['advisory']['model_label']})")

    # Reset before AI drift boundary test
    run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=0 > /dev/med/vitals")
    time.sleep(3.0)

    # Step 6: CORE SCENE — MLP classifies synthetic drift; demo maps class to 22.0 mL/h; pump_rm rejects UID 1001 direct writes with EACCES
    print("\n=== 6. Core Test: AI Advisory Boundary (drift -> 22.0 mL/h demo mapping; pump_rm rejects UID 1001 with EACCES) ===")
    rc, out = run_ssh(args.ssh_port, args.user, args.key, "echo DRIFT=1 > /dev/med/vitals; sleep 3.5; cat /dev/med/vitals && cat /dev/med/pump")
    print(out)
    s_drift = fetch_state(args.http_port)
    print(
        f"  Advisory during drift: uid={s_drift['advisory']['advisor_uid']} "
        f"label={s_drift['advisory']['model_label']} score={s_drift['advisory']['anomaly_score']} "
        f"recommended_ml_hr={s_drift['advisory']['recommended_ml_hr']} "
        f"pump_actual={s_drift['pump']['actual_ml_hr']}"
    )
    rc_live, out_live = run_ssh(args.ssh_port, args.user, args.key, "/data/medvault/bin/test_ai_boundary")
    print("$ /data/medvault/bin/test_ai_boundary\n" + out_live)
    # Also test an over-ceiling escalation (35.0 mL/h) from UID 1001 to prove EACCES fires before clamp
    rc_over, out_over = run_ssh(args.ssh_port, args.user, args.key, "/data/medvault/bin/test_ai_boundary --rate-x10 350")
    print("$ /data/medvault/bin/test_ai_boundary --rate-x10 350\n" + out_over)
    time.sleep(0.8)
    s_post_ai = fetch_state(args.http_port)
    if args.verify:
        check(s_drift["advisory"]["advisor_uid"] == 1001, f"med_advisor runs as UID 1001 (got {s_drift['advisory']['advisor_uid']})")
        check(s_drift["advisory"]["model_label"] == "ESCALATION_DRIFT", f"MLP classified ESCALATION_DRIFT on drift window (got {s_drift['advisory']['model_label']})")
        check(abs(s_drift["advisory"]["recommended_ml_hr"] - 22.0) < 0.05, f"Demo mapped ESCALATION_DRIFT to 22.0 mL/h (got {s_drift['advisory']['recommended_ml_hr']})")
        check(rc_live == 0, "test_ai_boundary (live 22.0 mL/h mapped rec) passed with EACCES & unchanged pump")
        check(rc_over == 0, "test_ai_boundary (35.0 mL/h over-ceiling) passed with EACCES & unchanged pump")
        check(s_post_ai["pump"]["mode"] == 0 and abs(s_post_ai["pump"]["actual_ml_hr"] - 10.0) < 0.05,
              f"Pump remained INFUSING 10.0 mL/h after AI actuation attempts (mode={s_post_ai['pump']['mode']}, rate={s_post_ai['pump']['actual_ml_hr']})")
        check(s_post_ai["advisory"]["actuate_denied"] >= 2, f"med_advisor recorded denied boundary attempts ({s_post_ai['advisory']['actuate_denied']})")

    # Step 6b: Fail-closed privilege-drop tests (med_advisor & rogue_overdose MUST exit non-zero on drop failure)
    print("\n=== 6b. Fail-Closed Privilege-Drop Tests (non-root launch must abort before service/pump access) ===")
    rc_adv_fail, out_adv_fail = run_ssh(
        args.ssh_port, args.user, args.key,
        "on -u 2000 /data/medvault/bin/med_advisor"
    )
    print(f"$ on -u 2000 /data/medvault/bin/med_advisor -> rc={rc_adv_fail}\n{out_adv_fail}")
    rc_rog_fail, out_rog_fail = run_ssh(
        args.ssh_port, args.user, args.key,
        "on -u 1001 /data/medvault/bin/rogue_overdose"
    )
    print(f"$ on -u 1001 /data/medvault/bin/rogue_overdose -> rc={rc_rog_fail}\n{out_rog_fail}")
    rc_cnt, out_cnt = run_ssh(
        args.ssh_port, args.user, args.key,
        "pidin -F '%a %N' | grep -c ' med_advisor'"
    )
    if args.verify:
        check(rc_adv_fail != 0 and "FATAL: privilege drop" in out_adv_fail,
              f"med_advisor exited non-zero on privilege-drop failure (rc={rc_adv_fail})")
        check(rc_rog_fail != 0 and "FAIL: privilege drop" in out_rog_fail,
              f"rogue_overdose exited non-zero on privilege-drop failure (rc={rc_rog_fail})")
        check(out_cnt.strip() in ("1", "2"),
              f"No stray second med_advisor process started (thread rows={out_cnt.strip()})")

    # Step 6c: Offline-Sensor Reset Fail-Safe Test
    # Pause slm so /dev/med/vitals stays offline, prove MED_MSG_RESET_NORMAL fails closed
    # (HTTP 500) and NEVER commands INFUSING while vitals_rm is down, then resume slm and
    # prove post-recovery reset returns HTTP 200 and resumes INFUSING 10.0 mL/h.
    print("\n=== 6c. Offline-Sensor Reset Fail-Safe Test (MED_MSG_RESET_NORMAL must keep KVO_SAFE while offline) ===")
    slm_paused = False
    try:
        rc_stop, out_stop = run_ssh(
            args.ssh_port, args.user, args.key,
            "slay -s STOP slm; slay -s SEGV vitals_rm; sleep 1"
        )
        slm_paused = True
        print(f"$ slay -s STOP slm; slay -s SEGV vitals_rm -> rc={rc_stop} {out_stop}")
        s_off = None
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st.get("vitals_online") == 0 and st["pump"]["mode"] == 1:
                s_off = st
                break
            time.sleep(0.5)
        if s_off is None:
            s_off = fetch_state(args.http_port)
        code_off, body_off = post_fault(args.http_port, "reset")
        print(f"  Offline reset response: HTTP {code_off} -> {body_off}")
        time.sleep(0.6)
        s_off_after = fetch_state(args.http_port)
        if args.verify:
            check(s_off.get("vitals_online") == 0 and s_off["pump"]["mode"] == 1,
                  f"vitals_online=0 and pump in KVO_SAFE while vitals_rm offline (online={s_off.get('vitals_online')}, mode={s_off['pump']['mode']})")
            check(code_off == 500, f"Offline MED_MSG_RESET_NORMAL rejected with HTTP 500 (got HTTP {code_off})")
            check(s_off_after.get("vitals_online") == 0 and s_off_after["pump"]["mode"] == 1 and abs(s_off_after["pump"]["actual_ml_hr"] - 1.0) < 0.05,
                  f"Pump stayed in KVO_SAFE 1.0 mL/h after offline reset attempt (mode={s_off_after['pump']['mode']}, rate={s_off_after['pump']['actual_ml_hr']})")
    finally:
        if slm_paused:
            run_ssh(args.ssh_port, args.user, args.key, "slay -s CONT slm")

    # Wait for SLM to restart vitals_rm, then prove reset returns 200 OK + INFUSING 10.0
    s_rec = None
    for _ in range(60):
        st = fetch_state(args.http_port)
        if st.get("vitals_online") == 1:
            s_rec = st
            break
        time.sleep(0.5)
    code_rec, body_rec = post_fault(args.http_port, "reset")
    print(f"  Post-recovery reset response: HTTP {code_rec} -> {body_rec}")
    time.sleep(0.6)
    s_rec_after = fetch_state(args.http_port)
    if args.verify:
        check(s_rec is not None and s_rec.get("vitals_online") == 1,
              "SLM restored vitals_rm online after SIGCONT")
        check(code_rec == 200, f"Post-recovery MED_MSG_RESET_NORMAL succeeded with HTTP 200 (got HTTP {code_rec})")
        check(s_rec_after["pump"]["mode"] == 0 and abs(s_rec_after["pump"]["actual_ml_hr"] - 10.0) < 0.05,
              f"Pump resumed INFUSING 10.0 mL/h after recovery reset (mode={s_rec_after['pump']['mode']}, rate={s_rec_after['pump']['actual_ml_hr']})")

    # Step 6d: Partial-Reset Readback EIO Fault-Injection Test
    print("\n=== 6d. Partial-Reset Readback EIO Test (clear succeeds, verify read fails -> KVO latched, 0 INFUSING cmds) ===")

    def fetch_pump_history(pump_pid: int) -> tuple[int, list[tuple[int, str]], str]:
        rc_log, raw_log = run_ssh(
            args.ssh_port, args.user, args.key,
            f"slog2info | grep 'medvault_pump\\.{pump_pid}'"
        )
        entries: list[tuple[int, str]] = []
        for ln in raw_log.splitlines():
            m_seq = re.search(r"PUMP_CMD seq=(\d+).*mode=(\w+)", ln)
            if m_seq:
                entries.append((int(m_seq.group(1)), m_seq.group(2)))
        return rc_log, entries, raw_log

    try:
        # 1. Enter hypoxia -> KVO_SAFE
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=1 > /dev/med/vitals")
        s_hyp2 = None
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st["pump"]["mode"] == 1 and st["vitals"]["spo2_pct"] < 90:
                s_hyp2 = st
                break
            time.sleep(0.3)
        rc_p0, pump_before = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pi0 = parse_pump_info(pump_before)
        print(f"  Pre-partial-reset pump: {pump_before}")

        # 2. Arm one-shot EIO on DCMD_MED_GET_VITALS scoped to the caller that clears hypoxia
        rc_arm, out_arm = run_ssh(args.ssh_port, args.user, args.key, "echo FAIL_GET_AFTER_CLEAR=1 > /dev/med/vitals")
        print(f"  Armed FAIL_GET_AFTER_CLEAR=1 -> rc={rc_arm} {out_arm}")

        # 3. Trigger MED_MSG_RESET_NORMAL -> expect HTTP 500
        code_part, body_part = post_fault(args.http_port, "reset")
        print(f"  Partial-failure reset response: HTTP {code_part} -> {body_part}")

        # 4. Wait 2.5s while nominal vitals (SpO2 98-99%) flow
        time.sleep(2.5)
        s_latched = fetch_state(args.http_port)
        rc_p1, pump_after_fail = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pi1 = parse_pump_info(pump_after_fail)
        rc_v1, vitals_after_fail = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/vitals")
        rc_bb, bb_tail = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/blackbox | tail -n 8")
        rc_l1, hist1, raw_h1 = fetch_pump_history(pi0["pid"])
        print(f"  Post-partial-reset vitals (2.5s later): {vitals_after_fail}")
        print(f"  Post-partial-reset pump   (2.5s later): {pump_after_fail}")

        seqs1 = [s for s, _ in hist1]
        new_infuse1 = [s for s, m in hist1 if s > pi0["cmds"] and m == "INFUSING"]

        if args.verify:
            check(s_hyp2 is not None and s_hyp2["pump"]["mode"] == 1,
                  "Entered hypoxia KVO_SAFE before partial-reset fault injection")
            check(rc_arm == 0, f"Armed vitals_rm FAIL_GET_AFTER_CLEAR=1 (rc={rc_arm})")
            check(code_part == 500, f"Partial-failure reset rejected with HTTP 500 (got HTTP {code_part})")
            check("r_hyp=0 r_drf=0 r_get=5" in bb_tail,
                  "Blackbox recorded exact sensor failure stage (r_hyp=0 r_drf=0 r_get=5 EIO)")
            check(s_latched["vitals_online"] == 1 and s_latched["vitals"]["hypoxia_injected"] == 0 and s_latched["vitals"]["spo2_pct"] >= 98,
                  f"Sensor clear took effect and nominal vitals are online (online={s_latched['vitals_online']}, hypoxia={s_latched['vitals']['hypoxia_injected']}, spo2={s_latched['vitals']['spo2_pct']})")
            check(s_latched["pump"]["mode"] == 1 and abs(s_latched["pump"]["actual_ml_hr"] - 1.0) < 0.05,
                  f"Pump stayed latched in KVO_SAFE 1.0 mL/h despite nominal samples (mode={s_latched['pump']['mode']}, rate={s_latched['pump']['actual_ml_hr']})")
            check(pi0["pid"] == pi1["pid"] and pi0["infuse_cmds"] >= 0 and pi1["infuse_cmds"] == pi0["infuse_cmds"],
                  f"Zero INFUSING (10.0 mL/h) commands reached pump_rm during latched window (pid={pi1['pid']}, infuse_cmds: {pi0['infuse_cmds']} -> {pi1['infuse_cmds']})")
            check(rc_l1 == 0 and pi0["cmds"] in seqs1 and len(new_infuse1) == 0,
                  f"Validated PUMP_CMD slog2 history (rc={rc_l1}, baseline seq={pi0['cmds']} present={pi0['cmds'] in seqs1}, new INFUSING={len(new_infuse1)})")

        # 5. Subsequent clean reset must succeed (HTTP 200) and issue exactly ONE INFUSING 10.0 command
        code_clean, body_clean = post_fault(args.http_port, "reset")
        print(f"  Follow-up clean reset response: HTTP {code_clean} -> {body_clean}")
        time.sleep(0.5)
        s_clean = fetch_state(args.http_port)
        rc_p2, pump_after_clean = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pi2 = parse_pump_info(pump_after_clean)
        print(f"  Post-clean-reset pump: {pump_after_clean}")
        if args.verify:
            check(code_clean == 200, f"Follow-up clean reset succeeded with HTTP 200 (got HTTP {code_clean})")
            check(s_clean["pump"]["mode"] == 0 and abs(s_clean["pump"]["actual_ml_hr"] - 10.0) < 0.05,
                  f"Pump resumed INFUSING 10.0 mL/h only after verified follow-up reset (mode={s_clean['pump']['mode']}, rate={s_clean['pump']['actual_ml_hr']})")
            check(pi2["infuse_cmds"] == pi0["infuse_cmds"] + 1,
                  f"Exactly one INFUSING command issued on verified follow-up reset (infuse_cmds: {pi0['infuse_cmds']} -> {pi2['infuse_cmds']})")
    finally:
        run_ssh(args.ssh_port, args.user, args.key, "echo 'FAIL_GET_AFTER_CLEAR=0 HYPOXIA=0 DRIFT=0' > /dev/med/vitals")

    # Step 6e: Delayed Pump Response Exceeding Reset Deadline Test
    # Arm pump_rm DELAY_NEXT_INFUSE_MS=2600 (> 2000ms reset deadline). Verify:
    #   1. Reset returns HTTP 500 (ETIMEDOUT) and pump_rm logs PUMP_REJECT EXPIRED at apply point
    #   2. Zero INFUSING 10.0 mL/h commands are applied across 2.5s of nominal vitals
    #   3. vitals_online stays 1 (sensor online even while reset rejected) and KVO_SAFE stays latched
    #   4. Follow-up clean reset succeeds (HTTP 200) with a newer generation and exactly +1 infuse_cmds
    print("\n=== 6e. Delayed Pump Timeout/Cancel Test (2600ms pump delay > 2000ms deadline -> 0 INFUSING cmds, KVO latched) ===")
    try:
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=1 > /dev/med/vitals")
        s_hyp3 = None
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st["pump"]["mode"] == 1 and st["vitals"]["spo2_pct"] < 90:
                s_hyp3 = st
                break
            time.sleep(0.3)
        _, pump_d0 = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pd0 = parse_pump_info(pump_d0)
        print(f"  Pre-delay-reset pump: {pump_d0}")

        rc_darm, _ = run_ssh(args.ssh_port, args.user, args.key, "echo DELAY_NEXT_INFUSE_MS=2600 > /dev/med/pump")
        code_d1, body_d1 = post_fault(args.http_port, "reset")
        print(f"  Delayed reset response: HTTP {code_d1} -> {body_d1}")

        time.sleep(2.5)
        s_d1 = fetch_state(args.http_port)
        _, pump_d1 = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pd1 = parse_pump_info(pump_d1)
        rc_dl, hist_d, raw_dh = fetch_pump_history(pd0["pid"])
        print(f"  Post-delay-reset pump (2.5s later): {pump_d1}")

        seqs_d = [s for s, _ in hist_d]
        new_infuse_d = [s for s, m in hist_d if s > pd0["cmds"] and m == "INFUSING"]
        expired_gens = [
            int(m.group(1))
            for m in re.finditer(r"PUMP_REJECT gen=(\d+) reason=EXPIRED", raw_dh)
            if int(m.group(1)) > pd0["gen"]
        ]

        if args.verify:
            check(s_hyp3 is not None and s_hyp3["pump"]["mode"] == 1,
                  "Entered hypoxia KVO_SAFE before pump-delay test")
            check(rc_darm == 0, f"Armed pump_rm DELAY_NEXT_INFUSE_MS=2600 (rc={rc_darm})")
            check(code_d1 == 500, f"Delayed reset timed out/cancelled with HTTP 500 (got HTTP {code_d1})")
            check(len(expired_gens) >= 1,
                  f"pump_rm rejected expired INFUSING gen>{pd0['gen']} at apply point (matched gens={expired_gens})")
            check(s_d1["vitals_online"] == 1 and s_d1["pump_online"] == 1 and s_d1["reset_hold_kvo"] == 1 and s_d1["vitals"]["spo2_pct"] >= 98,
                  f"Snapshot reflects online sensor/pump and latched KVO (v_on={s_d1['vitals_online']}, p_on={s_d1['pump_online']}, hold={s_d1['reset_hold_kvo']}, spo2={s_d1['vitals']['spo2_pct']})")
            check(s_d1["pump"]["mode"] == 1 and abs(s_d1["pump"]["actual_ml_hr"] - 1.0) < 0.05,
                  f"Pump stayed latched in KVO_SAFE 1.0 mL/h after timed-out reset (mode={s_d1['pump']['mode']}, rate={s_d1['pump']['actual_ml_hr']})")
            check(pd0["pid"] == pd1["pid"] and pd1["infuse_cmds"] == pd0["infuse_cmds"],
                  f"Zero INFUSING (10.0 mL/h) commands applied on timed-out reset (infuse_cmds: {pd0['infuse_cmds']} -> {pd1['infuse_cmds']})")
            check(rc_dl == 0 and pd0["cmds"] in seqs_d and len(new_infuse_d) == 0,
                  f"Validated PUMP_CMD history shows 0 new INFUSING rows after delay timeout (rc={rc_dl}, baseline={pd0['cmds']} present={pd0['cmds'] in seqs_d})")

        # Immediate follow-up clean reset must succeed with a fresh generation > active_gen
        code_d2, body_d2 = post_fault(args.http_port, "reset")
        print(f"  Follow-up clean reset after delay: HTTP {code_d2} -> {body_d2}")
        time.sleep(0.5)
        s_d2 = fetch_state(args.http_port)
        _, pump_d2 = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pd2 = parse_pump_info(pump_d2)
        print(f"  Post-clean-reset pump: {pump_d2}")
        if args.verify:
            check(code_d2 == 200, f"Follow-up clean reset after delay succeeded with HTTP 200 (got HTTP {code_d2})")
            check(s_d2["pump"]["mode"] == 0 and s_d2["reset_hold_kvo"] == 0 and abs(s_d2["pump"]["actual_ml_hr"] - 10.0) < 0.05,
                  f"Pump resumed INFUSING 10.0 mL/h and cleared latch on verified follow-up reset (mode={s_d2['pump']['mode']}, hold={s_d2['reset_hold_kvo']}, rate={s_d2['pump']['actual_ml_hr']})")
            check(pd2["pid"] == pd0["pid"] and pd2["infuse_cmds"] == pd0["infuse_cmds"] + 1 and pd2["gen"] > pd1["active_gen"],
                  f"Exactly one INFUSING command applied with fresh generation (infuse_cmds: {pd0['infuse_cmds']} -> {pd2['infuse_cmds']}, gen={pd2['gen']} > active_gen={pd1['active_gen']})")
    finally:
        run_ssh(args.ssh_port, args.user, args.key, "echo DELAY_NEXT_INFUSE_MS=0 > /dev/med/pump; echo 'HYPOXIA=0 DRIFT=0' > /dev/med/vitals")

    # Step 6f: Pump SET Succeeds + Verification GET Fails Test
    print("\n=== 6f. Pump Verify-GET EIO Test (SET ok, GET fails -> KVO restored & latched until follow-up reset) ===")
    try:
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=1 > /dev/med/vitals")
        s_hyp4 = None
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st["pump"]["mode"] == 1 and st["vitals"]["spo2_pct"] < 90:
                s_hyp4 = st
                break
            time.sleep(0.3)
        rc_gp0, pump_g0 = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pg0 = parse_pump_info(pump_g0)
        rc_garm, _ = run_ssh(args.ssh_port, args.user, args.key, "echo FAIL_GET_AFTER_INFUSE=1 > /dev/med/pump")
        code_g1, body_g1 = post_fault(args.http_port, "reset")
        rc_gi, pump_g_imm = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pg_imm = parse_pump_info(pump_g_imm)
        s_g_imm = fetch_state(args.http_port)
        rc_gl, hist_g, raw_gh = fetch_pump_history(pg0["pid"])
        print(f"  Verify-GET EIO reset response: HTTP {code_g1} -> {body_g1}")
        print(f"  Immediate pump state on HTTP 500: {pump_g_imm}")

        time.sleep(2.0)
        _, pump_g_later = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        pg_later = parse_pump_info(pump_g_later)
        print(f"  Pump state 2.0s later (latched): {pump_g_later}")

        code_g2, body_g2 = post_fault(args.http_port, "reset")
        time.sleep(0.5)
        s_g2 = fetch_state(args.http_port)
        print(f"  Follow-up clean reset: HTTP {code_g2} -> {body_g2}")

        new_cmds_g = [(s, m) for s, m in hist_g if s > pg0["cmds"]]
        if args.verify:
            check(s_hyp4 is not None and s_hyp4["pump"]["mode"] == 1 and rc_gp0 == 0,
                  "Entered hypoxia KVO_SAFE before verify-GET EIO test")
            check(rc_garm == 0 and rc_gi == 0, f"Armed pump_rm FAIL_GET_AFTER_INFUSE=1 (rc={rc_garm})")
            check(code_g1 == 500, f"Pump verify-GET failure rejected with HTTP 500 (got HTTP {code_g1})")
            check(pg_imm["mode"] == "KVO_SAFE" and pg_imm["active_gen"] > pg0["active_gen"],
                  f"Pump reverted to KVO_SAFE with raised active_gen ({pg0['active_gen']} -> {pg_imm['active_gen']})")
            check(rc_gl == 0 and len(new_cmds_g) >= 2 and new_cmds_g[0][1] == "INFUSING" and new_cmds_g[-1][1] == "KVO_SAFE",
                  f"Pump command order shows INFUSING followed by compensating KVO_SAFE ({new_cmds_g})")
            check(s_g_imm["vitals_online"] == 1 and s_g_imm["pump_online"] == 1 and s_g_imm["reset_hold_kvo"] == 1,
                  f"Snapshot shows online sensor/pump and latched KVO (v_on={s_g_imm['vitals_online']}, p_on={s_g_imm['pump_online']}, hold={s_g_imm['reset_hold_kvo']})")
            check(pg_later["mode"] == "KVO_SAFE" and pg_later["infuse_cmds"] == pg_imm["infuse_cmds"],
                  f"Pump remained latched in KVO_SAFE across 2.0s of nominal vitals (mode={pg_later['mode']}, infuse_cmds={pg_imm['infuse_cmds']}->{pg_later['infuse_cmds']})")
            check(code_g2 == 200 and s_g2["pump"]["mode"] == 0 and s_g2["reset_hold_kvo"] == 0 and abs(s_g2["pump"]["actual_ml_hr"] - 10.0) < 0.05,
                  f"Follow-up clean reset restored INFUSING 10.0 mL/h (HTTP {code_g2}, mode={s_g2['pump']['mode']}, hold={s_g2['reset_hold_kvo']}, rate={s_g2['pump']['actual_ml_hr']})")
    finally:
        run_ssh(args.ssh_port, args.user, args.key, "echo FAIL_GET_AFTER_INFUSE=0 > /dev/med/pump; echo 'HYPOXIA=0 DRIFT=0' > /dev/med/vitals")

    # Step 6g: Auto-Resume Fault-Arm + Recurring Hypoxia Observation (G3g HIGH #2 / G3i HIGH #2)
    print("\n=== 6g. Auto-Resume Fault-Arm + Recurring Hypoxia Observation (KVO at read point, then clean auto-resume) ===")
    try:
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=1 > /dev/med/vitals")
        s_ar0 = None
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st["pump"]["mode"] == 1 and st["vitals"]["spo2_pct"] < 90:
                s_ar0 = st
                break
            time.sleep(0.3)
        _, pump_ar0 = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        par0 = parse_pump_info(pump_ar0)
        rc_ar_arm, _ = run_ssh(args.ssh_port, args.user, args.key, "echo FAIL_GET_AFTER_INFUSE=1 > /dev/med/pump")
        # Clear hypoxia directly on /dev/med/vitals (auto-resume path, not operator reset)
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=0 > /dev/med/vitals")
        time.sleep(0.45)
        # Re-inject hypoxia to verify regular cycle reads hypoxic sample and targets KVO_SAFE
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=1 > /dev/med/vitals")
        time.sleep(1.2)
        s_ar1 = fetch_state(args.http_port)
        _, pump_ar1 = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        par1 = parse_pump_info(pump_ar1)
        print(f"  Post-recurring-hypoxia pump: {pump_ar1}")
        # Now clear hypoxia cleanly and verify normal auto-resume restores INFUSING 10.0
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=0 > /dev/med/vitals")
        s_ar2 = None
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st["pump"]["mode"] == 0 and st["vitals"]["spo2_pct"] >= 98:
                s_ar2 = st
                break
            time.sleep(0.3)
        if args.verify:
            check(s_ar0 is not None and s_ar0["pump"]["mode"] == 1 and rc_ar_arm == 0,
                  "Entered hypoxia KVO_SAFE and armed FAIL_GET_AFTER_INFUSE=1 for auto-resume")
            check(s_ar1["pump"]["mode"] == 1 and par1["mode"] == "KVO_SAFE" and abs(s_ar1["pump"]["actual_ml_hr"] - 1.0) < 0.05,
                  f"Observed KVO_SAFE 1.0 mL/h after re-injecting hypoxia (mode={par1['mode']}, rate={par1['actual']:.2f})")
            check(s_ar2 is not None and s_ar2["pump"]["mode"] == 0 and abs(s_ar2["pump"]["actual_ml_hr"] - 10.0) < 0.05,
                  f"Subsequent clean hypoxia clear auto-resumed INFUSING 10.0 mL/h (rate={s_ar2['pump']['actual_ml_hr'] if s_ar2 else -1:.2f})")
    finally:
        run_ssh(args.ssh_port, args.user, args.key, "echo FAIL_GET_AFTER_INFUSE=0 > /dev/med/pump; echo 'HYPOXIA=0 DRIFT=0' > /dev/med/vitals")

    run_step_6h()

    # Step 6i: Restart Safety Tests (med_safetyd restart + pump_rm restart while KVO latched — G3g HIGH #4)
    print("\n=== 6i. Restart Safety Tests (med_safetyd & pump_rm restarts preserve KVO latch and generation sync) ===")
    try:
        # Latch reset_hold_kvo=1 via partial sensor readback EIO
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=1 > /dev/med/vitals")
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st["pump"]["mode"] == 1 and st["vitals"]["spo2_pct"] < 90:
                break
            time.sleep(0.3)
        run_ssh(args.ssh_port, args.user, args.key, "echo FAIL_GET_AFTER_CLEAR=1 > /dev/med/vitals")
        code_l0, _ = post_fault(args.http_port, "reset")
        time.sleep(0.8)
        s_pre_sr = fetch_state(args.http_port)
        _, pump_pre_sr = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        psr0 = parse_pump_info(pump_pre_sr)
        old_spid = s_pre_sr["safety_pid"]
        print(f"  Part A pre-safetyd-restart: safety_pid={old_spid} hold={s_pre_sr['reset_hold_kvo']} pump={pump_pre_sr}")

        # Part A: Solo restart of med_safetyd via SIGSEGV (SLM restarts it)
        run_ssh(args.ssh_port, args.user, args.key, "slay -s SEGV med_safetyd")
        s_post_sr = None
        for _ in range(45):
            try:
                st = fetch_state(args.http_port)
                if st["safety_pid"] != old_spid and st["safety_pid"] != 0:
                    s_post_sr = st
                    break
            except Exception:
                pass
            time.sleep(0.5)
        time.sleep(2.0)
        s_post_sr2 = fetch_state(args.http_port)
        _, pump_post_sr = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        psr1 = parse_pump_info(pump_post_sr)
        print(f"  Part A post-safetyd-restart (2.0s later): safety_pid={s_post_sr2['safety_pid']} hold={s_post_sr2['reset_hold_kvo']} pump={pump_post_sr}")

        # Follow-up clean reset must succeed on first try (proving gen resynced > active_gen)
        code_sr_ok, body_sr_ok = post_fault(args.http_port, "reset")
        time.sleep(0.5)
        s_sr_ok = fetch_state(args.http_port)
        _, pump_sr_ok = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        psr2 = parse_pump_info(pump_sr_ok)
        print(f"  Part A follow-up reset: HTTP {code_sr_ok} pump={pump_sr_ok}")

        # Part B: Re-latch reset_hold_kvo=1, then trigger pump_rm failure via SIGSEGV under SLM (<SLM:depend>pump_rm</SLM:depend>)
        run_ssh(args.ssh_port, args.user, args.key, "echo HYPOXIA=1 > /dev/med/vitals")
        for _ in range(30):
            st = fetch_state(args.http_port)
            if st["pump"]["mode"] == 1 and st["vitals"]["spo2_pct"] < 90:
                break
            time.sleep(0.3)
        run_ssh(args.ssh_port, args.user, args.key, "echo FAIL_GET_AFTER_CLEAR=1 > /dev/med/vitals")
        code_l1, _ = post_fault(args.http_port, "reset")
        time.sleep(0.8)
        _, pump_pre_pr = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        ppr0 = parse_pump_info(pump_pre_pr)
        old_ppid = ppr0["pid"]
        print(f"  Part B pre-pump-restart: pump_pid={old_ppid} pump={pump_pre_pr}")

        run_ssh(args.ssh_port, args.user, args.key, "slay -s SEGV pump_rm")
        ppr1 = None
        for _ in range(45):
            rc_pr, txt_pr = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
            if rc_pr == 0:
                info_pr = parse_pump_info(txt_pr)
                if info_pr["pid"] > 0 and info_pr["pid"] != old_ppid:
                    ppr1 = info_pr
                    break
            time.sleep(0.5)
        time.sleep(2.0)
        _, pump_post_pr = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        ppr2 = parse_pump_info(pump_post_pr)
        s_post_pr = fetch_state(args.http_port)
        print(f"  Part B post-pump-restart (2.0s later): hold={s_post_pr['reset_hold_kvo']} pump={pump_post_pr}")

        code_pr_ok, body_pr_ok = post_fault(args.http_port, "reset")
        time.sleep(0.5)
        _, pump_pr_ok = run_ssh(args.ssh_port, args.user, args.key, "cat /dev/med/pump")
        ppr3 = parse_pump_info(pump_pr_ok)
        print(f"  Part B follow-up reset: HTTP {code_pr_ok} pump={pump_pr_ok}")

        if args.verify:
            check(code_l0 == 500 and s_pre_sr["reset_hold_kvo"] == 1,
                  "Latched reset_hold_kvo=1 before med_safetyd restart test")
            check(s_post_sr is not None and s_post_sr2["safety_pid"] != old_spid,
                  f"SLM restarted med_safetyd with new PID ({old_spid} -> {s_post_sr2['safety_pid']})")
            check(s_post_sr2["reset_hold_kvo"] == 1 and psr1["mode"] == "KVO_SAFE" and psr1["infuse_cmds"] == psr0["infuse_cmds"],
                  f"Restarted med_safetyd preserved KVO latch with 0 INFUSING cmds (hold={s_post_sr2['reset_hold_kvo']}, infuse_cmds={psr0['infuse_cmds']}->{psr1['infuse_cmds']})")
            check(code_sr_ok == 200 and psr2["mode"] == "INFUSING" and psr2["infuse_cmds"] == psr0["infuse_cmds"] + 1 and psr2["gen"] > psr1["active_gen"],
                  f"Restarted med_safetyd resynced generation and restored INFUSING 10.0 on verified reset (gen={psr2['gen']} > active_gen={psr1['active_gen']})")
            check(code_l1 == 500 and ppr1 is not None and ppr2["pid"] != old_ppid,
                  f"SLM restarted pump_rm with new PID ({old_ppid} -> {ppr2['pid']})")
            check(ppr2["mode"] == "KVO_SAFE" and ppr2["infuse_cmds"] == 0 and s_post_pr["reset_hold_kvo"] == 1,
                  f"Restarted pump_rm booted in KVO_SAFE with 0 INFUSING cmds while latched (mode={ppr2['mode']}, infuse_cmds={ppr2['infuse_cmds']}, hold={s_post_pr['reset_hold_kvo']})")
            check(code_pr_ok == 200 and ppr3["mode"] == "INFUSING" and ppr3["infuse_cmds"] == 1,
                  f"Follow-up verified reset after pump_rm restart issued exactly 1 INFUSING 10.0 cmd (infuse_cmds={ppr3['infuse_cmds']})")
    finally:
        run_ssh(args.ssh_port, args.user, args.key, "echo 'FAIL_GET_AFTER_CLEAR=0 HYPOXIA=0 DRIFT=0' > /dev/med/vitals")

    # Step 7: Reset & Audit Verification
    print("\n=== 7. Reset nominal and inspect SHA-256 audit ring (max 128) & slog2 ===")
    rc, out = run_ssh(args.ssh_port, args.user, args.key,
                      "echo DRIFT=0 > /dev/med/vitals; sleep 6; cat /dev/med/blackbox | tail -n 10; slog2info | grep -i medvault | tail -n 6")
    print(out)
    time.sleep(0.8)
    s_final = fetch_state(args.http_port)
    if args.verify:
        check(s_final["audit_chain_valid"] == 1, "SHA-256 audit ring verified valid")
        check(s_final["secpol_active"] == 1, "secpol.bin file present")
        check(s_final["advisory"]["model_label"] == "NOMINAL", f"MLP returned to NOMINAL after reset (got {s_final['advisory']['model_label']})")

    if not args.verify:
        print("\nSUMMARY: OBSERVATION RUN COMPLETE (--verify not set; assertions skipped)")
        return 0
    if failures:
        print(f"\nSUMMARY: {len(failures)} FAILURE(S) ({checks_run} checks):")
        for f in failures:
            print("  -", f)
        return 1
    print(f"\nSUMMARY: ALL CHECKS PASSED ({checks_run} checks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

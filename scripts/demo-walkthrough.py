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
import subprocess
import sys
import time
import urllib.error
import urllib.request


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
    args = ap.parse_args()

    failures: list[str] = []

    def check(cond: bool, msg: str):
        status = "PASS" if cond else "FAIL"
        print(f"  [{status}] {msg}")
        if not cond:
            failures.append(msg)

    # Ensure clean nominal baseline before verification steps
    run_ssh(args.ssh_port, args.user, args.key, "echo 'HYPOXIA=0 DRIFT=0' > /dev/med/vitals; sleep 4")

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

    if failures:
        print(f"\nSUMMARY: {len(failures)} FAILURE(S):")
        for f in failures:
            print("  -", f)
        return 1
    print("\nSUMMARY: ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())

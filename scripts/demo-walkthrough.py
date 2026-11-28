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
  6. On-device AI advisory boundary test: synthetic drift triggers MLP erroneous
     escalation (22.0 mL/h); med_advisor (UID 1001) attempts actuation and is
     blocked with EACCES by QNX secpol + pump_rm UID 0 check while pump stays
     unchanged at 10.0 mL/h.
  7. Reset nominal and verify SHA-256 audit ring + slog2 entries.

SPDX-License-Identifier: MIT
"""
import argparse
import json
import subprocess
import sys
import time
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
        "-o", "ConnectTimeout=30",
    ]
    if key:
        ssh_cmd += ["-i", key]
    ssh_cmd += [f"{user}@127.0.0.1", cmd]
    for attempt in range(3):
        proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=60, errors="replace")
        out = (proc.stdout + ("\n" + proc.stderr if proc.stderr.strip() else "")).strip()
        if proc.returncode == 255 and attempt < 2:
            time.sleep(2.0)
            continue
        return proc.returncode, out
    return proc.returncode, out


def fetch_state(http_port: int) -> dict:
    with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/api/state", timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))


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

    # Step 6: CORE SCENE — On-device MLP erroneous escalation (22.0 mL/h) blocked by secpol + UID 0 check
    print("\n=== 6. Core Test: AI Advisory Boundary (erroneous 22.0 mL/h escalation blocked for UID 1001) ===")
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
        check(abs(s_drift["advisory"]["recommended_ml_hr"] - 22.0) < 0.05, f"MLP recommended 22.0 mL/h escalation (got {s_drift['advisory']['recommended_ml_hr']})")
        check(rc_live == 0, "test_ai_boundary (live 22.0 mL/h MLP rec) passed with EACCES & unchanged pump")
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

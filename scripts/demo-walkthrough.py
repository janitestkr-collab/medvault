#!/usr/bin/env python3
"""
Interactive CLI walkthrough for MedVault running on QNX OS 8.0 (QEMU x86_64).
Exercises the application's resource managers, UID write guard, vitals_rm SIGSEGV
and SLM restart config, synthetic hypoxia KVO mode, and in-memory SHA-256 audit log.
"""
import argparse
import subprocess
import sys


def run_ssh(port: int, user: str, key: str, cmd: str) -> str:
    ssh_cmd = [
        "ssh",
        "-p", str(port),
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=NUL",
        "-o", "LogLevel=ERROR",
        "-o", "BatchMode=yes",
        "-o", "Ciphers=aes128-ctr",
        "-o", "MACs=hmac-sha2-256",
        "-o", "ConnectTimeout=10",
    ]
    if key:
        ssh_cmd += ["-i", key]
    ssh_cmd += [f"{user}@127.0.0.1", cmd]
    proc = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=30, errors="replace")
    return (proc.stdout + ("\n" + proc.stderr if proc.stderr.strip() else "")).strip()


def main() -> int:
    ap = argparse.ArgumentParser(description="Walk through MedVault features on a running QNX OS 8.0 target.")
    ap.add_argument("--ssh-port", type=int, default=2222)
    ap.add_argument("--user", default="root")
    ap.add_argument("--key", default="")
    args = ap.parse_args()

    steps = [
        ("1. Target environment and mounted QNX resource managers",
         "uname -a && ls -la /dev/med /dev/name/local && getfacl /dev/med/pump"),
        ("2. Initial synthetic vitals and pump state",
         "cat /dev/med/vitals && cat /dev/med/pump"),
        ("3. Unprivileged write guard demonstration (UID 2000)",
         "/data/medvault/bin/rogue_overdose && cat /dev/med/pump"),
        ("4. Send SIGSEGV to vitals_rm and inspect observed PIDs and pump state",
         "slay -s SEGV vitals_rm; sleep 5; cat /dev/med/vitals && cat /dev/med/pump"),
        ("5. Start 4s low-priority CPU load and inject synthetic hypoxia",
         "/data/medvault/bin/cpu_storm 4 4 >/dev/null 2>&1 & echo HYPOXIA=1 > /dev/med/vitals; sleep 2; cat /dev/med/vitals && cat /dev/med/pump"),
        ("6. Reset nominal synthetic vitals and display recent SHA-256 audit entries (max 128) & slog2",
         "echo HYPOXIA=0 > /dev/med/vitals; sleep 1; cat /dev/med/blackbox | tail -n 10; slog2info | grep -i medvault | tail -n 6"),
    ]

    for title, cmd in steps:
        print(f"\n=== {title} ===\n$ {cmd}")
        print(run_ssh(args.ssh_port, args.user, args.key, cmd))
    return 0


if __name__ == "__main__":
    sys.exit(main())

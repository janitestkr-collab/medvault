#!/bin/sh
# Target-side launcher for MedVault running on QNX OS 8.0 x86_64
set -e

BASE=/data/medvault
BIN=$BASE/bin
export LD_LIBRARY_PATH="$BASE/lib:${LD_LIBRARY_PATH:-/proc/boot:/system/lib:/system/lib/dll}"

# Stop any previous instances cleanly and reset cold-boot latch state
slay -f slm telemetry_httpd med_safetyd med_advisor vitals_rm pump_rm blackbox_rm >/dev/null 2>&1 || true
rm -f "$BASE/etc/safety_latch.state" "$BASE/etc/safety_latch.state.tmp"
sleep 1

# Activate compiled QNX 8.0 security policy at /proc/boot/secpol.bin
# (secpol_resmgr_attach() reads this automatically to apply mount_point ACLs)
if [ -f "$BASE/etc/secpol.bin" ]; then
  ln -sPf "$BASE/etc/secpol.bin" /proc/boot/secpol.bin
  echo "[medvault] Linked /proc/boot/secpol.bin -> $BASE/etc/secpol.bin"
fi

# Ensure slogger2 is running for QNX slog2 audit mirroring
if ! pidin -p slogger2 >/dev/null 2>&1; then
  slogger2 &
  sleep 1
fi

SLM_BIN=""
if [ -x "$BIN/slm" ]; then
  SLM_BIN="$BIN/slm"
elif command -v slm >/dev/null 2>&1; then
  SLM_BIN="$(command -v slm)"
fi

if [ -n "$SLM_BIN" ]; then
  echo "[medvault] Launching via QNX SLM ($SLM_BIN) with auto-recovery..."
  on -d "$SLM_BIN" -b 1 -r restart "$BASE/etc/slm_config.xml" >/tmp/medvault_slm.log 2>&1 </dev/null
  i=0
  while [ $i -lt 16 ]; do
    if [ -e /dev/med/vitals ] && [ -e /dev/med/pump ] && [ -e /dev/name/local/medvault_safety ]; then
      break
    fi
    sleep 1
    i=$((i + 1))
  done
  sleep 1
else
  echo "[medvault] slm not found; starting daemons with watchdog loop..."
  "$BIN/blackbox_rm" >/tmp/blackbox_rm.log 2>&1 &
  sleep 1
  "$BIN/pump_rm" >/tmp/pump_rm.log 2>&1 &
  sleep 1
  ( while true; do "$BIN/vitals_rm" >>/tmp/vitals_rm.log 2>&1; sleep 1; done ) &
  sleep 1
  "$BIN/med_advisor" >/tmp/med_advisor.log 2>&1 &
  sleep 1
  "$BIN/med_safetyd" >/tmp/med_safetyd.log 2>&1 &
  sleep 1
  "$BIN/telemetry_httpd" >/tmp/telemetry_httpd.log 2>&1 &
  sleep 1
fi

echo "[medvault] Mounted /dev/med resource managers:"
ls -la /dev/med
echo "[medvault] secpol_resmgr_attach ACL on /dev/med/pump:"
getfacl /dev/med/pump || true
echo "[medvault] Registered native QNX IPC channels:"
ls -la /dev/name/local
echo "[medvault] Active MedVault processes:"
pidin -F "%a %N %p %r" | grep -E "vitals_rm|pump_rm|blackbox_rm|med_safetyd|med_advisor|telemetry_httpd|slm" || true

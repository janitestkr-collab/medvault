@echo off
setlocal
if "%QNX_SDP_ROOT%"=="" set "QNX_SDP_ROOT=D:\qnx800"
call "%QNX_SDP_ROOT%\qnxsdp-env.bat"
if errorlevel 1 (
  echo [ERROR] Failed to load %QNX_SDP_ROOT%\qnxsdp-env.bat
  exit /b 1
)

if not exist build mkdir build

set "CFLAGS=-Vgcc_ntox86_64 -O2 -Wall -Wextra -Iinclude -DUSE_SECPOL"

echo [1/10] Building vitals_rm...
qcc %CFLAGS% src\vitals_rm\main.c -o build\vitals_rm -lsecpol -lslog2 || exit /b 1

echo [2/10] Building pump_rm...
qcc %CFLAGS% src\pump_rm\main.c -o build\pump_rm -lsecpol -lslog2 || exit /b 1

echo [3/10] Building blackbox_rm...
qcc %CFLAGS% src\blackbox_rm\main.c -o build\blackbox_rm -lsecpol -lslog2 || exit /b 1

echo [4/10] Building med_safetyd...
qcc %CFLAGS% src\med_safetyd\main.c -o build\med_safetyd -lslog2 || exit /b 1

echo [5/10] Building med_advisor...
qcc %CFLAGS% src\med_advisor\main.c -o build\med_advisor -lslog2 -lm || exit /b 1

echo [6/10] Building telemetry_httpd...
qcc %CFLAGS% src\telemetry_httpd\main.c -o build\telemetry_httpd -lsocket || exit /b 1

echo [7/10] Building rogue_overdose...
qcc %CFLAGS% src\fault_tools\rogue_overdose.c -o build\rogue_overdose || exit /b 1

echo [8/10] Building cpu_storm...
qcc %CFLAGS% src\fault_tools\cpu_storm.c -o build\cpu_storm || exit /b 1

echo [9/10] Building test_ai_boundary...
qcc %CFLAGS% src\fault_tools\test_ai_boundary.c -o build\test_ai_boundary || exit /b 1

echo [10/10] Compiling QNX 8.0 security policy (secpol)...
secpolcompile -o build\secpol.bin qnx_config\medvault.secpol || exit /b 1

echo [OK] All MedVault x86_64 binaries and secpol.bin built in build\
endlocal

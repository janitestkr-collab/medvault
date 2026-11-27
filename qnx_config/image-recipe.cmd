@echo off
REM Reproducible QNX OS 8.0 x86_64 QEMU Image Recipe for Windows
REM Requires: QNX SDP 8.0 installed at %QNX_SDP_ROOT% (default D:\qnx800)
setlocal
if "%QNX_SDP_ROOT%"=="" set "QNX_SDP_ROOT=D:\qnx800"
if "%VM_DIR%"=="" set "VM_DIR=D:\qnx-work\vm-x86_64"
if "%SSH_PUB%"=="" set "SSH_PUB=D:/qnx-work/ssh/id_qnx.pub"

call "%QNX_SDP_ROOT%\qnxsdp-env.bat" || exit /b 1
if not exist "%VM_DIR%" mkdir "%VM_DIR%"
cd /d "%VM_DIR%"

REM Note: use forward slashes in --ssh-ident path on Windows
mkqnximage --type=qemu --arch=x86_64 --hostname=medvault --ssh-ident=%SSH_PUB% --build --force
endlocal

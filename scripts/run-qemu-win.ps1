<#
.SYNOPSIS
  Launch QNX OS 8.0 x86_64 target image in Windows QEMU (TCG mode, zero Windows feature changes).
#>
param(
  [string]$QemuExe = "D:\qnx-work\qemu\qemu-system-x86_64.exe",
  [string]$VmDir   = "D:\qnx-work\vm-x86_64",
  [string]$Accel   = "tcg",
  [int]$Cpus       = 2,
  [string]$Mem     = "2G",
  [int]$SshPort    = 2222,
  [int]$HttpPort   = 8080
)

$ErrorActionPreference = "Stop"
$ifs = Join-Path $VmDir "output\ifs.bin"
$disk = Get-ChildItem (Join-Path $VmDir "output\disk-*.vmdk") -ErrorAction SilentlyContinue | Select-Object -First 1

if (-not (Test-Path $QemuExe)) { throw "QEMU not found: $QemuExe" }
if (-not (Test-Path $ifs))     { throw "IFS image not found: $ifs" }
if (-not $disk)                { throw "Virtual disk not found in $VmDir\output" }

$argsList = @(
  "-accel", $Accel,
  "-cpu", "max",
  "-machine", "pc",
  "-smp", "$Cpus",
  "-m", $Mem,
  "-drive", "file=$($disk.FullName),if=ide,id=drv0",
  "-kernel", $ifs,
  "-netdev", "user,id=net0,hostfwd=tcp:127.0.0.1:${SshPort}-:22,hostfwd=tcp:127.0.0.1:${HttpPort}-:8080",
  "-device", "virtio-net-pci,netdev=net0",
  "-nographic",
  "-serial", "mon:stdio"
)

Write-Host "[run-qemu-win] Booting QNX 8.0 x86_64 ($Accel) SSH=127.0.0.1:$SshPort HTTP=http://127.0.0.1:$HttpPort"
& $QemuExe @argsList

# build-procctl.ps1 - compile ProcCtl.cpp with MSVC in the guest / real laptop and run selftest.
# Prerequisites: lab/provision-toolchain.ps1 (VM) or lab/laptop/provision-laptop.ps1 (x64 laptop).
#
# ARM64 VM (default):
#   ./vmctl push --vm work lab/ProcCtl.cpp 'C:\ProgramData\Microsoft\Windows\CacheData\ProcCtl.cpp'
#   ./vmctl run-ps --vm work --timeout 300 --label build-procctl lab/build-procctl.ps1
# x64 real hardware (elevated PowerShell):
#   Copy-Item C:\ProgramData\Microsoft\Windows\CacheData\app\lab\ProcCtl.cpp C:\ProgramData\Microsoft\Windows\CacheData\ProcCtl.cpp -Force
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\Microsoft\Windows\CacheData\app\lab\build-procctl.ps1 -Arch x64
# Exits nonzero if the build or any self-test check fails. Output is plain text (logged by vmctl).
[CmdletBinding()]
param(
    [ValidateSet('arm64', 'x64')]
    [string]$Arch = 'arm64',
    [string]$Root = 'C:\ProgramData\Microsoft\Windows\CacheData'
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = $Root
$src = Join-Path $root 'ProcCtl.cpp'
$exe = Join-Path $root 'procmod.exe'
$obj = Join-Path $root 'procmod.obj'

if (-not (Test-Path $src)) { throw "source not found: $src (push/copy lab/ProcCtl.cpp there first)" }

if ($Arch -eq 'x64') {
    $vcComponent = 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'
    $targetArch = 'x64'
    $hostArch = 'x64'
} else {
    $vcComponent = 'Microsoft.VisualStudio.Component.VC.Tools.ARM64'
    $targetArch = 'arm64'
    $hostArch = 'arm64'
}

$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw "vswhere.exe not found at $vswhere" }
$vsPath = & $vswhere -latest -products * -requires $vcComponent -property installationPath | Select-Object -First 1
if (-not $vsPath) { throw "Visual Studio with $vcComponent not found" }
$devcmd = Join-Path $vsPath 'Common7\Tools\VsDevCmd.bat'
if (-not (Test-Path $devcmd)) { throw "VsDevCmd.bat not found under $vsPath" }

if (Test-Path $exe) { Remove-Item -Force $exe }
if (Test-Path $obj) { Remove-Item -Force $obj }

Write-Output "== build ($Arch) =="
$clArgs = '/nologo /Brepro /std:c++17 /EHsc /W4 /WX /O2 "' + $src + '" /Fe:"' + $exe + '" /Fo:"' + $obj + '"'
$cmdline = 'call "' + $devcmd + '" -arch=' + $targetArch + ' -host_arch=' + $hostArch + ' -no_logo && cl ' + $clArgs
& cmd.exe /c $cmdline
if ($LASTEXITCODE -ne 0) { throw "cl failed with exit code $LASTEXITCODE" }
if (-not (Test-Path $exe)) { throw 'procmod.exe was not produced' }
Write-Output ("built: {0} ({1} bytes)" -f $exe, (Get-Item $exe).Length)

Write-Output "== selftest =="
& $exe selftest
if ($LASTEXITCODE -ne 0) { throw "selftest failed with exit code $LASTEXITCODE" }

Write-Output "== version =="
& $exe version
if ($LASTEXITCODE -ne 0) { throw "version failed with exit code $LASTEXITCODE" }

Write-Output "== list (read-only) =="
& $exe list | Select-Object -First 8
if ($LASTEXITCODE -ne 0) { throw "list failed with exit code $LASTEXITCODE" }

Write-Output ("SUMMARY: process module built built with MSVC for {0}; selftest + read-only list passed" -f $Arch)

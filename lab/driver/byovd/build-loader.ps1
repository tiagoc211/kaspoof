# Build the user-mode BYOVD loader (OemCfgLoader.exe) for Windows.
# The vulnerable signed driver (iqvw64e.sys) is packaged only for x64.
param(
    [string]$Src = 'C:\OemCfgLab\lab\driver\byovd\OemCfgLoader.cpp',
    [string]$Out = 'C:\ProgramData\OemCfg\OemCfgLoader.exe',
    [ValidateSet('x64', 'arm64')][string]$Arch = 'x64'
)
$ErrorActionPreference = 'Stop'
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if ($Arch -eq 'x64') {
    $req = 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'
    $vsArch = 'x64'
} else {
    $req = 'Microsoft.VisualStudio.Component.VC.Tools.ARM64'
    $vsArch = 'arm64'
}
$vsPath = & $vswhere -latest -products * -requires $req -property installationPath | Select-Object -First 1
if (-not $vsPath) { throw ('VS ' + $Arch + ' C++ tools not found') }
$devcmd = Join-Path $vsPath 'Common7\Tools\VsDevCmd.bat'
$objDir = Split-Path -Parent $Out
if (-not (Test-Path -LiteralPath $objDir)) { New-Item -ItemType Directory -Force -Path $objDir | Out-Null }
$obj = [IO.Path]::ChangeExtension($Out, '.obj')
if (Test-Path -LiteralPath $Out) { Remove-Item -Force -LiteralPath $Out }
foreach ($p in @($Src)) { if (-not (Test-Path -LiteralPath $p)) { throw "missing source: $p" } }
$cl = '/nologo /Brepro /O2 /W3 /EHsc /std:c++17 /DUNICODE /D_UNICODE /Fo:"' + $obj + '" /Fe:"' + $Out + '" "' + $Src + '" /link /NOLOGO /Brepro /SUBSYSTEM:CONSOLE advapi32.lib ntdll.lib'
$cmdline = 'call "' + $devcmd + '" -arch=' + $vsArch + ' -host_arch=' + $vsArch + ' -no_logo && cl ' + $cl
& cmd.exe /c $cmdline
if ($LASTEXITCODE -ne 0) { throw "cl/link failed: $LASTEXITCODE" }
if (Test-Path -LiteralPath $obj) { Remove-Item -Force -LiteralPath $obj -ErrorAction SilentlyContinue }
Write-Output ("built {0} ({1} bytes)" -f $Out, (Get-Item -LiteralPath $Out).Length)

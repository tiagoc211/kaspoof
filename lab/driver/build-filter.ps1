# Build the DiskDrive upper-filter driver lab/driver/OemCfgFilter.c in the work
# guest with MSVC + WDK 10.0.26100 (plain WDM, no KMDF/WDF libs).
# OemCfgFilter.c includes lab/driver/OemCfgNet.h from the same directory (the
# live network runtime identity layer); keep both files together.
# Push OemCfgFilter.c + OemCfgRuntime.c/.h + OemCfgNet.h to
# C:\ProgramData\Microsoft\Windows\CacheData\driver\ first.
# -Arch arm64 builds for the work VM; -Arch x64 builds for the HP OMEN laptop.
param(
    [string]$Src = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\filter.c',
    [string]$RuntimeSrc = '',
    [string]$Out = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\storflt.sys',
    [ValidateSet('arm64', 'x64')][string]$Arch = 'arm64',
    [string]$WdkRoot = 'C:\Program Files (x86)\Windows Kits\10',
    [string]$SdkVer = '10.0.26100.0'
)
$ErrorActionPreference = 'Stop'
if ($Arch -eq 'x64') {
    $req = 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'
    $vsArch = 'x64'
    $machine = 'X64'
    $defs = '/D_AMD64_ /DAMD64 /D_WIN64'
} else {
    $req = 'Microsoft.VisualStudio.Component.VC.Tools.ARM64'
    $vsArch = 'arm64'
    $machine = 'ARM64'
    $defs = '/D_ARM64_ /DARM64 /D_WIN64'
}
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
$vsPath = & $vswhere -latest -products * -requires $req -property installationPath | Select-Object -First 1
if (-not $vsPath) { throw "VS $Arch tools not found" }
$devcmd = Join-Path $vsPath 'Common7\Tools\VsDevCmd.bat'
$kmInclude = Join-Path $WdkRoot "Include\$SdkVer\km"
$sharedInclude = Join-Path $WdkRoot "Include\$SdkVer\shared"
$kmLib = Join-Path $WdkRoot "Lib\$SdkVer\km\$Arch"
foreach ($p in $kmInclude, $sharedInclude, $kmLib) {
    if (-not (Test-Path $p)) { throw "WDK path missing: $p" }
}
if (-not $RuntimeSrc) { $RuntimeSrc = Join-Path (Split-Path -Parent $Src) 'OemCfgRuntime.c' }
foreach ($p in @($Src, $RuntimeSrc)) { if (-not (Test-Path -LiteralPath $p)) { throw "missing input: $p" } }
$obj = [IO.Path]::ChangeExtension($Out, '.obj')
$runtimeObj = Join-Path (Split-Path -Parent $obj) 'OemCfgRuntime.obj'
foreach ($o in @($obj, $runtimeObj)) { if (Test-Path -LiteralPath $o) { Remove-Item -Force -LiteralPath $o } }
if (Test-Path $Out) { Remove-Item -Force $Out }
$includeFlags = ' /I"' + $kmInclude + '" /I"' + $sharedInclude + '" /I"' + (Split-Path -Parent $Src) + '"'
$common = '/nologo /Brepro /c /GS- /Od /W4 /WX /Zl ' + $defs + $includeFlags
$clFilter = $common + ' /Fo:"' + $obj + '" "' + $Src + '"'
$clRuntime = $common + ' /Fo:"' + $runtimeObj + '" "' + $RuntimeSrc + '"'
$cmdline = 'call "' + $devcmd + '" -arch=' + $vsArch + ' -host_arch=' + $vsArch + ' -no_logo && cl ' + $clFilter + ' && cl ' + $clRuntime
& cmd.exe /c $cmdline
if ($LASTEXITCODE -ne 0) { throw "cl failed: $LASTEXITCODE" }
$lnk = '/NOLOGO /Brepro /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MACHINE:' + $machine +
    ' /LIBPATH:"' + $kmLib + '" /OUT:"' + $Out + '" "' + $obj + '" "' + $runtimeObj + '" ntoskrnl.lib'
$cmdline2 = 'call "' + $devcmd + '" -arch=' + $vsArch + ' -host_arch=' + $vsArch + ' -no_logo && link ' + $lnk
& cmd.exe /c $cmdline2
if ($LASTEXITCODE -ne 0) { throw "link failed: $LASTEXITCODE" }
Write-Output ("built {0} ({1} bytes)" -f $Out, (Get-Item $Out).Length)

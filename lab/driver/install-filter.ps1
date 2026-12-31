# install-filter.ps1 - install/uninstall/status for the OemCfgFilter DiskDrive
# class upper filter (lab/driver/OemCfgFilter.c).
#   install : copy OemCfgFilter.sys to System32\drivers, create the boot-start kernel
#             service, write Parameters\Seed, append "OemCfgFilter" to the DiskDrive
#             class UpperFilters -> reboot required.
#   uninstall: remove "OemCfgFilter" from UpperFilters, delete the service, try to
#             delete the .sys -> reboot required.
#   status   : service, UpperFilters, file, seed tokens (no raw disk identifiers).
param(
    [ValidateSet('install', 'uninstall', 'status')]
    [string]$Action = 'status',
    [string]$Built = 'C:\ProgramData\Microsoft\Windows\CacheData\driver\OemCfgFilter.sys',
    [string]$Sys = 'C:\Windows\System32\drivers\OemCfgFilter.sys',
    [string]$Service = 'OemCfgFilter',
    [string]$Seed = '',
    [string]$ClassKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E967-E325-11CE-BFC1-08002BE10318}'
)
$ErrorActionPreference = 'Continue'
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$Service"

function Get-Upper {
    $p = Get-ItemProperty -Path $ClassKey -ErrorAction SilentlyContinue
    if ($null -eq $p -or $null -eq $p.UpperFilters) { return @() }
    return @($p.UpperFilters | Where-Object { $_ -ne '' })
}
function Show-Status {
    $svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
    Write-Output ("service_present=" + [bool]$svc + " service_state=" + $(if ($svc) { [string]$svc.Status } else { 'Absent' }))
    $uf = Get-Upper
    Write-Output ("upper_filters=" + ($uf -join ','))
    Write-Output ("in_upper_filters=" + ($uf -contains $Service))
    Write-Output ("sys_file=" + (Test-Path -LiteralPath $Sys))
    $seedProp = Get-ItemProperty -Path (Join-Path $svcKey 'Parameters') -Name Seed -ErrorAction SilentlyContinue
    Write-Output ("seed_registered=" + ($null -ne $seedProp))
    $st = & sc.exe query $Service 2>&1 | Out-String
    Write-Output ("sc_state_running=" + [bool]($st -match 'RUNNING'))
}

if ($Action -eq 'status') { Show-Status; exit 0 }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Output ("isAdmin=" + $isAdmin)
if (-not $isAdmin) { exit 1 }

if ($Action -eq 'install') {
    if (-not (Test-Path -LiteralPath $Built)) { Write-Output "built_missing=True"; exit 1 }
    $svc = Get-Service -Name $Service -ErrorAction SilentlyContinue
    $serviceExisted = [bool]$svc

    # Safe driver replacement: a loaded boot-start kernel driver cannot be
    # overwritten, but its file can be renamed and the new image copied in.
    $swap = 'copy'
    if (Test-Path -LiteralPath $Sys) {
        try {
            Copy-Item -LiteralPath $Built -Destination $Sys -Force -ErrorAction Stop
            $swap = 'overwrite'
        } catch {
            $oldLeaf = (Split-Path -Leaf $Sys) + '.old'
            $oldPath = Join-Path (Split-Path -Parent $Sys) $oldLeaf
            if (Test-Path -LiteralPath $oldPath) { Remove-Item -LiteralPath $oldPath -Force -ErrorAction SilentlyContinue }
            Rename-Item -LiteralPath $Sys -NewName $oldLeaf -Force -ErrorAction Stop
            Copy-Item -LiteralPath $Built -Destination $Sys -Force -ErrorAction Stop
            $swap = 'rename_copy'
        }
    } else {
        Copy-Item -LiteralPath $Built -Destination $Sys -Force -ErrorAction Stop
    }

    # Reuse an existing service registration (never sc delete a running boot
    # filter and immediately recreate it). Create it only when absent.
    if ($serviceExisted) {
        $out = & sc.exe config $Service start= boot binPath= "\SystemRoot\System32\drivers\OemCfgFilter.sys" 2>&1 | Out-String
        Write-Output ("sc_config_rc=" + $LASTEXITCODE)
        Write-Output "service_created=False"
    } else {
        $out = & sc.exe create $Service type= kernel start= boot binPath= "\SystemRoot\System32\drivers\OemCfgFilter.sys" DisplayName= "OEM Configuration Filter" 2>&1 | Out-String
        Write-Output ("sc_create_rc=" + $LASTEXITCODE)
        Write-Output "service_created=True"
    }
    Write-Output ("service_existed=" + $serviceExisted)
    Write-Output ("sys_swap=" + $swap)

    $paramKey = Join-Path $svcKey 'Parameters'
    if (-not (Test-Path -LiteralPath $paramKey)) { New-Item -Path $paramKey -Force | Out-Null }
    $existingSeed = ''
    try { $existingSeed = [string](Get-ItemProperty -Path $paramKey -Name Seed -ErrorAction Stop).Seed } catch { }
    $seedExplicit = $PSBoundParameters.ContainsKey('Seed')
    if (($seedExplicit -and $Seed) -or (-not $existingSeed)) {
        Set-ItemProperty -Path $paramKey -Name Seed -Value $Seed -Type String
        Write-Output "seed_preserved=False"
    } else {
        Write-Output "seed_preserved=True"
    }

    $uf = Get-Upper
    if ($uf -notcontains $Service) { $uf = @($uf) + $Service }
    if (($uf -join ',') -ne ((Get-Upper) -join ',')) {
        Set-ItemProperty -Path $ClassKey -Name UpperFilters -Value ([string[]]$uf) -Type MultiString
        Start-Sleep -Milliseconds 300
    }
    $uf2 = Get-Upper
    Write-Output ("upper_filters_after=" + ($uf2 -join ','))
    Write-Output ("upper_filters_ok=" + ($uf2 -contains $Service))
    Write-Output ("sys_file_after=" + (Test-Path -LiteralPath $Sys))
    Write-Output ("reboot_required=True")
    exit 0
}

if ($Action -eq 'uninstall') {
    $uf = @(Get-Upper | Where-Object { $_ -ne $Service })
    if ($uf.Count -eq 0) {
        Remove-ItemProperty -Path $ClassKey -Name UpperFilters -ErrorAction SilentlyContinue
    } else {
        Set-ItemProperty -Path $ClassKey -Name UpperFilters -Value ([string[]]$uf) -Type MultiString
    }
    Start-Sleep -Milliseconds 300
    $uf2 = @(Get-Upper)
    Write-Output ("upper_filters_after=" + ($uf2 -join ','))
    Write-Output ("removed_from_upper=" + (-not ($uf2 -contains $Service)))
    & sc.exe delete $Service 2>&1 | Out-Null
    Write-Output ("sc_delete_rc=" + $LASTEXITCODE)
    Remove-Item -LiteralPath $Sys -Force -ErrorAction SilentlyContinue
    Write-Output ("sys_file_after=" + (Test-Path -LiteralPath $Sys))
    Write-Output ("service_present_after=" + [bool](Get-Service -Name $Service -ErrorAction SilentlyContinue))
    Write-Output ("reboot_required=True")
    exit 0
}

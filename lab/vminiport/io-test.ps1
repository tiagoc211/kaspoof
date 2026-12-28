$ErrorActionPreference='Stop'
$d = Get-Disk -Number 1
"before: style=" + $d.PartitionStyle + " size=" + $d.Size + " model=" + $d.Model
if ($d.PartitionStyle -eq 'RAW') { Initialize-Disk -Number 1 -PartitionStyle MBR -Confirm:$false | Out-Null }
$p = New-Partition -DiskNumber 1 -UseMaximumSize -AssignDriveLetter
Start-Sleep -Seconds 2
$dl = [string]$p.DriveLetter
$v = Format-Volume -DriveLetter $dl -FileSystem NTFS -NewFileSystemLabel 'OemVStore' -Confirm:$false
"volume=$dl file_system=" + $v.FileSystem + " size=" + $v.Size
$src = 'C:\Windows\System32\notepad.exe'
$dst = ($dl + ':\copy.bin')
Copy-Item $src $dst -Force
$h1=(Get-FileHash $src).Hash; $h2=(Get-FileHash $dst).Hash
"small_copy_hash_match=" + ($h1 -eq $h2) + " bytes=" + (Get-Item $dst).Length
$rnd = New-Object byte[] (8MB); (New-Object Random 42).NextBytes($rnd); [IO.File]::WriteAllBytes(($dl + ':\rand8m.bin'), $rnd)
$h3=(Get-FileHash ($dl + ':\rand8m.bin')).Hash
"rand8m_written=True hash=" + $h3.Substring(0,12) + " len=" + (Get-Item ($dl + ':\rand8m.bin')).Length
$h4=(Get-FileHash $src).Hash; "small_copy_hash_match_after=" + ($h1 -eq $h4)
Remove-Item ($dl + ':\rand8m.bin') -Force; "after_delete_exists=" + (Test-Path ($dl + ':\rand8m.bin'))
$ck = & chkdsk.exe ($dl + ':') 2>&1 | Out-String
"chkdsk=" + (($ck -split "`r?`n" | Where-Object { $_ -match 'total disk space|available|bad|errors|scanned' } | ForEach-Object { $_.Trim() }) -join ' | ')
Get-Disk -Number 1 | ForEach-Object { 'getdisk: model=' + $_.Model + ' serial=' + $_.SerialNumber + ' fw=' + $_.FirmwareVersion + ' bus=' + $_.BusType + ' size=' + $_.Size + ' part=' + $_.PartitionStyle }
Get-PhysicalDisk | Where-Object { $_.Size -eq 33554432 } | ForEach-Object { 'physdisk: friendly=' + $_.FriendlyName + ' model=' + $_.Model + ' serial=' + $_.SerialNumber + ' media=' + $_.MediaType + ' bus=' + $_.BusType }
Get-CimInstance Win32_DiskDrive | Where-Object { $_.Size -eq 33554432 } | ForEach-Object { 'windisk: model=' + $_.Model + ' serial=' + $_.SerialNumber + ' fw=' + $_.FirmwareRevision + ' pnp=' + $_.PNPDeviceID + ' parts=' + $_.Partitions }
'pnp_friendly=' + (Get-PnpDevice -InstanceId 'SCSI\DISK&VEN_ATA&PROD_WDC_WD10EZEX-08W\1&33F589A1&0&000000').FriendlyName
'storage_fw_info=' + ((Get-StorageFirmwareInformation -FriendlyName 'ATA WDC WD10EZEX-08W SCSI Disk Device' -ErrorAction SilentlyContinue).FirmwareVersion)

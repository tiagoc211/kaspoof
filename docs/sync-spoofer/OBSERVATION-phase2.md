# Sync loader — phase 2 (post-reboot "Load driver") observation — 2026-12-31 02:44–03:02 UTC

Host renamed LAPTOP-0K4D7OLJ -> DESKTOP-C35FC06 (in effect at boot 02:44:04).
Loader: C:\Users\costa\Downloads\loader.exe PID 8848, hwnd 0x305C4, rect (310,102)-(1610,977), Session 1, elevated.

## Timeline (UTC)
- 02:44:04 boot (LastBootUpTime)
- 02:45:21 loader PID 8848 starts
- 02:46:01 baseline2.json (pre-click). Pre-click HWID state differs from before.json:
  Computer name, MachineGuid, MachineId, C/D/E volume serials, Ethernet MAC (changed in the 02:38:54–02:44:04 reboot window).
  AsIO3.sys (new driver file) + Asusgio3 service already present, Stopped; file/key created 02:43:14.47.
- 02:46:11 monitor pid 19432 started; 02:46:11.654 pktmon pkt3.etl started; DNS flushed
- 02:46:32.144 CLICK "Load driver" at (1270,630) — pixel verified RGB(53,106,179); foreground = 0x305C4
- 02:46:33..02:52:5x progress overlay "Getting things ready." with rotating stage lines:
  "Starting render" / "Checking the map before taking the shortcut."
  "Mapping modules" / "Verifying the current changes." / "Moving on to the next checkpoint." / "Lining everything up."
  "Working on your session..." / "Double-checking the important bits."
  footer: "Finishing your profile can take 8-12 minutes. Keep the spoof er open while it finishes."
- 02:46:22 Defender real-time protection OFF (SecurityCenter2 productState 401664; toast 02:46:58 "Ativar proteção contra vírus"); restored ON by 03:01:40
- 02:47:10-12 Wi-Fi MAC switched -> IP changed 192.168.1.87 -> 192.168.1.107 (no long disconnect; Wi-Fi Up 390 Mbps throughout)
- 02:47:14.06 mssmbios\Data key rewritten (patched SMBiosData; new serials inside)
- 02:47:xx Asusgio3 service started (AsIO3.sys loaded; base 0xFFFFF80718930000)
- 02:49:19.89 disk class key {4d36e967-...} last write
- 02:50:37.04 wanarp key last write (Start Auto->Manual, driver stopped)
- 02:50:45.8 last loader TCP connection (141.95.72.240:5525); afterwards none
- 02:53:03 phase2_157.png = SUCCESS screen: "SESSION READY / Your fresh start is ready. / Everything finished successfully. Your hardware profile is ready for this Windows session." + "You're ready to go. / You can close the spoof er and start your game. / Completed successfully"
- 02:57:05 loader_spoof.dmp written; capture ended 02:57:08; pktmon stopped 02:59:37
- 03:01-03:02 loader still alive/responding at success screen, 0 TCP connections, Asusgio3 Running

## Kernel driver / service (the only new driver)
- Service: Asusgio3 (kernel driver, DEMAND_START / Start=3, Type=1, ImagePath \SystemRoot\System32\drivers\AsIO3.sys, DisplayName Asusgio3)
- Registry key HKLM\SYSTEM\CurrentControlSet\Services\Asusgio3 created 02:43:14.4756Z (reboot window), absent in before.json
- File: C:\Windows\System32\drivers\AsIO3.sys 59,344 bytes, created/modified 02:43:14.47, v1.02.22, "AsIO3 Driver",
  Asustek Computer Inc., Authenticode Valid (ASUSTeK COMPUTER INC.), SHA256 b8f8d07cc25f7b187f787e350018c9a8f1581e0299d070ab0ee8701d2c9743aa
  (ASUS AsIO driver, widely abused as a BYOVD / kernel R-W primitive)
- Loaded module: AsIO3.sys base 0xFFFFF80718930000, path \SystemRoot\System32\drivers\AsIO3.sys (gap to next 128 KB)
- driverquery 428 -> 429 (only new: Asusgio3); Win32_SystemDriver 428 -> 429 (Asusgio3 Stopped->Running)
- No other new service (311 names both), no new scheduled tasks, fltmc filters identical, no other new *.sys
- Other driver state changes: vwifimp Running->Stopped; wanarp Running->Stopped (Start Auto->Manual)
- No HKLM\SYSTEM\CurrentControlSet\Services keys written after 02:44 except boot-time churn and the keys above

## HWID changes (before.json -> after_driver.json, final)
- Computer name: LAPTOP-0K4D7OLJ -> DESKTOP-C35FC06 (reboot window; ComputerName key 02:43:15.65, ActiveComputerName 02:44:12.67)
- MachineGuid: 285f31a3-5de6-46a0-ae6f-65cb1c636eb2 -> f73ef84f-729a-4937-b0b4-55e1b5f8b797 (reboot window)
- MachineId: {ADB4A0B7-7D63-4399-A1C5-3033C8C12BEF} -> {28F81F78-4E99-4B72-84EA-87DF33921E35} (reboot window)
- Volume serial C: 841047DF -> 2F0652CE ; D: FA9B0DF0 -> 4F556E22 ; E: A09C51DC -> 429B6A69 (reboot window)
- Ethernet 2 MAC: E4-E7-49-34-99-7A -> E6-E7-49-C6-D6-01 (reboot window)
- Wi-Fi 2 MAC: 18-56-80-F8-11-69 -> 92-C6-1C-D9-FC-9B (phase 2)
- Bluetooth PAN MAC: 18-56-80-F8-11-6D -> 92-C6-1C-D9-FC-9F (phase 2)
- Disk 0 HGST HTS721010A9E630: Serial "      JR1000BNKPDMVE" -> "      JR1000BADACDDD"; Get-Disk UniqueId 5000CCA8E6F401C1 -> 5000CCAD19EADDCA (phase 2)
- Disk 1 SAMSUNG MZVLW256HEHP-000H1: Serial 0025_38B9_81B0_39F8. -> 0025_38B9_74A0_23A3.; UniqueId eui.002538B981B039F8 -> eui.002538B974A023A3 (phase 2)
- Win32_BIOS Serial: 5CD8477DFQ -> 2IL0531PRF
- Win32_BaseBoard Serial: PHNNA028JBL012 -> PFQSB616WIM210
- CSProduct UUID: 38444335-3734-4437-4651-E4E74934997A -> 38444335-3734-4437-4651-E6E749C6D601
- CSProduct IdentifyingNumber: 5CD8477DFQ -> 2IL0531PRF
Unchanged: disk models, Get-Disk Guid {b6e9d459-...}/{5dcf5fa9-...}, volume UniqueIds, GPU NVIDIA GeForce GTX 1060 / 32.0.15.8180,
WmiMonitorID AUO 23ED SN '0', TPM absent, SecureBoot False (UEFI), OS build 26300, OS serial, ComputerSystem manufacturer/model/RAM.

## Evidence of mechanism
- HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data SMBiosData rewritten 02:47:14.06 (len 3439):
  contains "2IL0531PRF" (BIOS serial) and "PFQSB616WIM210" (baseboard serial); original "5CD8477DFQ" no longer present.
  Live GetSystemFirmwareTable('RSMB') also returns the new serials.
- Enum\SCSI registry holds no spoofed disk serial strings -> disk serial spoof is runtime (likely via loaded AsIO3.sys kernel access), not registry.
- Adapter class keys show no NetworkAddress value (MAC changed without registry NetworkAddress).
- Defender real-time protection was disabled ~02:46:22–~03:00 then re-enabled.

## Network
- Loader (8848) to 141.95.72.240:5525: 64 monitor.log lines; persistent/repeated connects 02:46:11–02:50:45
  (~1.5 s cadence, local ports 57976..61609, first phase on IP .87 until 02:47:09, then IP .107 from 02:47:12).
  After 02:50:45 no further connections; 0 established at 02:53–03:02.
- DNS cache: no sync.top entries after flush; Windows Security toast during phase 2.

## Artifacts (C:\Users\costa\hwid-lab\runs\sync-loader-real)
- phase2_0.png (pre-click), phase2_1..274.png (click -> success; 16:9 1920x1080)
- baseline2.json, pre2-system.json, after_driver.json, diff-before-vs-afterdriver.txt, diff-baseline2-vs-afterdriver.txt
- kernel-modules-pre.*, kernel-modules-after.*, driverquery-after-load.csv, driverquery-after-driver.csv
- pkt3.etl (158,769,805 B; 133,917 pkts, 82 drops), pkt3.pcapng (159,832,548 B)
- monitor.log (phase 2 lines), phase2-capture.log
- loader_spoof.dmp (924,450,256 B = 881.6 MB, MDMP, MiniDumpWriteDump ok)
- dropped3\ (89 files, 47.4 MB): C\Windows\System32\drivers\AsIO3.sys (59,344 B), C\Users\costa\Downloads\loader.exe copy, misc temp
- recent-files-after-driver.txt

## Addendum — after success, reset and reboot (observed 03:05–03:09 UTC)
- 03:02:05 (System event 7045): second kernel driver installed — random name **ouzmmytg**, image C:\WINDOWS\system32\drivers\ouzmmytg.sys, system start, kernel-mode. Not captured before deletion.
- Loader PID 8848 exited between 03:02:04 and 03:05:10; operator reopened loader (PID 14976, 03:05:22), then reset spoofer and restarted at 03:06:31 (event 1074) -> boot 03:07:28.
- After reboot (03:08:39–03:09:11): no loader process; Asusgio3 service + AsIO3.sys still installed, service Stopped; ouzmmytg file+service key GONE (stale Win32_SystemDriver entry remains: Stopped/Unknown/blank path); Defender RTP True; all runtime spoofs reverted (MACs original 18-56-80-F8-11-69 / 18-56-80-F8-11-6D / E4-E7-49-34-99-7A; BIOS 5CD8477DFQ; BaseBoard PHNNA028JBL012; UUID 38444335-3734-4437-4651-E4E74934997A; disks JR1000BNKPDMVE/5000CCA8E6F401C1 and 0025_38B9_81B0_39F8./eui.002538B981B039F8).
- Persisting after reboot: hostname DESKTOP-C35FC06, MachineGuid f73ef84f-729a-4937-b0b4-55e1b5f8b797, volume serials C=2F0652CE D=4F556E22 E=429B6A69; MachineId registry value now absent.
- Screenshot after reset: after-reset.png. Full consolidated write-up: ../../SYNC-LOADER-FINDINGS.md and ../../AGENTS.md.

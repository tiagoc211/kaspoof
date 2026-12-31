# Sync loader — "Load driver" click observation (2026-12-31 02:37:03–02:41:30 UTC)

Screen: physical 1920x1080 @125% (logical 1536x864). Loader window physical rect (310,102)-(1610,977), hwnd 0xC062C, class class001.
Pre-click dumps: load0.png (1536x864 top-left crop by DPI-unaware shell) — "Load driver" button verified blue at (1270,630) RGB(53,106,179).
DPI-aware captures load1..load40.png, restart-prompt.png are full 1920x1080.

## Timeline
- 02:37:00.664 TCP monitor started (pid 7988, hidden) -> monitor.log
- 02:37:03.755 pktmon pkt2.etl started
- 02:37:21.730 CLICK "Load driver" at physical (1270,630); foreground hwnd 0xC062C confirmed
- 02:37:22.67 (load1) progress overlay; 02:37:23 (load2) modal "sync.top - First Time Setup" with OK
- 02:38:54.204 CLICK "OK" at physical (1165,758) (OK button bbox x1122-1208, y743-775)
- 02:38:55.018 (load17) modal "SAVE YOUR WORK / Windows will restart automatically." with [Not now] [Continue]
- Same dialog still open at 02:41:30 (restart-prompt.png). Neither button pressed. Loader alive, responding; WS 463 -> 702 -> 759 MB, threads 38, handles 1937.

## UI text
Progress overlay: "Getting things ready...", "Starting render...", "Checking the next step.",
"Finishing your profile can take 8-12 minutes. Keep the spoofer open while it finishes."

First Time Setup dialog:
"Welcome! This seems to be your first time loading the driver.
Please read the following important information:
1. Your internet will disconnect for 20 to 30 seconds during the loading process. This is completely normal, please wait for it to finish.
2. You need to load the driver every time you restart your PC.
3. First time using sync.top? Select Load driver to prepare your profile. When prompted, restart Windows, reopen the client, and select Load driver again. Future profile preparation and verification use the same Load driver button.
4. We recommend placing the loader on a USB drive to reduce ban chances, but this is not required."
[OK]

Restart dialog:
"SAVE YOUR WORK"
"Windows will restart automatically."
"After you select Continue, the spoofer will restart Windows while preparing your hardware profile. Close other apps and save anything important first. After Windows starts, reopen the spoofer and select Load driver again to finish."
[Not now] [Continue]   (Continue blue, physical approx x866-1240, y648-698, centre ~(1053,673))

## Network
Loader (pid 18960) connections to 141.95.72.240:5525 observed by monitor.log:
- 02:37:21/22 local 58498 -> Established (stays open)
- 02:37:23 local 58499 -> closed 02:37:24.97
- 02:37:43 local 58502 -> closed 02:37:44.47
- 02:37:48 local 58506, 02:37:49 local 58508, 02:37:51 SynSent local 58510 -> closed 02:37:52.63
After OK click (02:38:54): no new loader connections. DNS cache entries api.sync.top/sync.top TTL-expired (none at 02:40).
pkt2.etl 28,455,566 B (~173 s, 02:37:03.8-02:39:57), 29,462 packets, 0 drops -> pkt2.pcapng 36,495,320 B.

## System changes after click
- No loader child processes; new PIDs are OS noise (audiodg, chrome renderer, BridgeCommunication, our powershell).
- Win32_SystemDriver 428 -> 428, no add/remove; running 231 (PktMon from our capture still loaded).
- driverquery /v module list: identical (428 rows).
- fltmc filters & instances: identical; sc query: only 1 flag line STOPPABLE->NOT_STOPPABLE; Win32_Service names 311 -> 311.
- Registry Services keys LastWrite since 02:37:00: 0.
- Scheduled tasks 294 -> 294. PnP devices 223 -> 223, added 0 removed 0 (Problem field diffs are enum-format noise).
- Recent files since 02:37:00: 40 total, 19 non-browser, 0 *.sys. Only loader-related: empty dir %LOCALAPPDATA%\Temp\7a3f0d9b (02:37:52) and key.txt re-saved 02:37:43. 19 files copied to dropped2\.
=> No driver, service, device, filter, kernel module or driver file was created/loaded. The flow stops at the reboot prompt.

## HWID diff before.json -> after_load.json
All identifiers identical. Only diffs: C: FreeSpace 123,793,096,704 -> 121,832,275,968; Win32_BIOS ReleaseDate string 00:00 -> 01:00 (TZ).
Live API cross-check (same as baseline): vol C: 8410-47DF; fsutil Volume Serial Number 0x841047df; NTFS Volume Serial 0x96841063841047df;
Get-Volume UniqueId \\?\Volume{44a724ea-8e98-4786-9912-88542347a60b}; Get-Partition Guid {44a724ea-...}, DiskNumber 1;
Get-Disk: HGST HTS721010A9E630 SN "      JR1000BNKPDMVE" UniqueId 5000CCA8E6F401C1 Guid {b6e9d459-969a-490e-a845-a211181030b7};
SAMSUNG MZVLW256HEHP-000H1 SN 0025_38B9_81B0_39F8. UniqueId eui.002538B981B039F8 Guid {5dcf5fa9-4ddd-43b4-b809-1b076c7ecfe7};
MachineGuid reg 285f31a3-5de6-46a0-ae6f-65cb1c636eb2. wmic.exe is not present on this Windows build (empty output).

## Artifacts (C:\Users\costa\hwid-lab\runs\sync-loader-real)
pkt2.etl, pkt2.pcapng, monitor.log, loader_driver.dmp (736,935,709 B, MDMP), load0.png, load1..load40.png,
restart-prompt.png, after_load.json, diff-before-vs-afterload.txt, recent-files-after-load.txt, dropped2\,
driverquery-after-load.csv, preclick-system.json.

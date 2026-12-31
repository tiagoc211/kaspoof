# Sync loader — live post-login observation (2026-12-31 02:32:44–02:35:31 UTC)

## Processes
- loader.exe PID 18960, PPID 22200 (parent exited), Session 1, High integrity (elevated)
  Path: C:\Users\costa\Downloads\loader.exe   Start: 02:31:19   CmdLine: "C:\Users\costa\Downloads\loader.exe"
  No child processes. Responding=True. WS ~463 MB, Private ~125 MB, 36 threads, 1171 handles.
- Window: hwnd 0xC062C, class 'class001', title 'sync.top', rect (248,82)-(1288,782) logical (125% DPI -> ~310..1610 x 103..978 physical; partly off-screen right/bottom on 1536x864). No child controls (custom-drawn).

## Network
- 192.168.1.87:62788 -> 141.95.72.240:5525 TCP Established, owning PID 18960 (loader), created 02:31:33; PTR ns3207721.ip-141-95-72.eu. No UDP endpoints.
- DNS cache: api.sync.top (A/AAAA), sync.top (A/AAAA).
- pktmon capture: 02:33:03–02:34:10 UTC (~66 s), 3108 packets, pkt.etl 474,732 B -> pkt.pcapng 657,192 B.

## UI (screen_now.png / screen_now2.png)
Post-login "DRIVER SPOOF" workspace, profile valid ("Expires 31 Dec 2026"), "Load driver" NOT yet clicked.
Visible text: sync.top / DESKTOP CLIENT / Support / YOUR WORKSPACE / Driver spoof / DRIVER SPOOF / "Your next fresh start." /
"Manage your hardware profile and get ready for your next session." / "Your hardware profile" / "Expires 31 Dec 2026" /
"Profile seed" [2MF331QKCHOY178AZSZW] / Reset / Apply seed / "Keep the same seed for a consistent hardware profile. Changes are applied immediately." /
START YOUR SESSION / "Ready when you are." / "Load the driver after each Windows restart to begin your session." /
Load driver (primary blue) / Clean PC (disabled-looking) / Preferences / "Need a hand? We're here to help." /
YOUR SYSTEM: Intel(R) Core(TM) i7-8750H CPU @ 2.20GHz, HP 84DB / YOUR NEXT STEP: "Learn how Driver restart mode works." / "View setup instructions"

## Changes since before.json
- HWID identifiers: NONE changed (disks, volume serials, BIOS/baseboard/CSProduct, MachineGuid, MACs, GPU, monitor, TPM, SecureBoot all identical).
  Only benign diffs: C: free space; Win32_BIOS ReleaseDate string 00:00 -> 01:00 (timezone artifact).
- Services 311 -> 311: no add/remove. State churn only: wlidsvc/gpsvc/WbioSrvc Running->Stopped, NetSetupSvc PID change.
- Drivers 428 -> 428: only PktMon became Running (our capture). fltmc filters standard MS only. No new *.sys files.
- Registry Services keys written in last 15 min: Ras* at 02:22:22-23 (pre-loader) and PktMon 02:32:58 (ours). No new service key.
- Scheduled tasks 294 -> 294: 0 changes. No 7045 service-install events.
- No new files in Windows\Temp, drivers, ProgramData (top), Downloads/Desktop/Documents (top).

## %TEMP% payloads (copied to dropped\ before they disappeared)
| name | len | sha256 | compile (PE) | trailer |
|---|---|---|---|---|
| LSRZLY | 15,044,608 | 188e136a2e0701e3e2272fb3d6051921590b6dc460b03a371c9b31246de175db | 2026-12-28 07:59:26Z | none |
| CR1RS1 | 15,044,628 | 4ccac21356325751e5d6dd71383641ed7247adfed8ee17b9f4a9fb2824b1b8a1 | 2026-12-28 07:59:26Z | +20B "SYM\x01..." |
| J1CZYA | 15,335,936 | 08c0a49e22b6d9a37725ccae98199501494cdbf5fcc3ccd513e1ead53aee943c | 2026-12-30 22:18:15Z | none |
| QIKIRD | 15,335,956 | a0b8b9462c1f82bd69c0bb755b60e6f348ddea9a1a9d3f0ccbd95d46799c1eae | 2026-12-30 22:18:15Z | +20B "SYM\x01..." |
Created 02:30:44.6; modified 02:30:47 / 02:31:01 / 02:31:17.5 / 02:31:19.2. J1CZYA == inner exe of current sync.top ZIP (workdir loader.exe).
Running Downloads\loader.exe: 15,335,956 B, sha256 cedebbc6f0d35c483b58dfa47e8dc745e200d4547c0e258fdadc9eab2eb72a1f (differs from QIKIRD).

## Artifacts in C:\Users\costa\hwid-lab\runs\sync-loader-real
screen0.png, screen_now.png, screen_now2.png, before.json, before-summary.txt, after.json, diff.txt,
loader_now.dmp (445,916,445 B, MDMP), pkt.etl, pkt.pcapng, recent-files.txt, registry-services-recent.txt,
driverquery-after.csv, dropped\ (146 files, 119,300,510 B; incl. loader.exe, 4 TEMP payloads, key.txt copy - content not printed),
DOWNLOAD-VERIFY.txt (earlier hash-mismatch note).

# Sync (sync.top) loader — reverse-engineering findings (real laptop, 2026-12-31)

Authorized research run on the real Windows x64 laptop **LAPTOP-0K4D7OLJ** (renamed to **DESKTOP-C35FC06** by the loader),
user `costa`, elevated. Everything below was observed live; raw artifacts are in
`runs/sync-loader-real/` (see **Artifact map** at the end).

> TL;DR — Sync's loader is a multi-stage HWID spoofer that:
> 1. on the first `Load driver` shows an info dialog, then a "Windows will restart automatically" prompt; the
>    reboot-preparation stage **persistently** renames the PC, changes MachineGuid/MachineId, all volume serials and the
>    Ethernet MAC, drops **ASUS `AsIO3.sys`** into `System32\drivers` and registers kernel service **`Asusgio3`**;
> 2. after the reboot, the second `Load driver` starts `Asusgio3`/`AsIO3.sys` (ASUS-signed driver, BYOVD-class R/W
>    primitive), patches the **`mssmbios\Data`** registry blob (BIOS/Baseboard serials + CSProduct UUID), changes the
>    Wi-Fi & Bluetooth MACs, stops `vwifimp` & `wanarp`, runtime-spoofs **both disk serials + UniqueIds**, temporarily
>    disables **Defender real-time protection**, and after ~6.5 min shows "SESSION READY / Completed successfully";
> 3. immediately after success (03:02:05) installs a second, **randomly named kernel driver `ouzmmytg`**
>    (`C:\Windows\System32\drivers\ouzmmytg.sys`, system start) — only seen in the 7045 event; file/key were gone after
>    the user's reset+reboot;
> 4. **Reset + reboot reverts all runtime spoofs** (MACs, disk serials/UniqueIds, BIOS/baseboard/CSProduct) and leaves
>    the persistent ones in place (hostname `DESKTOP-C35FC06`, MachineGuid `f73ef84f…`, volume serials
>    `2F0652CE/4F556E22/429B6A69`, `AsIO3.sys` + `Asusgio3` service still installed/Stopped; MachineId value now absent).

---

## 1. Machine / environment
- Host at start: `LAPTOP-0K4D7OLJ` → after phase-1 reboot: `DESKTOP-C35FC06`; user `costa`; shell elevated (High integrity), Session 1.
- OS: Microsoft Windows 11 Home 10.0.26300 build 26300, x64, UEFI, Secure Boot **False**, TPM **absent**, firmware AMI F.09 (HP).
- CPU: Intel Core i7-8750H · GPU: NVIDIA GeForce GTX 1060 (driver 32.0.15.8180) · Panel: AUO23ED SN `0`.
- Disks: #0 HGST HTS721010A9E630 (SATA/RAID), #1 SAMSUNG MZVLW256HEHP-000H1 (NVMe).
- Physical screen 1920×1080 @125% (logical 1536×864). DPI-unaware captures are 1536×864 crops; DPI-aware captures are 1920×1080.
- Loader binary: `C:\Users\costa\Downloads\loader.exe` (see hashes below). License key file: `C:\Users\costa\Downloads\key.txt`
  (75 B; **content intentionally not recorded anywhere in artifacts/docs**).

## 2. Binary provenance / hashes
| Item | Bytes | SHA256 |
|---|---|---|
| `https://sync.top/loader.exe` (download at 02:31 UTC) | 12,981,515 | `fe4b4979de119f2e58038cc9e232b83daa0b5b4eef1bd65b4599748c94abebca` |
| — same URL is now a **ZIP** (`Content-Type: application/zip`, `Content-Disposition: attachment; filename=loader.zip`), same hash on retry & Chrome UA | | |
| `loader.exe` **inside that ZIP** (15,335,936 B; PE32+ x64, 10 sections, not .NET, compiled 2026-12-30 22:18:15 UTC) | 15,335,936 | `08c0a49e22b6d9a37725ccae98199501494cdbf5fcc3ccd513e1ead53aee943c` |
| `C:\Users\costa\Downloads\loader.exe` (what actually ran; PE32+ x64, compiled 2026-12-30 22:18:15 UTC; tail `…SYM\x01…`; not Authenticode-signed) | 15,335,956 | `cedebbc6f0d35c483b58dfa47e8dc745e200d4547c0e258fdadc9eab2eb72a1f` |
| Expected by initial brief (never matched) | 15,335,956 | `4dc4d253884b8aa21e4864d1dc3d1cea6b4034896fc37575fdad427fbf57bc91` |
| `%TEMP%\J1CZYA` (02:31:17, compile 2026-12-30 22:18:15Z, no trailer; == ZIP inner exe) | 15,335,936 | `08c0a49e22b6d9a37725ccae98199501494cdbf5fcc3ccd513e1ead53aee943c` |
| `%TEMP%\QIKIRD` (02:31:19, compile 2026-12-30 22:18:15Z, +20 B `SYM\x01…` trailer) | 15,335,956 | `a0b8b9462c1f82bd69c0bb755b60e6f348ddea9a1a9d3f0ccbd95d46799c1eae` |
| `%TEMP%\LSRZLY` (older build, compile 2026-12-28 07:59:26Z, no trailer) | 15,044,608 | `188e136a2e0701e3e2272fb3d6051921590b6dc460b03a371c9b31246de175db` |
| `%TEMP%\CR1RS1` (older build, compile 2026-12-28 07:59:26Z, +20 B `SYM\x01…` trailer) | 15,044,628 | `4ccac21356325751e5d6dd71383641ed7247adfed8ee17b9f4a9fb2824b1b8a1` |
| `%TEMP%\BTTI1J` (created 02:45:21.5 on loader start, same size as Downloads loader; **vanished before copy**, only metadata captured) | 15,335,956 | not captured |
| **ASUS `AsIO3.sys`** (dropped during reboot window 02:43:14.47; v1.02.22 "AsIO3 Driver", Asustek, Authenticode **Valid**) | 59,344 | `b8f8d07cc25f7b187f787e350018c9a8f1581e0299d070ab0ee8701d2c9743aa` |
| `C:\Windows\System32\drivers\ouzmmytg.sys` (installed 03:02:05, system-start kernel driver; **gone after reset/reboot**) | — | not captured |

Notes: the old-brief "expected" hash never matched anything here; the vendor seems to rebuild `loader.exe` often
(all builds share a 10-section PE32+ x64 layout; the "+20 B" variants just have a 20-byte `53 59 4d 01 …` = `SYM\x01…` trailer).
`wmic.exe` is not present on this Windows build (empty output) — use CIM/`vol`/`fsutil`/`Get-Volume`/`mountpart`.

## 3. Master timeline (UTC, 2026-12-31)
| Time | Event |
|---|---|
| 02:29:56 / 02:30:02 | Defender detects `ThreatID 2147810992` on `C:\Users\costa\Downloads\loader.exe`; SmartScreen "Ficheiro malicioso" dialog on desktop |
| 02:31:19 | **Loader phase 1** started: PID 18960, High integrity, window `sync.top` (hwnd 0xC062C, class `class001`), connected `141.95.72.240:5525` |
| 02:31:29–35 | `before.json` baseline captured (see baseline tables) |
| 02:31:43 | `sync.top/loader.exe` download → ZIP (`fe4b4979…`) → hash mismatch → not executed |
| 02:32:44–02:35:31 | Post-login observation: UI on **DRIVER SPOOF** page, profile active "Expires 31 Dec 2026", seed `2MF331QKCHOY178AZSZW`; `loader_now.dmp` (445,916,445 B); no HWID changed yet |
| 02:37:21.730 | (Phase 1) Click **Load driver** → progress overlay "Getting things ready… / Starting render…" + modal **`sync.top - First Time Setup`** (4-point info text, OK) |
| 02:37:21–02:37:52 | Loader TCP churn to `141.95.72.240:5525` (multiple short local ports) |
| 02:38:54.204 | Clicked OK → modal **`SAVE YOUR WORK / Windows will restart automatically.`** [Not now] [Continue]; **Continue NOT clicked by the agent** |
| 02:39:00–02:44:04 | (Operator clicked Continue; machine restarted) — **reboot window changes** below |
| 02:43:14.47 | `C:\Windows\System32\drivers\AsIO3.sys` written; service key `Asusgio3` written (02:43:14.4756Z) |
| 02:43:15.65 | `ComputerName` key rewritten → `DESKTOP-C35FC06` |
| 02:44:04 | Boot (LastBootUpTime). `ActiveComputerName` key 02:44:12.67 |
| 02:45:21 | **Loader phase 2** started: PID 8848, hwnd 0x305C4, rect (310,102)-(1610,977), still on DRIVER SPOOF page, seed filled |
| 02:46:01 | `baseline2.json` (pre-click) — persistent changes already visible; `Asusgio3` Stopped; `AsIO3.sys` present |
| 02:46:11.4 | TCP monitor restarted (hidden, pid 19432) → `monitor.log`; DNS cache flushed |
| 02:46:11.654 | `pktmon` pkt3.etl started |
| **02:46:32.144** | Clicked **Load driver** (physical (1270,630), pixel-verified RGB(53,106,179); foreground = 0x305C4) |
| 02:46:33 → 02:52:5x | Progress overlay "Getting things ready." with rotating stages: `Starting render` → `Mapping modules` → `Working on your session...`; sublines `Checking the map before taking the shortcut.`, `Verifying the current changes.`, `Moving on to the next checkpoint.`, `Lining everything up.`, `Double-checking the important bits.`; footer `Finishing your profile can take 8-12 minutes. Keep the spoof er open while it finishes.` |
| 02:46:22 | Defender real-time protection **OFF** (SecurityCenter2 productState 401664; toast 02:46:58 "Ativar proteção contra vírus") |
| 02:47:10–12 | Wi-Fi MAC switched → IP `192.168.1.87` → `192.168.1.107` (brief, Wi-Fi stayed Up 390 Mbps) |
| 02:47:14.06 | `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data` rewritten (SMBiosData patched) |
| ~02:47 | `Asusgio3` started → `AsIO3.sys` loaded at base `0xFFFFF80718930000` |
| 02:49:19.89 | Disk class key `{4d36e967-…}` last write |
| 02:50:37.04 | `wanarp` key last write (Start Auto→Manual; driver Stopped); `vwifimp` Stopped |
| 02:50:45.8 | Last loader TCP connection (64 monitor lines total) |
| **02:53:03** | **SUCCESS UI** (`phase2_157.png`): "SESSION READY / Your fresh start is ready. / Everything finished successfully. Your hardware profile is ready for this Windows session." + green check "You're ready to go. You can close the spoof er and start your game. Completed successfully" |
| 02:53:29 | `after_driver.json` snapshot (took 127 s; PnP queries slow/partial post-spoof) |
| 02:57:05 | `loader_spoof.dmp` written (924,450,256 B = 881.6 MB, MDMP) |
| 02:59:37 | pktmon stopped: pkt3.etl 158,769,805 B, 133,917 pkts, 82 drops → pkt3.pcapng 159,832,548 B (02:46:11.65–02:59:37) |
| **03:02:05** | **7045: service `ouzmmytg` installed** — kernel-mode driver, system start, `C:\WINDOWS\system32\drivers\ouzmmytg.sys` (right after success; file/key not captured before deletion) |
| ~03:02–03:05 | Loader PID 8848 exited (alive 03:02:04, gone by 03:05:10) |
| 03:05:22 | Loader reopened by operator: PID 14976 |
| 03:06:31 | Operator reset spoofer + initiated Restart (1074 from StartMenuExperienceHost) |
| 03:07:28 | Boot |
| 03:08:39–03:09:11 | Post-reset state: no loader, `Asusgio3` **Stopped**, `AsIO3.sys` + `Asusgio3` service **still installed**; `ouzmmytg` file+key **gone** (stale WMI entry name remains); runtime spoofs reverted; persistent spoofs remain; Defender RTP **True** |

## 4. UI flow & exact text (heavily custom-drawn single window, class `class001`, title `sync.top`; no child HWNDs)
- **DRIVER SPOOF page (post-login)**: `sync.top / DESKTOP CLIENT / Support`; sidebar `YOUR WORKSPACE → Driver spoof`;
  `DRIVER SPOOF / Your next fresh start. / Manage your hardware profile and get ready for your next session.`;
  card `● Your hardware profile · Expires 31 Dec 2026`, `Profile seed [2MF331QKCHOY178AZSZW]`, `Reset`, `Apply seed`,
  `Keep the same seed for a consistent hardware profile. Changes are applied immediately.`;
  `START YOUR SESSION / Ready when you are. / Load the driver after each Windows restart to begin your session.`
  with `Load driver` (primary blue), `Clean PC`, `Preferences`; `Need a hand? We're here to help.`; `YOUR SYSTEM: Intel(R) Core(TM) i7-8750H CPU @ 2.20GHz / HP 84DB`;
  `YOUR NEXT STEP: Learn how Driver restart mode works. / View setup instructions`.
- **First Time Setup modal** (phase 1): `Welcome! This seems to be your first time loading the driver. Please read the following important information: 1. Your internet will disconnect for 20 to 30 seconds during the loading process. This is completely normal, please wait for it to finish. 2. You need to load the driver every time you restart your PC. 3. First time using sync.top? Select Load driver to prepare your profile. When prompted, restart Windows, reopen the client, and select Load driver again. Future profile preparation and verification use the same Load driver button. 4. We recommend placing the loader on a USB drive to reduce ban chances, but this is not required.` → `[OK]`
- **Restart prompt** (phase 1, immediately after OK): `SAVE YOUR WORK / Windows will restart automatically. / After you select Continue, the spoofer will restart Windows while preparing your hardware profile. Close other apps and save anything important first. After Windows starts, reopen the spoofer and select Load driver again to finish.` → `[Not now]` (outline) `[Continue]` (blue, physical ≈ x 866–1240, y 648–698, centre ≈ (1053, 673)).
- **Phase 2 progress overlay** (same window): title `Getting things ready.`; rotating stage titles/subtexts listed in the timeline; progress bar recycles; footer `Finishing your profile can take 8-12 minutes. Keep the spoof er open while it finishes.`
- **Success screen** (phase 2): `SESSION READY / Your fresh start is ready. / Everything finished successfully. Your hardware profile is ready for this Windows session.` + green check `You're ready to go. / You can close the spoof er and start your game. / Completed successfully`; sidebar still allows `Visit website`.

## 5. Spoof mechanism — what was observed
### 5.1 Kernel driver: `Asusgio3` → ASUS `AsIO3.sys` (BYOVD-class)
- Service: `HKLM\SYSTEM\CurrentControlSet\Services\Asusgio3` — `Type=1` (kernel driver), `Start=3` (demand), `ErrorControl=0`,
  `ImagePath=\SystemRoot\System32\drivers\AsIO3.sys`, no ObjectName/Group. Key written **02:43:14.4756Z** (reboot window; absent in `before.json`).
- File `C:\Windows\System32\drivers\AsIO3.sys`: **59,344 B**, created/modified **02:43:14.47**, version **1.02.22**, company **Asustek Computer Inc.**,
  description "AsIO3 Driver", **Authenticode Valid — CN=ASUSTeK COMPUTER INC.**, SHA256 `b8f8d07cc25f7b187f787e350018c9a8f1581e0299d070ab0ee8701d2c9743aa`.
  This is ASUS's AsIO driver, widely abused as a vulnerable kernel R/W primitive (BYOVD category).
- Loaded in phase 2: `Asusgio3` Stopped→Running; `EnumDeviceDrivers` shows `AsIO3.sys` at base **`0xFFFFF80718930000`** (next-module gap 128 KB);
  `driverquery` 428→429 (only new = `Asusgio3`); `Win32_SystemDriver` 428→429.
- Other driver changes during phase 2: `vwifimp` (Wi-Fi Direct miniport) Running→Stopped; `wanarp` Running→Stopped with registry `Start` Auto→Manual (key written 02:50:37.04).
- No new filter driver: `fltmc filters` identical (bindflt, UCPD, WdFilter, storqosflt, wcifs, CldFlt, bfs, FileCrypt, luafv, UnionFS, npsvctrig, Wof, FileInfo).
  Disk class filters unchanged: `UpperFilters={partmgr}`, `LowerFilters={EhStorClass,hpdskflt}`.

### 5.2 Second driver `ouzmmytg` (installed 03:02:05, only seen in event log)
- Event **7045** 03:02:05: kernel-mode driver, **system start**, name **`ouzmmytg`**, file `C:\WINDOWS\system32\drivers\ouzmmytg.sys`.
- Installed right after the success screen (03:02:05) and **before** the loader exited (~03:02–03:05). File/key were never captured; after the user's reset+reboot both are gone.
  `Win32_SystemDriver` currently still lists a stale/ghost entry: `ouzmmytg | Stopped | StartMode Unknown | PathName (blank)`.
- Likely a randomly-named per-run kernel component (tied to the "Driver restart mode"/session), but mechanism unverified.

### 5.3 SMBIOS spoof via registry
- `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data` key last write **02:47:14.06Z** (first minutes of phase 2).
- `SMBiosData` value (3,439 B): contains new BIOS serial `2IL0531PRF` and new baseboard serial `PFQSB616WIM210`; old `5CD8477DFQ` is no longer present.
- Live `GetSystemFirmwareTable('RSMB')` also returns the new strings. After reset+reboot, Win32_BIOS/BaseBoard/CSProduct read the originals again.

### 5.4 Disk serials (runtime, not registry)
- Both disks' `SerialNumber` and `Get-Disk` `UniqueId` changed during phase 2; `Get-Disk` `Guid` stayed the same.
- `HKLM\SYSTEM\CurrentControlSet\Enum\SCSI` contains **no** spoofed serial strings; disk class key `{4d36e967-…}` written 02:49:19.89.
  => disk serial spoofing is runtime (consistent with the loaded `AsIO3.sys` kernel R/W primitive), reverted after reset/reboot.

### 5.5 MAC addresses
- Ethernet MAC changed in the reboot window; Wi-Fi & Bluetooth MACs changed during phase 2 (after IP re-DHCP `.87`→`.107`).
- Network class keys (`…\Control\Class\{4d36e972-…}\0001/0002/0004`) have **no** `NetworkAddress` value; `Get-NetAdapterAdvancedProperty` NetworkAddress empty.
  => MAC change applied at runtime via the driver/adapter, not the usual registry `NetworkAddress` method. `vwifimp` stopped.

### 5.6 Defender
- Phase 2: Defender real-time protection was **OFF** with timestamp 02:46:22 (before the click at 02:46:32!) — i.e. the loader disabled it during its startup/First-Time-Setup messaging; toast at 02:46:58.
  `Get-MpComputerStatus`: RealTimeProtectionEnabled/BehaviorMonitorEnabled/OnAccessProtectionEnabled/IoavProtectionEnabled all False; `productState=401664`.
  It was **True again at 03:01:40**, then False at 03:05:45 (after loader relaunch), then **True again after reset/reboot (03:08:39+)** — i.e. toggled while the loader runs.
- Defender had flagged `Downloads\loader.exe` (ThreatID 2147810992) earlier and SmartScreen showed "Ficheiro malicioso".

### 5.7 Persistence summary (what survives reset + reboot)
| Survives reset+reboot | Reverted by reset/reboot (runtime only) |
|---|---|
| Hostname `DESKTOP-C35FC06` (ComputerName + ActiveComputerName keys) | Disk serials + UniqueIds (both disks) |
| MachineGuid `f73ef84f-729a-4937-b0b4-55e1b5f8b797` | BIOS serial, BaseBoard serial, CSProduct UUID, IdentifyingNumber |
| Volume serials C `2F0652CE`, D `4F556E22`, E `429B6A69` | Wi-Fi MAC, Bluetooth MAC, Ethernet MAC |
| `C:\Windows\System32\drivers\AsIO3.sys` + `Asusgio3` service (Stopped, demand start) | `AsIO3.sys` loaded / `Asusgio3` Running; `ouzmmytg` file+service key |
| `MachineId` value now **absent** (was `{ADB4A0B7-…}` originally, spoofed to `{28F81F78-…}` in phase 2) | Defender RTP off state |

### 5.7 Loader process telemetry (observed)
- Phase 1 (PID 18960): WS 180 MB at 02:32:44 → 463 MB at 02:35:15 (36 threads, 903→1171 handles, High integrity) → 702 MB / 37 threads / 1768 handles at 02:39:57 (after First Time Setup) → 759 MB at 02:41:30 while sitting on the restart prompt; 425.3–702.8 MB private bytes range.
- Phase 2 (PID 8848): WS 324 MB at 02:48:31 (42 threads) → 440–472 MB during "Mapping modules" → 878 MB at 02:57:05 (loader_spoof.dmp) → 815 MB at 03:01:21 (38–39 threads, 2680 handles); exit between 03:02:04 and 03:05:10. Reopened 03:05:22 as PID 14976; no loader process after reset/reboot (03:07:28).
- Loader has no child processes at any point (Win32_Process ParentProcessId checks) — all work is in-process + the kernel drivers above.

### 5.8 Deliberately not recorded
- Contents of `C:\Users\costa\Downloads\key.txt` (license key; only size 75 B and path are recorded).
- The operator's unrelated desktop activity (Steam/Opera/OneDrive/browser caches, wallpaper change, unrelated service churn) is left in the raw artifacts only, not summarized.

## 6. HWID change matrix (before → phase-2 success → after reset/reboot 03:09)
| Identifier | before.json (02:31) | after phase 2 (02:53) | after reset/reboot (03:08–03:09) | changed when |
|---|---|---|---|---|
| Computer name / UserName | `LAPTOP-0K4D7OLJ` / `LAPTOP-0K4D7OLJ\costa` | `DESKTOP-C35FC06` / `DESKTOP-C35FC06\costa` | `DESKTOP-C35FC06` (kept) | reboot window |
| MachineGuid | `285f31a3-5de6-46a0-ae6f-65cb1c636eb2` | `f73ef84f-729a-4937-b0b4-55e1b5f8b797` | `f73ef84f-729a-4937-b0b4-55e1b5f8b797` (kept) | reboot window |
| MachineId | `{ADB4A0B7-7D63-4399-A1C5-3033C8C12BEF}` | `{28F81F78-4E99-4B72-84EA-87DF33921E35}` | **absent/empty** | reboot window; cleared on reset |
| Volume serial C: | `841047DF` | `2F0652CE` | `2F0652CE` (kept) | reboot window |
| Volume serial D: | `FA9B0DF0` | `4F556E22` | `4F556E22` (kept) | reboot window |
| Volume serial E: | `A09C51DC` | `429B6A69` | `429B6A69` (kept) | reboot window |
| Ethernet 2 MAC | `E4-E7-49-34-99-7A` | `E6-E7-49-C6-D6-01` | original | reboot window; reverted |
| Wi-Fi 2 MAC | `18-56-80-F8-11-69` | `92-C6-1C-D9-FC-9B` | original | phase 2 (~02:47:10); reverted |
| Bluetooth PAN MAC | `18-56-80-F8-11-6D` | `92-C6-1C-D9-FC-9F` | original | phase 2; reverted |
| Disk 0 HGST SN (`Win32_DiskDrive`) | `"      JR1000BNKPDMVE"` | `"      JR1000BADACDDD"` | `"      JR1000BNKPDMVE"` | phase 2; reverted |
| Disk 0 Get-Disk Serial / UniqueId | `"      JR1000BNKPDMVE"` / `5000CCA8E6F401C1` | `"      JR1000BADACDDD"` / `5000CCAD19EADDCA` | original | phase 2; reverted |
| Disk 1 SAMSUNG SN | `0025_38B9_81B0_39F8.` | `0025_38B9_74A0_23A3.` | `0025_38B9_81B0_39F8.` | phase 2; reverted |
| Disk 1 UniqueId | `eui.002538B981B039F8` | `eui.002538B974A023A3` | original | phase 2; reverted |
| Win32_BIOS SerialNumber | `5CD8477DFQ` | `2IL0531PRF` | `5CD8477DFQ` | phase 2; reverted |
| Win32_BaseBoard SerialNumber | `PHNNA028JBL012` | `PFQSB616WIM210` | `PHNNA028JBL012` | phase 2; reverted |
| CSProduct UUID | `38444335-3734-4437-4651-E4E74934997A` | `38444335-3734-4437-4651-E6E749C6D601` | original | phase 2; reverted |
| CSProduct IdentifyingNumber | `5CD8477DFQ` | `2IL0531PRF` | `5CD8477DFQ` | phase 2; reverted |

**Unchanged throughout**: disk models & firmware, Get-Disk `Guid` (`{b6e9d459-96a9-490e-a845-a211181030b7}`, `{5dcf5fa9-4ddd-43b4-b809-1b076c7ecfe7}`),
Get-Volume `UniqueId`s (`\\?\Volume{44a724ea-…}` etc.), mountvol GUIDs, GPU `NVIDIA GeForce GTX 1060` / driver `32.0.15.8180`,
`WmiMonitorID` `DISPLAY\AUO23ED\…` AUO 23ED SN `0`, TPM absent, SecureBoot False, UEFI, OS build 26300, OS serial `00325-81251-67175-AAOEM`,
ComputerSystem manufacturer `HP` / model `OMEN by HP Laptop 15-dc0xxx` / RAM 17,049,817,088.
Also unchanged in phase 2: `Get-Volume` SerialNumber (null), partition `Guid`s, `DiskDrive` PNPDeviceID.

## 7. Live cross-checks (after phase 2; same method as before)
- `vol C:` → `Volume Serial Number is 2F06-52CE`; `fsutil fsinfo volumeinfo C:` → `0x2f0652ce`; `fsutil fsinfo ntfsinfo C:` → `0x3bbca40a2f0652ce` (NTFS serial embeds volume serial).
- `Get-Volume -DriveLetter C`: `UniqueId=\\?\Volume{44a724ea-8e98-4786-9912-88542347a60b}\`, `SerialNumber=null` (unchanged).
- `Get-Partition -DriveLetter C`: `DiskNumber=1`, `Guid={44a724ea-…}` (unchanged), `UniqueId=eui.002538B974A023A3` (spoofed disk UniqueId).
- `Get-Disk`: #0 `HGST HTS721010A9E630` SN `"      JR1000BADACDDD"`, UniqueId `5000CCAD19EADDCA`, Guid unchanged; #1 `SAMSUNG MZVLW256HEHP-000H1` SN `0025_38B9_74A0_23A3.`, UniqueId `eui.002538B974A023A3`, Guid unchanged.
- `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` = `f73ef84f-729a-4937-b0b4-55e1b5f8b797`; WOW6432Node copy empty.
- `mountvol` GUID paths unchanged.
- `wmic` absent on this build (all `wmic …` commands return empty) — relied on CIM + `vol`/`fsutil`/`Get-Volume`/`Get-Partition`/registry.

## 8. Network indicators
- C2/API endpoint: **`141.95.72.240:5525` TCP** (PTR `ns3207721.ip-141-95-72.eu`, OVH). Loader keeps a persistent connection and reconnects in bursts (~1.5 s cadence, new local port each time).
  - Phase 1: local ports 58498 (persistent), 58499, 58502, 58506, 58508, 58510 SynSent during First-Time-Setup + restart prompt (02:37:21–02:37:52).
  - Phase 2: 64 `monitor.log` lines, 02:46:11→02:50:45, local ports 57976→61609; source IP `192.168.1.87` until 02:47:09, `192.168.1.107` from 02:47:12; one Cloudflare IPv6 :443 connection at 02:46:11. After 02:50:45 no connections; 0 established at 02:53–03:02.
- DNS cache showed `api.sync.top` and `sync.top` (A + AAAA) during the session; TTL-expired after ~2 min; nothing after flush.
- A brief internet interruption occurred at ~02:47:10–12 (Wi-Fi MAC change + DHCP), not the full 20–30 s mentioned in the dialog.
- Capture: pkt.etl (phase 1, ~66 s, 3,108 pkts), pkt2.etl (phase-1 click→reboot prompt, ~173 s, 29,462 pkts), pkt3.etl (whole phase 2, ~13 m 25 s, 133,917 pkts / 82 drops, → 159.8 MB pcapng).

## 9. Files / registry artifacts created or modified by the loader
| Path | What | When |
|---|---|---|
| `C:\Windows\System32\drivers\AsIO3.sys` | ASUS AsIO3 v1.02.22, 59,344 B (SHA256 above) | 02:43:14.47 (reboot window) |
| `HKLM\SYSTEM\CurrentControlSet\Services\Asusgio3` | kernel driver service, demand start | 02:43:14.4756Z |
| `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData` | patched SMBIOS blob (new BIOS/baseboard serials) | 02:47:14.06Z |
| `C:\Windows\System32\drivers\ouzmmytg.sys` + Services\ouzmmytg | random-name system-start kernel driver (7045 @ 03:02:05); **deleted by reset/reboot**, not captured | 03:02:05 |
| `HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName` + `…\ActiveComputerName` | renamed to `DESKTOP-C35FC06` | 02:43:15.65 / 02:44:12.67 |
| `HKLM\SYSTEM\CurrentControlSet\Services\wanarp` | Start Auto→Manual; driver stopped | 02:50:37.04 |
| `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios` etc. boot-time writes | boot churn (02:44:05–02:44:19) | boot |
| `%LOCALAPPDATA%\7a3f0d9b`, `%TEMP%\7a3f0d9b` | empty directories created at 02:31:34, 02:37:52, 02:50:24/48 (phase 1 & 2) | multiple |
| `%TEMP%\BTTI1J` | 15,335,956 B copy of loader at process start (vanished) | 02:45:21.5 |
| `%TEMP%\J1CZYA / QIKIRD / LSRZLY / CR1RS1` | phase-1 loader copies (see hashes; `dropped\` copies rescued) | 02:30:44–02:31:19 |
| `C:\Users\costa\Downloads\key.txt` | 75 B operator license-key file (content NOT recorded) | 02:31:33 |
| Temp files `dropped\` (146 files), `dropped2\` (19), `dropped3\` (89 after pruning) | rescued recent files incl. loader copies & AsIO3.sys | — |

Registry Services key LastWrite scan (829 keys): keys written after 02:37 on 12-31 were only boot churn, `PktMon` (our capture), `mssmbios\Data` 02:47:14, disk class 02:49:19, `wanarp` 02:50:37, `Asusgio3` 02:43:14, computer-name keys 02:43:15/02:44:12.
No new scheduled tasks (294→294).

## 10. Post-reset / live state (03:08:39–03:09:11 UTC)
- No `loader.exe` process; reboot at **03:07:28** after Start-menu restart (event 1074 @ 03:06:31); screenshots: `after-reset.png`.
- Host `DESKTOP-C35FC06`; MachineGuid `f73ef84f…`; volume serials `2F0652CE/4F556E22/429B6A69`; MachineId value **missing**.
- `Asusgio3` service + `AsIO3.sys` file still present, service **Stopped**; `ouzmmytg` file + key gone, stale `Win32_SystemDriver` entry `ouzmmytg` (Stopped/Unknown/blank path).
- All runtime-spoofed identifiers back to original (MACs, disk serials/UniqueIds, BIOS, BaseBoard, CSProduct UUID/Ident).
- Defender real-time protection **True** again.
- Note: `as of this writing` the machine may change again — re-check before relying on live values.

## 11. Artifact map — `runs/sync-loader-real/`
| Group | Files |
|---|---|
| Phase 1 observations | `screen0.png`, `screen_now.png`, `screen_now2.png`, `restart-prompt.png`, `screen_now.png`; `OBSERVATION-post-login.md`, `OBSERVATION-load-driver.md` |
| Phase 2 observations | `phase2_0.png` (pre-click), `phase2_1.png` … `phase2_274.png` (1920×1080; 157 = first success frame, 02:53:03), `phase2_now.png`, `phase2-capture.log`, `OBSERVATION-phase2.md`, `after-reset.png` |
| HWID baselines/snapshots | `before.json` + `before-summary.txt` (02:31), `after.json` (02:34), `after_load.json` (02:40), `baseline2.json` + `baseline2-summary.txt` (02:46 pre-click), `after_driver.json` (02:53 post-success), `preclick-system.json`, `pre2-system.json` |
| Diffs | `diff.txt`, `diff-before-vs-afterload.txt`, `diff-before-vs-afterdriver.txt`, `diff-baseline2-vs-afterdriver.txt` |
| Driver evidence | `kernel-modules-pre.*`, `kernel-modules-after.*` (note: **both taken during phase 2 while AsIO3 was already loaded** → both include `AsIO3.sys` @ `0xFFFFF80718930000`), `driverquery-after.csv` (pre-reboot, 428), `driverquery-after-load.csv`, `driverquery-after-driver.csv` (429, +Asusgio3), `dropped3\C\Windows\System32\drivers\AsIO3.sys` |
| Network | `monitor.log` (TCP monitor, phases 1–2), `monitor.pid`, `pkt.etl`+`pkt.pcapng`, `pkt2.etl`+`pkt2.pcapng`, `pkt3.etl`+`pkt3.pcapng`, `registry-services-recent.txt` |
| Memory dumps (MiniDumpWriteDump, full memory) | `loader_now.dmp` 445,916,445 B (02:33, phase 1 post-login), `loader_driver.dmp` 736,935,709 B (02:40, pre-reboot), `loader_spoof.dmp` 924,450,256 B (02:57, post-success, WS ~880 MB) |
| File scans / drops | `recent-files.txt`, `recent-files-after-load.txt`, `recent-files-after-driver.txt`; `dropped\` (phase 1, 146 files), `dropped2\` (phase 2 pre-click, 19 files), `dropped3\` (phase 2 + post, 89 files after pruning) |
| Provenance | `DOWNLOAD-VERIFY.txt` (hash mismatch report), `loader.exe` (the 12,981,515 B ZIP from sync.top), `loader-retry.exe`, `loader-browserua.bin` |
| Scripts (reusable) | `baseline.ps1`/`baseline2.ps1`, `after.ps1`, `after_load.ps1`, `after_driver.ps1`, `pre2-snapshot.ps1`, `click-load-driver.ps1`, `observe-loop.ps1`, `front-shot.ps1`, `tcp-monitor.ps1`, `dump-loader.ps1`, `kernel-modules.ps1`, `recent-scan*.ps1` |

Repo root also has two stray 33/53-byte files `System.Collections.Hashtable` and `System.Collections.Specialized.OrderedDictionary` (accidental shell output from an earlier agent — unrelated, can be deleted).

## 12. Open questions / next steps
- What `ouzmmytg.sys` did (capture file/key before reset: after success screen, poll `C:\Windows\System32\drivers\*.sys`, Services registry LastWrite, 7045 events every second; dump memory; copy file).
- Whether the loader's "reset" (03:06) removed `ouzmmytg` or the reboot did; whether `Asusgio3`/`AsIO3.sys` are permanently left behind and whether `AsIO3.sys` gets re-used on next run (it was pre-existing at phase 2 start; phase 1 created it).
- Exact protocol to `141.95.72.240:5525` (TLS? custom? — analyze `pkt3.pcapng` / dump `loader_spoof.dmp`).
- Whether `Reset` inside the app restores the persistent identifiers (hostname/MachineGuid/volume serials) or only runtime ones.
- Where the profile seed `2MF331QKCHOY178AZSZW` is stored (no obvious files found; maybe only in memory / server-side).
- Attribution of Defender toggle: loader calls brittle/user-mode API/Defender exclusion at start; persists while loader runs.

## 13. Cautions for other agents
- This is a live, commercial, Defender-flagged HWID spoofer running on the operator's real laptop. **Do not reboot, do not close/restart the loader, do not click Continue on restart prompts, and never print `Downloads\key.txt`** without an explicit instruction from the operator.
- The loader may re-toggle Defender RTP and load/remove kernel drivers at any time; re-snapshot before drawing conclusions.
- Screen is 1920×1080 @125%: DPI-unaware PowerShell captures are 1536×864 *crops* (top-left), DPI-aware ones are full 1920×1080. Click coordinates must be physical; call `SetProcessDPIAware()` first.
- `wmic` is unavailable on this Windows build; use `Get-CimInstance` / `vol` / `fsutil`.

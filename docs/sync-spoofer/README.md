# Sync (sync.top) HWID spoofer — analysis notes

Reverse-engineering notes from running the commercial **Sync** HWID spoofer loader
(`sync.top`) for research/interoperability comparison with kaspoof.

The research was done in two parts:

1. **UTM Windows 11 ARM64 VM** (x64 loader under emulation) — static and dynamic
   analysis without a license. The loader refused to reach its UI there (see
   [VM-ANALYSIS.md](VM-ANALYSIS.md)).
2. **Real Windows 11 x64 laptop** (`LAPTOP-0K4D7OLJ` → renamed to
   `DESKTOP-C35FC06` by the loader) — full run with a license key: first
   `Load driver`, reboot, second `Load driver`, spoof completed. The consolidated
   report is [SYNC-LOADER-FINDINGS.md](SYNC-LOADER-FINDINGS.md).

## TL;DR (real-hardware run)

- **Mechanism:** BYOVD. Phase 1 (first `Load driver` + reboot window) drops the
  ASUS-signed **`AsIO3.sys`** (v1.02.22, Authenticode valid) into
  `C:\Windows\System32\drivers\` and registers the kernel service **`Asusgio3`**.
  Phase 2 starts it and uses the AsIO3 kernel R/W primitive to spoof identifiers.
- **Right after success** (03:02:05) a second, randomly named system-start kernel
  driver **`ouzmmytg`** / `C:\Windows\System32\drivers\ouzmmytg.sys` was installed
  (only seen in event 7045; deleted by the operator's reset+reboot before it was
  captured).
- **Persistent (survives reset + reboot):** hostname, `MachineGuid`, volume
  serials C/D/E, `AsIO3.sys` + `Asusgio3` service (Stopped), `MachineId` removed.
- **Runtime only (reverted by reset + reboot):** both disk serials + `Get-Disk`
  `UniqueId`, BIOS/baseboard serials, CSProduct UUID/IdentifyingNumber, Wi-Fi /
  Bluetooth / Ethernet MACs.
- **SMBIOS spoof** works by patching `HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData`
  (BIOS + baseboard serials); live `GetSystemFirmwareTable('RSMB')` reads the new
  values.
- **Defender real-time protection** was turned off while the loader ran and back
  on after reset/reboot.
- **Network:** raw TCP to **`141.95.72.240:5525`** (`api.sync.top`, OVH), plus
  Cloudflare `:443`; no persistent connection stays after the success screen.
- **License key format:** `SYNC-` + 19 chars `[A-Z0-9]` (24 chars); profile seed
  format in UI: 20 chars e.g. `2MF331QKCHOY178AZSZW`. License was a temporary key
  expiring the same day.

## Files

| File | Contents |
|---|---|
| [SYNC-LOADER-FINDINGS.md](SYNC-LOADER-FINDINGS.md) | Master report from the real laptop: binary hashes, timeline, exact UI text, driver/service evidence, spoof mechanism, full before→after HWID matrix, network, files/registry, persistence, artifact map, open questions. |
| [OBSERVATION-post-login.md](OBSERVATION-post-login.md) | First live observation after login (Driver spoof page, seed, loader process/network, no HWID change yet). |
| [OBSERVATION-load-driver.md](OBSERVATION-load-driver.md) | First `Load driver` click: First Time Setup dialog, restart prompt, no driver yet. |
| [OBSERVATION-phase2.md](OBSERVATION-phase2.md) | Post-reboot second `Load driver`: passing progress, driver load, HWID changes, success UI. |
| [VM-ANALYSIS.md](VM-ANALYSIS.md) | UTM VM run: protector/imports/interfaces, HWID fingerprint formats, RSA/TCP protocol capture, `App initialization error 0x103` anti-VM/init failure, decrypted memory strings (RTTI anti-analysis components, UI stages, crypto). |
| [evidence/diff-baseline2-vs-afterdriver.txt](evidence/diff-baseline2-vs-afterdriver.txt) | Exact snapshot diff from just-before phase 2 click to after success (disk serials/UniqueIds, BIOS, baseboard, CSProduct UUID, Wi-Fi/Bluetooth MACs). |

## Raw artifacts

Large raw artifacts are **not committed** (the repo ignores `runs/`):

- **Real laptop** (`C:\Users\costa\hwid-lab\runs\sync-loader-real\`, ~3 GB):
  full JSON snapshots (`before.json`, `baseline2.json`, `after_driver.json`),
  memory dumps (`loader_now.dmp`, `loader_driver.dmp`, `loader_spoof.dmp`),
  packet captures (`pkt.etl`, `pkt2.etl`, `pkt3.etl` + `.pcapng`), 276
  screenshots, `dropped/` `dropped2/` `dropped3/` (incl.
  `C:\Windows\System32\drivers\AsIO3.sys` copy), scan logs and scripts.
- **UTM VM analysis** (local Mac, `runs/sync-loader-analysis/` — gitignored):
  `pkt2.pcapng`, `pkt3.pcapng` (port 5525 protocol), `mem_strings.txt` /
  `app_rdata_strings.txt` (decrypted strings from the loader memory dump),
  `loader_mem_post_response.bin` (pre-auth memory dump), `probe.log`,
  `burst.log`, `dxdiag.txt`.

## Notes / cautions

- The `loader.exe` attached for the VM run has SHA-256
  `4dc4d253884b8aa21e4864d1dc3d1cea6b4034896fc37575fdad427fbf57bc91`
  (15,335,956 B). The vendor rotates builds frequently: the copy that actually ran
  on the laptop was `cedebbc6f0d35c483b58dfa47e8dc745e200d4547c0e258fdadc9eab2eb72a1f`
  (same size, +20 B `SYM\x01…` trailer); the current `sync.top/loader.exe` URL
  serves a ZIP whose inner exe is `08c0a49e…`.
- License-key content (`Downloads\key.txt`, the key itself) is intentionally not
  recorded in this repository.
- This was a live, Defender-flagged, kernel-driver-loading spoofer run on a real
  laptop; the machine was left with `AsIO3.sys`/`Asusgio3` installed and the
  persistent identifier changes listed in
  [SYNC-LOADER-FINDINGS.md](SYNC-LOADER-FINDINGS.md) §5.7/§10.
- **Shared baseline requirements:** the test laptop already had Secure Boot
  **OFF** and TPM **absent/off**, and a Sync user reports running it with Secure
  Boot off and TPM off as a Sync requirement. Treat Secure Boot-off / TPM-off as
  common ground with kaspoof, not a Sync-vs-kaspoof difference.

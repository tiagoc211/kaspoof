# Sync loader — UTM VM analysis (no license / pre-auth)

Analysis of the Sync loader inside a UTM Windows 11 ARM64 VM (`HWID Lab Work`),
2026-12-30. This was the first pass, before the real-laptop run; it captured the
loader's pre-auth behaviour, fingerprint format and the license-server protocol.
The real-hardware results are in [SYNC-LOADER-FINDINGS.md](SYNC-LOADER-FINDINGS.md).

## Binary analysed

- File: `loader.exe`, 15,335,956 bytes, PE32+ x64 GUI, unsigned, manifest
  `requireAdministrator`.
- SHA-256: `4dc4d253884b8aa21e4864d1dc3d1cea6b4034896fc37575fdad427fbf57bc91`
  (later builds on the laptop have different hashes, see findings §2).
- Protector: VMProtect-style. Original `.text/.rdata/.data/.pdata` have raw size 0
  on disk; randomized section names `.f,Q` / `.#9~` / `. ]}Q`; entry point inside
  the large RWX section; mutated/virtualised code; import protection. Only the
  256 IAT API names are readable as plaintext.
- Relevant imports: `WINHTTP.dll` (WinHttpOpen/Connect/OpenRequest/SendRequest/
  ReadData/QueryHeaders/CrackUrl), `bcrypt.dll` (BCryptHash/VerifySignature/
  ImportKeyPair/GenRandom/OpenAlgorithmProvider), `ws2_32.dll`, `D3DCOMPILER_47.dll`,
  `dwmapi`, `imm32`, `user32`/`gdi32`/`ole32`/`oleaut32`/`shell32`, `ntdll`
  (Ldr*), and `GetProcAddress`/`LoadLibraryW`.
- Resource: icon only (blue cube/Y logo), manifest; no version resource, no
  embedded PE/driver on disk.

## Dynamic behaviour in the UTM VM

- `loader.exe` starts, loads D3D11/DXGI/D3DCompiler_47, WinHTTP, bcrypt, TPM
  (`tbs.dll`/`PCPKsp.dll`), `bluetoothapis.dll`, SetupAPI, DbgHelp.
- It spawns a copy of itself (`C:\ProgramData\OemCfg\loader.exe` → second
  `loader.exe`), the first copy exits.
- It collects HWIDs (see format below) and opens a TCP connection to
  **`141.95.72.240:5525`** (OVH, PTR `ns3207721.ip-141-95-72.eu`).
- After the server exchange it aborts before any login UI: it spawns
  `cmd.exe /c powershell.exe ...` which displays a WPF MessageBox
  `sync.top` — **`App initialization error 0x103`** (base64 payload
  `QXBwIGluaXRpYWxpemF0aW9uIGVycm9yIDB4MTAz`), then runs
  `cmd.exe /c wevtutil cl "Windows PowerShell"` and exits 0.
- No files, services, drivers or registry keys were created in this phase. No
  UI window appeared. Passing the license key on the command line did not change
  the behaviour.
- The VM is blatantly QEMU/UTM (SMBIOS `QEMU` / `QEMU Virtual Machine` /
  `virt-10.0` / `OVMF`, disk `QEMU NVMe Ctrl`, MAC `52:54:00:…`, "Virtual CPU @
  3.07GHz", UTM Guest Tools/QEMU-GA). The loader contains a `VVirtualization`
  component (see RTTI list), so the failure is most likely the anti-VM / init
  gate (the fake error + PowerShell event-log wipe is its anti-analysis response).

## HWID fingerprint (recovered from process memory)

Two serialisation formats were observed in the VM process heap:

Version 13 (complete, seen in the post-response dump):

```
13|1798683709|52:54:00:0d:d0:db|MDLRed Hat VirtIO Ethernet Adapter|DSXD6A3AFD9-6CD0-44D4-B_00000001.|DMRQEMU NVMe Ctrl|BSBnull null null|MPT4872fc7f4cc309870a2529417ed9fd89|VER10.0.26300|ROUFEB21435BF64|F8159F040578773A28B8FB8CB7B95D65|CPU                          Virtual CPU @ 3.07G|1|2
```

| Field | Meaning |
|---|---|
| `13` | fingerprint format version |
| `1798683709` | Unix timestamp |
| `52:54:00:0d:d0:db` | NIC MAC (from `GetAdaptersInfo`-style enumeration) |
| `MDL…` | NIC description (`Red Hat VirtIO Ethernet Adapter`) |
| `DSX…` | `Win32_DiskDrive.SerialNumber` |
| `DMR…` | disk model (`QEMU NVMe Ctrl`) |
| `BSB…` | BIOS / baseboard / system serial slots (all `null` in the VM) |
| `MPT…` | 32-hex MD5-style identifier |
| `VER…` | Windows build (`10.0.26300`) |
| `ROU…` | default-gateway MAC via ARP (`fe:b2:14:35:bf:64` = UTM host bridge) |
| `F8159F04…` | 32-hex MD5-style hash of collected hardware data |
| `CPU…` | CPU name padded to the fixed field width |
| `1`,`2` | flags/counters |

Earlier/short variant (seen right after fingerprint build):

```
9|1798682843|F8159F040578773A28B8FB8CB7B95D65|ROUFEB21435BF64|BSBnull null|CPU ...|1|DSXD6A3AFD9-6CD0-44D4-B_00000001.|null-|0
```

Other collected values visible in the heap dump: disk GUID `79C803F8-A1D5-4308-A1BC-A8681F847289`,
disk UniqueId/Serial, CD-ROM PnP IDs (`1-0000:00:04.0-4.2` etc.), SMBIOS strings,
TPM EK via `Get-TpmEndorsementKeyInfo`/TBS (empty certs in VM), Bluetooth radio
enumeration, Windows build `10.0.26300`.

## License-server protocol (plain TCP 141.95.72.240:5525)

Captured with in-guest `pktmon` (`runs/sync-loader-analysis/pkt2.pcapng`,
`pkt3.pcapng`). No TLS. Three-message exchange (pre-auth):

| # | Direction | Size | Content |
|---|---|---|---|
| 1 | client → server | 350 B | base64 (344 chars) of a 256-byte blob + `!!!!!!` |
| 2 | server → client | 344 B + 111 B | 344-char base64 (256 B) followed by the plaintext record below |
| 3 | client → server | 350 B | another 256-byte base64 blob + `!!!!!!` |
| 4 | server → client | 344 B | 256-byte base64 blob |
| — | client | — | RST / disconnect (on the VM the loader then failed init) |

Plaintext server response (record string, also found parsed in memory):

```
null|D6A3AFD9-6CD0-44D4-B_00000001.|Not Found*K916595053|2K0920083182        _00000001.|74:e2:8c:00:a8:06*1|1|1
```

- 3 records separated by `*`, fields by `|`:
  1. `null` / the VM's real disk serial (`D6A3AFD9-…_00000001.`) / `Not Found`
  2. two serial-shaped generated values + a MAC-shaped generated value
     (`K916595053`, `2K0920083182        _00000001.`, `74:e2:8c:00:a8:06`)
  3. `1|1|1`
- Record 2 looks like the server-issued **spoof seed/profile** (realistic serials
  + MAC) for the session; the trailing `1|1|1` are flags. Compare the UI "Profile
  seed" on the laptop (`2MF331QKCHOY178AZSZW`).
- Crypto referenced by the binary's RTTI (CryptoPP): RSA (OAEP/SHA1 and
  PKCS1v15/SHA1), AES/Rijndael, SHA-1/SHA-256, MD5, AutoSeededRandomPool,
  Base64/Hex encoders. The 256-byte blobs are consistent with RSA-2048 blocks.

## Decrypted strings / RTTI from memory dump

Memory dump taken at ~2.1 s after the second loader process started (204 MB dump
→ `runs/sync-loader-analysis/loader_mem_post_response.bin`, `mem_strings.txt`).

- **Product/UI:** `sync.top`, `DESKTOP CLIENT`, workspace pages
  `promo`, `intro`, `loading`, `login`, `news-reader`, `driver`, `serials`;
  headline strings from the in-app "Release News" article ("A fresh start for
  Sync.", "A new chapter for Sync. A redesigned workspace, a rebuilt backend and a
  recoded driver arrive together.", "Our fully rebuilt backend lays the
  groundwork…", "More Permanent Spoof news is on the way.").
- **License/auth fixtures:** `SYNC-`, charset `ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789`,
  24-char license (prefix + 19), `SYNCSEED…` seed format, email/trial
  (`trial-confirm`, `preview@example.com`), `key-temporary` / `key-lifetime` /
  `key-permanent`, "Respoof enabled without original license", "Driver permission
  gate bypassed", "Temporary key fixture exposed pages outside the driver
  workspace", "Temporary key fixture exposed hardware serials", "Lifetime key
  fixture did not expose serials", "Completed driver fixture still exposed the
  serial page".
- **Cleaner / recovery:** cleaner model, journal, recovery, verification-mismatch
  fixtures; `driver`/`cleaner`/`seed`/`--regen` CLI strings.
- **Simulation/CLI:** `--capture-dir`, `--screen`, `##stage`, `##layout`,
  `restart-film v1 / 660 frames / 30 fps / offscreen WARP`, brand-contrast checks.
- **Anti-analysis components (RTTI):** `Auth`, `Module`, `Dlls`, `Threads`,
  `Exceptions`, `Debuggers`, `Allocations`, `Integrity`, `Virtualization`,
  `Drivers`, `Process`, `Protection`, `Hook`, `CLI`; display classes
  `EDW::AmdDisplayImpl` / `EDW::NvidiaDisplayImpl` (EDID/display spoof helpers).
- **CryptoPP classes present:** RSA OAEP/PKCS1v15 signer/verifier, Rijndael (AES),
  SHA-1, SHA-256, MD5, Base64/Hex, AutoSeededRandomPool.
- **Installed UI/runtime strings:** `Dear ImGui` debug/metrics strings (window uses
  ImGui + custom DirectX rendering), custom fonts ("Myfont Regular" with
  Calligraphr), custom PNG assets in `.rdata`.

## VM-specific caveats

- The VM run could not get past init, so it never showed the login UI and never
  used the license key; no spoofing happened there. The real-hardware run is the
  authoritative source for the spoof mechanism.
- The binary hash analysed here (`4dc4d253…`) is from the 15,335,956-byte VM
  attachment. The laptop ran a newer build (`cedebbc6…`); the vendor seems to
  rebuild often.

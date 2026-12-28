# AGENTS.md — autonomous agent manual for `hwid-lab`

You are working in `/Users/kas/dev/hwid-lab` (repo root; `$LAB`). Read this file
before doing anything. It is written for an autonomous coding agent (T3Code /
OpenCode) that runs the VM workflow autonomously. The dedicated laptop may
require the user to sign in after a reboot.

## 1. Mission and scope

- Build **our own** Windows HWID spoofer from scratch (C/C++/PowerShell/UEFI as
  appropriate). Do **not** download, copy or run prebuilt binaries, closed-source
  tools, or third-party "cleaner"/spoofer scripts.
- **Default target — Windows 11 ARM64 VM.** Run VM experiments only in
  `HWID Lab Work` and control the VM only through `./vmctl`. Never run scripts
  in the source VM or the golden base.
- **Physical target — dedicated Windows 11 x64 laptop.** The user linked this
  laptop to the project thread through T3 Code for real-hardware testing.
  This is the only physical test machine in scope. Its state persists across
  sessions. VM clone, reset and recovery instructions do not apply to it.
  Native x64 kernel testing remains outside the current phase.
- Never change the macOS host outside `$LAB` or use its hardware identifiers as
  test data. Keep real service accounts and live anti-cheat tests out of both
  environments. Keep raw laptop identifiers out of Git and shared reports.

## 2. Hard safety rules (never violate)

1. **The source VM `EyeLine Windows 11 QA` is read-only.** Never stop, start,
   clone over, delete or execute anything in it. `vmctl` refuses to mutate it;
   do not bypass `vmctl` with raw `utmctl`.
2. **`HWID Lab Base` is the pristine golden image.** Do not start it, push files
   into it, or edit its bundle. Only `vmctl reset` clones from it. If it is ever
   polluted, recreate it with `./vmctl clone-base --force --stop-source-briefly`
   (this briefly stops/restarts the source VM; only do it when truly needed and
   say so in your report).
3. **Only `HWID Lab Work` is disposable.** `vmctl reset` deletes and
   rebuilds it from the base; that is the normal way to roll back.
4. **All host commands stay inside `$LAB`** (plus `/tmp` scratch). Do not install
   global packages (`brew`, system pip, base conda, `/Applications`). Use the
   repo-local env `$LAB/.conda/bin/python` and `./vmctl`.
5. **No personal data, credentials, real accounts or real HWIDs in the guest.**
   No shared folders, no USB passthrough, no clipboard sharing, NAT-only network.
   The harness enforces these settings on every work clone; do not re-enable them.
6. **Disk discipline:** host free space was ~52 GiB at setup and is ~41 GiB
   after provisioning the guest toolchain into the base (VS Build Tools + SDK +
   WDK, ~10.5 GB real host usage). There must be at most two clones
   (`HWID Lab Base`, `HWID Lab Work`) at any time. Never create UTM snapshots or
   extra VMs. Run `./vmctl prune --keep 20 --yes` regularly, and
   `./vmctl doctor` / `./vmctl disk` before/after large work. Keep large build
   outputs inside the guest or delete them; do not commit them to git.
7. **Never `git push --force` or rewrite history** of `main`. Do not commit
   `runs/`, `.conda/`, or binaries. `gh` may not be authenticated; if a push is
   needed and auth is missing, stop and report it instead of trying to log in.

If a command seems to require breaking a rule, stop and report exactly what
you wanted to do and why.

## 3. Environment

- Repo: `~/dev/hwid-lab` (git, branch `main`; private GitHub `tiagoc211/hwid-lab`).
- Python env: `$LAB/.conda` (Python 3.12, editable install of `hwid_lab`, deps
  `click`, `pyyaml`, `rich`, `pytest`). Run tools as `./vmctl <cmd>` or
  `$LAB/.conda/bin/python -m pytest`. Delete `.conda/` to remove all Python
  tooling; nothing is installed globally.
- Host tooling assumed: macOS 26.4 on Apple M5 (16 GiB), UTM 5.0.9 at
  `/Applications/UTM.app/Contents/MacOS/utmctl`.
- Config: `config/lab.yaml` (VM names, timeouts, guest dir, work profile).

### VM roles

| Role | UTM name | Notes |
|---|---|---|
| source (read-only) | `EyeLine Windows 11 QA` | user's existing VM; never touched by `vmctl` |
| base (golden) | `HWID Lab Base` | pristine clone of source, normally stopped |
| work (disposable) | `HWID Lab Work` | rebuilt from base by `vmctl reset` |

Guest (work): Windows 11 Home ARM64, build 26300.10251 (26H2), 4 vCPU, 6 GiB
RAM, 32 GB disk (~23.4 GB free), PowerShell 5.1, QEMU Guest Agent. The golden
base has the **guest toolchain** installed (so every `vmctl reset` clone
inherits it): Visual Studio 2022 Build Tools 17.14.38010.16 (MSVC 14.44.35207
with ARM64/x64/x86 toolchains), Windows 11 SDK 10.0.26100.0, Windows Driver Kit
10.0.26100.6584 (WDK headers `wdm.h`/`Wdf.h`, VS integration), plus Windows
Update services frozen (`Start=4`, `NoAutoUpdate=1`). `C:\ProgramData\hwidlab\`
is the staging directory used by `vmctl`. No SSH/WinRM is needed: `utmctl exec`
runs commands **as `nt authority\system`** through the QEMU guest agent.

Host free space after the toolchain: ~40.8 GiB (was ~52 GiB at setup). Bundle
sizes: source 25.3 GiB, base 34.1 GiB, work 34.1 GiB (APFS CoW; real cost is
the guest writes, not `du`).

## 4. `vmctl` reference

Run from `$LAB`; `./vmctl --help` / `./vmctl <cmd> --help` for details.

| Command | What it does |
|---|---|
| `./vmctl doctor` | host/utmctl/VM/disk/run-log checks |
| `./vmctl status [--vm work\|base\|source]` | role, status, IPs, bundle size |
| `./vmctl disk` | host free space + bundle/run sizes |
| `./vmctl logs [--last N]` | recent runs (one line each) |
| `./vmctl prune [--keep N] [--max-age-days D] [--yes]` | delete old `runs/` dirs |
| `./vmctl clone-base [--force] [--stop-source-briefly]` | (re)create base from source |
| `./vmctl reset [--keep-secure-boot] [--no-test-signing] [--no-start] [--timeout S]` | **main loop:** delete work, fresh clone of base, patch, boot, wait agent, enable testsigning + reboot + verify |
| `./vmctl start\|stop --vm work\|base [--kill\|--request]` | start/stop a lab VM (only work/base) |
| `./vmctl exec [--vm work] [--timeout S] [--label L] -- <cmd> [args...]` | run command in guest as SYSTEM; stdout/stderr pass through; exits with guest exit code (124 on timeout) |
| `./vmctl run-ps [--vm work] [--timeout S] [--label L] <local.ps1> [-- extra args]` | ensure `C:\ProgramData\hwidlab`, push script, run via `powershell.exe -NoProfile -ExecutionPolicy Bypass -File` |
| `./vmctl push <local> <guest_path>` / `./vmctl pull <guest_path> <local>` | file transfer (parent dirs created on push) |
| `./vmctl health [--out file.json]` | push+run `lab/Health.ps1`; prints JSON, writes `runs/<run>/health.json` and `runs/last-health.json` |
| `./vmctl capture-baseline [--vm work] [--out file.json] [--timeout S]` | push+run `lab/capture-baseline.ps1` (read-only identifier snapshot); prints JSON, writes `runs/<run>/baseline.json` and `runs/last-baseline.json` |
| `./vmctl diff-baseline BEFORE AFTER [--include-volatile] [--json] [--exit-code]` | compare two baseline JSONs path by path; ignores `utc`, OS `lastBootUTC` and the `arp` neighbor cache unless `--include-volatile` |

Every exec / run-ps / push / pull / reset creates `runs/<UTCstamp>-<label>/`
with `meta.json`, `stdout.txt`, `stderr.txt` (reset: `meta.json` with all steps).
`vmctl exec` timeouts kill the whole `utmctl` process group; a hung guest cannot
hang the loop — recover with `./vmctl reset`.

### Guest toolchain and build helpers

The toolchain lives in the golden base (installed once from
`lab/provision-toolchain.ps1`; record: `runs/20261224T063859Z-provision-toolchain`,
report copied to `C:\ProgramData\hwidlab\toolchain-report.json`). Do not re-run
it unless rebuilding the base. It downloads Microsoft's official VS 2022 Build
Tools bootstrapper with workload `VCTools` + `VC.Tools.ARM64` +
`VC.Tools.x86.x64` + `Windows11SDK.26100`, runs it `--quiet --wait --norestart
--nocache`, then installs WDK 26100 with `/quiet /norestart` and verifies
(exit codes, `cl.exe` paths, SDK/WDK headers/VSIX, free disk) into
`toolchain-report.json`.

```sh
# compile Inventory.cpp with MSVC for ARM64 in the work guest and run tests
./vmctl push --vm work lab/Inventory.cpp 'C:\ProgramData\hwidlab\Inventory.cpp'
./vmctl run-ps --vm work --timeout 600 --label build-inventory lab/build-inventory.ps1
# optional: ./vmctl run-ps ... -- -Counts 20
```

`lab/build-inventory.ps1` runs `VsDevCmd.bat -arch=arm64 -host_arch=arm64`,
compiles `/std:c++17 /EHsc /W4 /WX /O2` to `C:\ProgramData\hwidlab\inventory.exe`,
runs `--self-test`, `--fixture`, then `--counts` 10× and fails unless all pass
and all 10 lines are identical. Expected on QEMU/OVMF: fixture
`{"system":1,"board":1,"chassis":1,"memoryDevice":2}`, Windows
`{"system":1,"board":0,"chassis":1,"memoryDevice":1}` (QEMU/OVMF SMBIOS has no
Type 2 baseboard record), `endMarker:true`, `trailingBytes:0`.

Phase 2 user-mode tool (`lab/HwidCtl.cpp`):

```sh
./vmctl push --vm work lab/HwidCtl.cpp 'C:\ProgramData\hwidlab\HwidCtl.cpp'
./vmctl run-ps --vm work --timeout 600 --label build-hwidctl lab/build-hwidctl.ps1
./vmctl exec --vm work --timeout 120 -- 'C:\ProgramData\hwidlab\hwidctl.exe' apply --seed demo-1
./vmctl exec --vm work --timeout 120 -- 'C:\ProgramData\hwidlab\hwidctl.exe' status --json
./vmctl exec --vm work --timeout 120 -- 'C:\ProgramData\hwidlab\hwidctl.exe' restore
# failure injection: set HWIDCTL_FAIL_AFTER=4 before apply, via cmd.exe /c
./vmctl exec --vm work --timeout 120 -- cmd.exe /c "set HWIDCTL_FAIL_AFTER=4&& C:\ProgramData\hwidlab\hwidctl.exe apply --seed fail4"
# full repeatable series (~8-10 min): writes runs/<stamp>-phase2-series/{summary.txt,meta.json}
./.conda/bin/python experiments/phase2_series.py
```

`build-hwidctl.ps1` compiles `HwidCtl.cpp` with MSVC ARM64 `/std:c++17 /EHsc
/W4 /WX /O2`, runs `selftest` (`PASS: 46 checks ...`) and read-only `status`.
`hwidctl` exit codes: 0 ok, 1 failure, 2 usage, 3 journal conflict. Targets:
MachineGuid, `IDConfigDB\Hardware Profiles\*\HwProfileGuid`, SQMClient
MachineId, C: NTFS VBR serial (offset `0x48`, 8 bytes LE, full 512-byte write
+ flush on `\\.\C:`), and a static `Permanent` gateway ARP neighbor on the
active ifIndex. All changes are journaled to
`C:\ProgramData\hwidlab\hwidctl-journal.tsv`. A fresh reset clone has no
`hwidctl.exe` or journal; push/build again after every reset.

Phase 3 UEFI SMBIOS app (`lab/uefi/SmbiosUefi.c` + helpers):

```sh
./vmctl push --vm work lab/uefi/SmbiosUefi.c 'C:\ProgramData\hwidlab\uefi\smbios.c'
./vmctl run-ps --vm work --timeout 300 --label build-smbios lab/uefi/build-smbios.ps1
# x64 build (used on the HP OMEN laptop via the LAN relay):
./vmctl run-ps --vm work --timeout 300 --label build-smbios-x64 lab/uefi/build-smbios.ps1 -- -Arch x64 -Out 'C:\ProgramData\hwidlab\uefi\smbios-x64.efi'
# stage: copies smbios.efi + config to ESP and arms a one-shot firmware boot
./vmctl run-ps --vm work --timeout 90 --label stage-smbios lab/uefi/stage-smbios.ps1 -- -Mode patch -Seed demo-1
# reboot the staged clone (in-guest shutdown /r /t 0 /f, sleep ~8, then start);
# the app chainloads Windows itself, so the agent comes back in ~20-31 s:
./vmctl exec --vm work --timeout 20 -- cmd.exe /c "shutdown /r /t 0 /f"; sleep 8; ./vmctl start --vm work --timeout 300
# collect report + raw tables from the ESP and Windows' raw view:
./vmctl run-ps --vm work --timeout 90 --label collect-smbios lab/uefi/collect-smbios.ps1
./vmctl run-ps --vm work --timeout 90 --label dump-windows lab/uefi/dump-windows-smbios.ps1
# full repeatable series (~10 min): writes runs/<stamp>-phase3-series/{summary.txt,meta.json,...}
./.conda/bin/python experiments/phase3_series.py
```

`stage-smbios.ps1` params: `-Mode probe|patch`, `-Seed <text>`,
`-Fields <decimal bitmask>` (`1` Type 1 strings, `2` Type 1 UUID, `4` Type 3
serial, `8` Type 17, `16` Type 2; default `31`), `-Chain skip` (diagnostic:
write the report and return to firmware instead of chainloading Windows).
Config lives at `\EFI\hwidlab\smbios-config.txt` on the ESP; app outputs
(`smbios-report.txt`, `smbios-raw-before.bin`, `smbios-raw-after.bin`,
`smbios-chainload-failed.txt`) are collected to `C:\ProgramData\hwidlab\uefi\out\`.
`./vmctl run-ps ... <script> -- <extra args>` needs the `--` before script
parameters. A fresh reset clone has no `C:\ProgramData\hwidlab\uefi` and no
custom firmware entries; push/build/stage again after every reset.

Phase 4 driver (`lab/driver/HwidEcho.c` + helpers):

```sh
# build ARM64 in the VM (x64: -Arch x64 -Out ...\HwidEcho-x64.sys)
./vmctl push --vm work lab/driver/HwidEcho.c 'C:\ProgramData\hwidlab\driver\HwidEcho.c'
./vmctl run-ps --vm work --timeout 300 --label build-hwidecho lab/driver/build-hwidecho.ps1
# sign with a local test cert (CN=HWID Lab Test Signing; trusted in LocalMachine\Root)
./vmctl run-ps --vm work --timeout 120 --label sign-hwidecho lab/driver/sign-hwidecho.ps1
# install service HwidEcho, start, PING+ECHO on \\.\HwidEcho, stop, device gone, delete
./vmctl run-ps --vm work --timeout 180 --label hwidecho-smoke lab/driver/hwidecho-test.ps1 -- -Action smoke
./vmctl run-ps --vm work --timeout 240 --label hwidecho-cycles lab/driver/hwidecho-test.ps1 -- -Action cycles -Cycles 20
# targeted Driver Verifier (reboot after enabling and after reset)
./vmctl exec --vm work --timeout 60 -- cmd.exe /c "verifier /standard /driver HwidEcho.sys"
./vmctl exec --vm work --timeout 20 -- cmd.exe /c "shutdown /r /t 0 /f"; sleep 10; ./vmctl start --vm work --timeout 300
./vmctl run-ps --vm work --timeout 180 --label hwidecho-verifier-smoke lab/driver/hwidecho-test.ps1 -- -Action smoke
./vmctl run-ps --vm work --timeout 240 --label hwidecho-verifier-cycles lab/driver/hwidecho-test.ps1 -- -Action cycles -Cycles 10
./vmctl exec --vm work --timeout 60 -- cmd.exe /c "verifier /reset"
./vmctl exec --vm work --timeout 20 -- cmd.exe /c "shutdown /r /t 0 /f"; sleep 10; ./vmctl start --vm work --timeout 300
./vmctl exec --vm work --timeout 60 -- cmd.exe /c "verifier /querysettings"   # expect Verifier Flags: 0x00000000
```

Result so far (2026-12-25): ARM64 `HwidEcho.sys` 11264 B and x64 `HwidEcho-x64.sys`
11776 B build clean (`/GS- /W4 /WX /Zl`; WDK KMDF 1.17 headers/libs under
`Windows Kits\10\Include\wdf\kmdf\1.17` and `Lib\wdf\kmdf\<arch>\1.17`); VM
smoke + 20/20 cycles + targeted Verifier (smoke + 10/10 cycles, no bug check,
cleared on next boot). Laptop x64: same x64 `.sys` delivered over the LAN
relay, signed with the laptop's own test cert (`trusted_root=True`,
`trusted_publisher=True`, `signtool_rc=0`, `sig_status=Valid`), smoke
`SMOKE_OK=True` (PING/ECHO OK, stop removes device, delete clean).

Phase 4 disk-serial filter (`lab/driver/HwidDisk.c` + `build-hwiddisk.ps1` +
`install-hwiddisk.ps1`):

```sh
# build (VM arm64; also x64 for the laptop: -Arch x64 -Out ...\HwidDisk-x64.sys)
./vmctl push --vm work lab/driver/HwidDisk.c 'C:\ProgramData\hwidlab\driver\HwidDisk.c'
./vmctl run-ps --vm work --timeout 300 --label build-hwiddisk lab/driver/build-hwiddisk.ps1
# sign with the same local test cert (path parameter!)
./vmctl run-ps --vm work --timeout 120 --label sign-hwiddisk lab/driver/sign-hwidecho.ps1 -- -Sys 'C:\ProgramData\hwidlab\driver\HwidDisk.sys'
./vmctl capture-baseline --vm work --out runs/phase4/vm-disk-before.json
./vmctl run-ps --vm work --timeout 120 --label install-hwiddisk lab/driver/install-hwiddisk.ps1 -- -Action install -Seed phase4-disk-vm
# reboot (in-guest shutdown /r /t 0 /f, then start; first boot can take 60-90 s)
./vmctl exec --vm work --timeout 20 -- cmd.exe /c "shutdown /r /t 0 /f"; sleep 10; ./vmctl start --vm work --timeout 300
./vmctl capture-baseline --vm work --out runs/phase4/vm-disk-after2.json
./vmctl diff-baseline runs/phase4/vm-disk-before.json runs/phase4/vm-disk-after2.json   # 3 serialNumber paths
# revert: uninstall + reboot, diff should be 0
./vmctl run-ps --vm work --timeout 120 --label uninstall-hwiddisk lab/driver/install-hwiddisk.ps1 -- -Action uninstall
./vmctl exec --vm work --timeout 20 -- cmd.exe /c "shutdown /r /t 0 /f"; sleep 10; ./vmctl start --vm work --timeout 300
```

Result (2026-12-26): VM seed `phase4-disk-vm` → exactly `disks[0]`, `gpt[0]`,
`physicalDisks[0]` serialNumber → `Q939FXYXET5D` (Python derivation matches);
uninstall + reboot → reverted (diff 0). Laptop (x64 `HwidDisk-x64.sys` 10752 B
cross-built in the VM, delivered via relay, signed on the laptop, seed
`phase4-disk-laptop`): exactly 6 serial paths changed — HGST HDD
`6HQH5ASA72RF`, Samsung NVMe `N94TE828WKJ1`. Laptop filter left active; laptop
revert cycle not run.

### Work profiles (Secure Boot / test signing)

UTM's QEMU backend has **no separate Secure Boot setting**: it boots its
`edk2-aarch64-secure-code.fd` firmware whenever `QEMU.TPMDevice` is true, and
Secure Boot is enforced only when keys are enrolled. UTM also caches VM configs
in memory, so editing `TPMDevice` on disk is unreliable while UTM runs.

- **Default (driver) profile — `vmctl reset`:** the clone keeps its vTPM and
  secure firmware, but `Data/efi_vars.fd` is overwritten with UTM's keyless
  `edk2-arm-vars.fd` template. Firmware starts in **UEFI Setup Mode**:
  `Confirm-SecureBootUEFI` → `False`, the vTPM is still attached, and
  `bcdedit /set testsigning on` succeeds. `reset` sets it, reboots, and verifies
  `testsigning Yes`; the watermark "Test Mode" may appear on the desktop.
- **Secure Boot profile — `vmctl reset --keep-secure-boot`:** keeps the base
  variable store (Microsoft keys enrolled) → `Confirm-SecureBootUEFI` → `True`,
  test signing is skipped/blocked. Use only when a test explicitly concerns
  Secure Boot.
- `vmctl reset` typically takes ~50–90 s (clone, boot+agent ~15 s, testsigning
  reboot, verify); timings vary.

## 5. Standard VM experiment loop

```sh
cd ~/dev/hwid-lab
./vmctl reset                                   # fresh work VM, test signing on
./vmctl health --out runs/baseline-health.json  # guest health JSON
./vmctl capture-baseline --out runs/before.json # read-only identifier snapshot ("before")
./vmctl exec -- cmd.exe /c ver                  # capture "before" evidence
#  write experiment scripts under experiments/ (gitignored is NOT set for it;
#  commit useful ones under lab/ or experiments/), then:
./vmctl run-ps experiments/my-test.ps1
#  ... further exec / push / pull ...
./vmctl capture-baseline --out runs/after.json  # "after" snapshot of the work VM
./vmctl diff-baseline runs/before.json runs/after.json   # changed/added/removed identifier paths
./vmctl logs --last 10
./vmctl reset                                   # roll back everything (or prune then reset)
```

Rules for VM experiments:
- One hypothesis per test; capture **before and after** values via
  `vmctl capture-baseline` (identifier JSON) or `vmctl exec` and note the
  `runs/<...>` directory in the test matrix. `capture-baseline` is read-only
  and only reports; it must not be extended to mutate identifiers.
- `diff-baseline` ignores `utc`, `os.value.lastBootUTC`, the `arp` neighbor
  cache and `network.value[*].ifIndex` by default (runtime state; Windows
  reassigns adapter ifIndex at boot, observed on the real laptop). Add
  `--include-volatile` to see them (use it when deliberately testing ARP
  entries). `computer.value.systemUuid` is **not** volatile: QEMU exposes the
  UTM VM UUID as SMBIOS Type 1 System UUID, so it changes on every
  `vmctl reset`/clone and is stable within one clone. After a reset, a single
  `computer.value.systemUuid` difference against a baseline from the previous
  clone is expected; every other identifier path must match again.
- Use `HwidCtl.exe apply` / `restore` (not ad-hoc registry/disk scripts) for
  identifier changes; it journals originals before mutating and rolls back on
  failure. After `apply`, registry + raw VBR serial (`volumeBootSectors`) change
  immediately; the Win32 mounted volume serial (`volumes.value[0].serialNumber`)
  changes only after reboot. After `restore`, the raw VBR is restored
  immediately while the mounted serial remains cached until reboot; after a
  reboot all default baseline paths match again. `HWIDCTL_FAIL_AFTER=N` is a
  test-only injection hook for rollback tests. If a journal is left behind,
  `restore` reverses it, or `vmctl reset` discards the clone.
- If the guest BSODs, hangs, or `vmctl exec` returns 124 / "guest agent not
  ready": note the failing run directory, then `./vmctl reset` (it force-kills
  and deletes the work VM). Never try to repair the work VM by hand.
- Crash dumps: `vmctl pull 'C:\Windows\Minidump\<file>.dmp' runs/<...>/` before
  resetting if a BSOD is being investigated (dump collection is already enabled
  on the base; `dumpMode: 3` in health).
- Long-running or risky commands: pass `--timeout` and run them so a guest hang
  cannot stall the loop. `shutdown`/reboot commands may return nonzero — that
  is expected; detect readiness with `./vmctl start --vm work` (waits for agent)
  or the next `./vmctl health` / `vmctl boot_time` check.
- **Clean Windows shutdown (LAB-06 cold boot):** `utmctl stop --request` does
  not shut this Windows guest down (it sits started; `vmctl --request` waits
  30 s, then escalates to kill). Instead run
  `./vmctl exec --vm work --timeout 20 -- shutdown.exe /s /t 0`, poll
  `utmctl list` until the work VM is `stopped`, then `./vmctl start --vm work
  --timeout 300`. Avoid repeated `--kill` on a live Windows image: two hard
  kills in a row trigger Windows Automatic Repair (WinRE, no qemu-ga → guest
  agent never answers → `vmctl start` times out). Recover with `./vmctl reset`.

### Dedicated laptop rules

- The laptop is driven only through its T3 Code delegated thread: send
  follow-up prompts, wait for the run, and have the remote agent print only
  derived booleans. Never put raw laptop identifiers (serials, UUIDs, MACs) in
  prompts, reports or commits; raw captures stay local under `runs/realhw/`
  (gitignored).
- Each reboot stops at the Windows login screen. Ask the user to sign in as
  `costa`; the elevated `HwidLab-T3Code` logon task
  (`lab/laptop/install-autostart.ps1`) relaunches T3 Code so the environment
  reconnects (~20–60 s). A laptop reboot is not finished until the user signs
  in.
- **Security settings on the laptop (user-approved 2026-12-25 for Phase 3):**
  the user disabled Secure Boot themselves in the HP BIOS and authorized test
  signing on the laptop for our own x64 UEFI app / x64 test-signed driver.
  `bcdedit /set testsigning on` was run from Windows after
  `Confirm-SecureBootUEFI` reported `False`; BitLocker is `FullyDecrypted`
  (keep it off). Do not switch boot mode to Legacy/CSM. Re-enabling Secure
  Boot is a BIOS action for the user. Verify state with
  `lab/laptop/phase3-realhw.ps1 -Step status`.
- The laptop has **no `git` binary**; its repo lives at `C:\hwid-lab` (and the
  agent's cwd `C:\Users\costa\hwid-lab` is a separate non-git copy). Deliver
  files over the temporary LAN relay on the Mac (`http://192.168.1.71:8765`
  GET `/<name>` from `p3_staging/`, POST `/upload/<name>` with header
  `X-Hwid-Token`; files land in `runs/realhw/phase3/`, gitignored) and verify
  SHA-256 on the laptop before use.
- Phase 3 harness: `lab/laptop/phase3-realhw.ps1` (`status|baseline|stage|
  bootorder|collect`; `-Mode probe|patch -Seed -Chain -Label -Move first|
  ours-then-bootmgr|after-bootmgr -ThenReboot -RebootDelaySeconds`). It prints
  only derived booleans/sizes/tokens and uploads report/raw/baseline files to
  the relay. `stage` copies `C:\ProgramData\hwidlab\uefi\smbios-x64.efi` →
  `smbios.efi`, runs `lab\uefi\stage-smbios.ps1`, verifies `bootsequence`, and
  only schedules a reboot when verified. Keep the laptop **on the charger**
  for staged boots (a flat battery during the first patch boot looked like a
  hang).
- **Phase 3 auto-every-boot state (since 2026-12-25):** the laptop's firmware
  `{fwbootmgr}` displayorder is `HWID Lab UEFI SMBIOS` first, `{bootmgr}`
  second, then the two HP entries; ESP `\EFI\hwidlab\smbios.efi` + config
  `mode=patch`, `seed=phase3-laptop`. Every boot runs our app (patch →
  chainload Windows), so Windows sees the 9 spoofed SMBIOS paths on every
  boot. To return to a plain Windows boot: `-Step bootorder -Move
  after-bootmgr` (moves ours after `{bootmgr}`); to remove it: `bcdedit
  /delete {id}` for the entry shown by `bcdedit /enum firmware`, delete
  `\EFI\hwidlab` from the ESP, and optionally re-enable Secure Boot in BIOS.
  Real firmware flash is never written.
- Laptop T3 thread: the original delegated thread (`Windows laptop read-only
  hardware recon`) fails with `Model unavailable` (stale OpenCode session);
  the working thread on the laptop environment is the user-created one (model
  `opencode-go/deepseek-v4.1-flash`; the `-fast` variant is unavailable on the
  laptop). The laptop environment only becomes reachable ~20–60 s after the
  user signs in.
- Use `lab/laptop/phase2-realhw.ps1` (`preflight|baseline|apply|status|restore|
  conflict|failinject|arp-auto`; options `-Layers all|no-arp|arp-only -Seed
  -Label -CaptureAfter -ThenReboot -RebootDelaySeconds -FailAfter`). Its `Log`
  writes via `[Console]::Out`, so functions return clean values; redirect raw
  harness stdout to a temp file remotely and print only derived booleans.
- `apply -Layers all` installs the static ARP spoof, which cuts network/T3
  immediately. For ARP/reboot steps launch the harness detached with
  `Start-Process powershell.exe -ArgumentList ... -PassThru -WindowStyle
  Hidden` and end the turn, or use `-ThenReboot` (reboot 15 s after the
  pre-reboot capture). Do not run those steps in the foreground.
- Windows Defender flags the unsigned `hwidctl.exe` behavior heuristic
  (`Behavior:Win32/Persistence.A!ml`); `C:\ProgramData\hwidlab` is excluded on
  the laptop. If the exe is quarantined after a restore, rebuild it:
  `Copy-Item C:\hwid-lab\lab\HwidCtl.cpp C:\ProgramData\hwidlab\HwidCtl.cpp
  -Force; powershell -File C:\hwid-lab\lab\build-hwidctl.ps1 -Arch x64`.

## 6. Evidence and test tracking

- Decisions (ADR-style, read before changing product choices): `docs/decisions.md`
  (incl. D-01 no certificate purchase → Secure Boot off + test-signed driver;
  D-02 cert/service rename before release; D-03 GPU consistency guard;
  D-04 token rules; D-05 MAC `02:`; D-06 seed/journal storage; D-07 no
  auto-delete of user MRU/VSS; D-09 scope boundary).
- `lab/TestMatrix.csv` is the tracking sheet (cases `LAB-00..LAB-75`:
  `LAB-16..LAB-20` Phase 2 user-mode layer, `LAB-21..LAB-26` Phase 3
  UEFI/SMBIOS, `LAB-07` updated, `LAB-09..LAB-12` Phase 4 driver lab,
  `LAB-27` Phase 4 disk-serial filter, `LAB-28` NIC MAC NetworkAddress
  keyword + parameter exposure, laptop Pass, `LAB-29` HwidNet LWF VM-only
  negative result, `LAB-30` HwidDisk v2/v5 VM, `LAB-31` HwidDisk v2/v5 laptop,
  `LAB-32` HwidCtl volumes + GPU laptop, `LAB-33` unified master seed). `LAB-16..LAB-19`, `LAB-07`,
  `LAB-21..LAB-23`, `LAB-26`, `LAB-09`, `LAB-27` also have second rows targeted
  `Dedicated x64 laptop`.
  Keep the header exactly. Fill `Result` with `Pass`, `Partial`, `Fail`,
  `Blocked` or `Not run`, plus `Run UTC`, target label, OS build/revision,
  architecture, firmware/devices, security state, tool build, actual result and
  evidence path (`runs/<...>/`). Use `Partial` when something only works on
  virtual QEMU hardware and cannot be concluded for real hardware.
- Docs: `docs/roadmap.md` (phases, architecture constraints, what a VM can and
  cannot validate) and `docs/test-plan.md` (concrete procedures for each case).
- Never claim "works on real hardware" or "undetected" from VM results. State
  the environment limits explicitly.
- Keep evidence JSONs (`runs/baseline-*.json`, `runs/baseline-health.json`) and
  link each matrix row to the exact `runs/<stamp>-<label>/` directory. Run
  `./vmctl prune --keep 40 --yes` only after confirming the evidence dirs for
  every matrix row survive (default prune keeps 20).

## 7. Current state (2026-12-24/25, Phase 2 complete in VM and x64 laptop)

- **Dedicated x64 laptop — Phase 2 complete (user-mode).** Windows 11 Home
  26200.9457 x64, Secure Boot on, testsigning off, VBS 0, BitLocker off,
  TPM ready, Defender on. `lab/laptop/provision-laptop.ps1` installed VS 2022
  Build Tools + SDK/WDK 26100; `lab/build-hwidctl.ps1 -Arch x64` built
  `hwidctl.exe` (328192 bytes, `PASS: 46 checks`).
  `lab/laptop/phase2-realhw.ps1` passed preflight, clean baseline/status (18
  probes observed), ARP-only auto-restore (`realhw-arp-1`), fail-inject
  rollback (`realhw-fail4`), the registry+volume two-reboot cycle
  (`realhw-noarp-1`, zero default diffs at the end) and the full all-layers
  cycle (`realhw-full-1`: apply 5 journal records → reboot 3 → 5 identity
  paths changed → restore 5 records → reboot 4 → zero default diffs; status
  equals clean except volatile `arp.interfaceIndex`). Windows reassigns
  `network.value[*].ifIndex` at boot on the laptop (4→7, 7→10, 11→17), so it
  is volatile in `diff_baselines`. Defender quarantined the unsigned exe as
  `Behavior:Win32/Persistence.A!ml` after restore; a user-approved exclusion
  for `C:\ProgramData\hwidlab` plus a rebuild completed verification. Raw
  evidence stays local in `runs/realhw/`; summary in `docs/test-plan.md`.

- **Phase 3 complete (QEMU/OVMF work VM + HP OMEN x64 laptop)** —
  `lab/uefi/SmbiosUefi.c`, our own freestanding UEFI SMBIOS app (MSVC
  `/GS- /W4 /WX /Zl`, linked `/SUBSYSTEM:EFI_APPLICATION /ENTRY:UefiMain
  /NODEFAULTLIB`, ARM64 30720 B + x64 26624 B). Runs as a firmware boot app
  (`bcdedit /copy {bootmgr}` + `\EFI\hwidlab\smbios.efi` + `{fwbootmgr}
  bootsequence`; `lab/uefi/stage-smbios.ps1`), writes `smbios-report.txt` +
  raw before/after tables to the ESP, then chainloads
  `\EFI\Microsoft\Boot\bootmgfw.efi` (`LoadImage`/`StartImage`; returning to
  firmware idles). Modes `probe`/`patch`/`copy`; default `fields=0x1F` patches
  Type 1 serial/UUID/SKU/family, Type 2 serial, Type 3 serial and populated
  Type 17 serial/part (Size != 0; empty slots skipped) from seed
  (`SHA-256("hwidlab/smbios/v1/"+domain+":"+seed)`, Crockford base32; UUID
  v4/variant bits, little-endian layout); rebuilt table + EPS allocated as
  `EfiRuntimeServicesData` below 4 GiB via `AllocateMaxAddress`. Parser
  limits: 192 structures, 24 strings/record, 255-byte strings (raised from
  16/64 after the HP table's 72-char Type 41 string and 16-string record).
  - **VM:** `GetSystemFirmwareTable('RSMB')` payload == `smbios-raw-after.bin`
    (376 → 457 B; 384 → 465 B with header; `SMBiosData` 384 → 465 B), baseline
    diff exactly 8 paths (`applied=7 skipped=1`, no Type 2 in OVMF), counts
    unchanged; normal reboot restores the original table (zero diffs);
    `chain=skip` reproduces the firmware-idle failure (6/6 agent polls
    unanswered) and `stop --kill` + `start` recovers without reset; final
    `vmctl reset` discards entry/ESP (only the new clone's `systemUuid`
    differs). Final green series `runs/20261225T050123Z-phase3-series`
    (`summary.txt`, `meta.json`, `baselines/`,
    `artifacts/{probe,patch,revert,drill}/`; exit 0, verdict OK, 1110.8 s;
    ARM64 30720 B, x64 26624 B; probe/patch `fields=0x1F`, patch
    `applied=7 skipped=1`, 8-path diff); earlier green runs
    `runs/20261225T030720Z-phase3-series` and `041543Z-phase3-series`
    predate the default-mask change. Manual evidence: `runs/phase3/`
    (`probe1/`, `patch1/` failed `EfiLoaderData` attempt, `patch2/` fixed,
    `chainskip/`).
  - **HP OMEN laptop (AMI BIOS F.09, SMBIOS 3.2, both SMBIOS3 + 2.x EPS):**
    the user disabled Secure Boot in BIOS and authorized testsigning; x64
    `smbios-x64.efi` was built and `lab/laptop/phase3-realhw.ps1` drives the
    laptop over the LAN relay. Probe2: `parse rc=0`, 51 structures, raw-before
    3477 B == Windows `RSMB` payload (3485 B with header). Patch2 (seed
    `phase3-laptop`, `fields=0x1F`): `applied=8 skipped=1` (empty DIMM slot
    skipped), rebuilt 3477 → 3461 B, both SMBIOS3 + SMBIOS2 installs rc 0,
    Windows raw 3469 B == `raw-after` + header (`SMBiosData` 3469), baseline
    diff = 9 derived paths (includes `baseboard.value.serialNumber`). Plain
    reboot reverts (raw 3485 B, baseline diff 0). Auto-every-boot:
    `{fwbootmgr}` displayorder = HWID entry first, `{bootmgr}` second, two HP
    entries after; two plain reboots (`auto1`, `auto2`) ran the app in patch
    mode automatically with the same 9-path diff and Windows == `raw-after`.
    Raw evidence: `runs/realhw/phase3/` (`p3-before-*`, `p3-probe2-*`,
    `p3-patch2-*`, `p3-revert-*`, `p3-auto1-*`, `p3-auto2-*`). Per-boot
    firmware noise: 4 bytes in Type 4 CPU voltage/speed and a Type 219 OEM
    field change between boots; not identifiers.
- Baseline capture also includes `computer.value.systemSkuNumber` (from
  `Win32_ComputerSystem.SystemSKUNumber`) and the `chassis` probe
  (`manufacturer`, `serialNumber`, `version`, `smbiosAssetTag` from
  `Win32_SystemEnclosure`); `Win32_ComputerSystemProduct.SKUNumber` is not the
  Type 1 SKU surface.
- **Laptop persistent user-mode layer (2026-12-25, later same day):**
  `hwidctl.exe apply --seed laptop-p2-persist-20261225 --skip-arp` (through
  `lab/laptop/phase2-realhw.ps1 -Step apply -Layers no-arp -CaptureAfter
  -ThenReboot`) wrote 3 registry values + C: VBR serial (journal 4 records,
  no ARP). After reboot the laptop baseline differed from the SMBIOS-patched
  clean baseline (`p3-auto2-baseline-after.json`) in exactly 5 paths
  (registry.value.machineGuid / hardwareProfileGuid / telemetryMachineId,
  volumeBootSectors.value[0].serial64, volumes.value[0].serialNumber) and from
  the original clean baseline (`p3-before-baseline-before.json`) in exactly
  14 (9 SMBIOS + those 5). Evidence: `runs/realhw/phase3/p3-p2persist-*`
  (gitignored), laptop `C:\hwid-lab\runs\realhw\20261225T053108Z-p2persist`.
  Journal is present (`journal_exists=True`, 4 records) so `restore` can undo.
- **Phase 4 started (2026-12-25):** minimal KMDF non-PnP echo driver
  `lab/driver/HwidEcho.c` (+ `build-hwidecho.ps1`, `sign-hwidecho.ps1`,
  `hwidecho-test.ps1`). Control device `\Device\HwidEcho` (`\\.\HwidEcho`);
  IOCTLs `0x00222000` PING (`{ABI 1, ver 0x00010000, magic 0x4F444957, count}`)
  and `0x00222004` ECHO. ARM64 11264 B / x64 11776 B; signed with a local
  self-signed code-signing cert (`CN=HWID Lab Test Signing`, trusted in
  `LocalMachine\Root`). VM: smoke `SMOKE_OK=True`; 20/20 cycles; targeted
  standard Driver Verifier smoke + 10/10 cycles, no bug check; reset + reboot
  → flags 0. Laptop x64 (via relay): signed with its own cert
  (`trusted_root=True`, `trusted_publisher=True`), smoke `SMOKE_OK=True`.
  Evidence VM: `runs/20261225T054115Z-build-hwidecho`,
  `runs/20261225T054701Z-build-hwidecho-x64`, `runs/20261225T054323Z-sign-hwidecho`,
  `runs/20261225T054421Z-hwidecho-smoke`, `runs/20261225T054510Z-hwidecho-cycles`,
  `runs/20261225T054943Z-hwidecho-verifier-smoke`,
  `runs/20261225T055017Z-hwidecho-verifier-cycles`.
- **Phase 4 disk-serial filter (2026-12-26):** `lab/driver/HwidDisk.c` (plain
  WDM DiskDrive class upper filter `HwidDisk`; `install-hwiddisk.ps1`
  `install|uninstall|status`; `build-hwiddisk.ps1`) patches
  `STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset` in `IOCTL_STORAGE_QUERY_PROPERTY`
  (`StorageDeviceProperty`) responses in place with
  `Crockford32(SHA-256("hwidlab/disk/v1/" + seed + ":" + orig_trimmed), 12)`;
  seed `HKLM\SYSTEM\CurrentControlSet\Services\HwidDisk\Parameters\Seed`.
  VM (seed `phase4-disk-vm`): exactly 3 baseline paths changed
  (`disks[0].serialNumber`, `gpt[0].serialNumber`, `physicalDisks[0].serialNumber`)
  → `Q939FXYXET5D`; uninstall + reboot → reverted, diff 0. Laptop (seed
  `phase4-disk-laptop`, x64 `HwidDisk-x64.sys` 10752 B, signed on laptop):
  exactly 6 paths changed (both disks × the 3 serial surfaces): HGST HDD
  `6HQH5ASA72RF`, Samsung NVMe `N94TE828WKJ1`; all other fields unchanged;
  filter left active on the laptop (revert not run there). Laptop total vs
  clean baseline: 9 SMBIOS + 5 user-mode + 6 disk = 20 paths. Evidence:
  `runs/phase4/vm-disk-{before,after,after2,reverted}.json`, laptop
  `runs/realhw/phase3/p3-diskpatch-baseline-before.json`. Matrix: `LAB-27`
  (VM + laptop). **NIC MAC layer (2026-12-26): `lab/mac-spoof.ps1` (`apply|revert|status`)** —
  `NetworkAddress` REG_SZ on the adapter class key (`...\Class\{4d36e972-...}\<instance>`,
  matched by `NetCfgInstanceId == {InterfaceGuid}`) drives the miniport MAC at
  init; derivation `02` + `sha256("hwidlab/net/v1/" + seed + ":" + orig12lower)[0:5]`
  uppercase; journal `C:\ProgramData\hwidlab\mac-journal.json` (originals stay local).
  The Intel Wi-Fi driver hides the `NetworkAddress` advanced property and ignores
  the value until `Ndi\Params\NetworkAddress` exists; `apply` creates that
  parameter subkey when missing (`ParamDesc/default/LimitText=12/Optional=1/type=edit/UpperCase=1`).
  Laptop seed `phase4-net-laptop`: Wi-Fi 2 (Intel AC 9560) `02-F9-E1-A7-99-F1`
  = `02` + `sha256("hwidlab/net/v1/phase4-net-laptop:185680f81169")[:10]`;
  Ethernet 2 (Realtek) `02-B7-CA-12-19-C2` =
  `02` + `sha256("hwidlab/net/v1/phase4-net-laptop:e4e74934997a")[:10]`.
  `p3-p4apply` baseline vs `p3-diskpatch`: both MAC paths changed (+ volatile
  IPv4: Wi-Fi DHCP lease, Ethernet APIPA). Revert (`-Action revert`): `p3-p4revert`
  baseline vs `p3-diskpatch` = 0 diffs (both hardware MACs back, created Wi-Fi
  param subkey removed). Wi-Fi restart drops a T3 session over Wi-Fi ~10-20 s:
  run apply/revert detached and read the log after reconnect. Laptop total vs
  clean baseline at this stage: 22 paths (9 SMBIOS + 5 user-mode + 6 disk +
  2 MAC; superseded by the expanded + unified state below). Evidence:
  `runs/realhw/phase3/p3-p4apply-baseline-before.json`,
  `p3-p4revert-baseline-before.json`, `p3-diskpatch-baseline-before.json`.
  Matrix: `LAB-28` (Pass, laptop).
- **Phase 4 LWF HwidNet (VM-only, negative result):** `lab/driver/HwidNet.c` +
  `HwidNet.inf` + `build-hwidnet.ps1` + `install-hwidnet.ps1`; NDIS 6.30 LWF
  (rev2, all sample handlers, clone-and-forward OIDs, synchronous answer for
  `OID_802_3_CURRENT_ADDRESS`/`PERMANENT_ADDRESS`). Fixed during bring-up:
  `UniqueName` must equal the `NetCfgInstanceId` GUID (else
  `NdisFRegisterFilterDriver` 0xC0010005/0xC0000001); INF mirrored on MS
  `netlwf` (Install for build >=25319 DIRID 13 + Install_NC DIRID 12,
  `PnpLockdown=1`, `Characteristics=0x40000`, `FilterClass=compression`,
  `FilterType=2`, `FilterRunType=1`, `StartType=1`, `LoadOrderGroup=NDIS`,
  `Install.Remove.Services DelService`); never forward the original request via
  `NdisFOidRequest` (clone it) and do not call `NdisFOidRequestComplete` when
  returning a synchronous status (double completion -> NDIS bugcheck 0x7C).
  Works: netcfg rc 0, `InitLog` step=3, service Running, binding enabled,
  attach spoof_valid=1, OidRequest handler 219 calls / 2 address hits, no
  crash. Does NOT change the OS-visible MAC (`Get-NetAdapter`,
  `NetworkInterface.GetPhysicalAddress` still show the original; NDIS caches
  the adapter MAC) -> superseded by the `NetworkAddress` keyword layer above;
  `HwidNet` uninstalled from the work VM, not deployed to the laptop, kept in
  repo as artifact. Matrix: `LAB-29` (Fail/negative, VM).
- **Disk identity v2/v5 (2026-12-26, LAB-30 VM / LAB-31 laptop):** `HwidDisk`
  also patches, in place and deterministically: `StorageDeviceProperty`
  (serial -> 12-char Crockford token; VendorId/ProductId/ProductRevision ->
  same-length field tokens), `StorageDeviceUniqueIdProperty` and
  `StorageDeviceIdProperty` (`STORAGE_IDENTIFIER` walks: binary NAA/EUI
  payloads derived byte-wise, top nibble kept; printable ASCII identifier runs
  same-length derived), `StorageAdapter/DeviceProtocolSpecificProperty` NVMe
  Identify Controller (SN/MN/FR), `IOCTL_SCSI_PASS_THROUGH(_DIRECT)` INQUIRY
  (std vendor/product/revision, VPD 0x80 serial token, VPD 0x83 identifiers;
  DIRECT probes+locks an MDL over the user buffer and leaves the user pointer
  untouched), `IOCTL_ATA_PASS_THROUGH(_DIRECT)` IDENTIFY DEVICE (serial words
  10-19, firmware 23-26, model 27-46 in ATA byte order). VM (arm64, seed
  `phase4-disk-vm`): baseline diff vs `vm-disk-before.json` = 9 paths
  (`disks[0].firmware/serialNumber`, `physicalDisks[0].friendlyName/model/
  serialNumber/uniqueId`, `gpt[0].model/serialNumber/uniqueId`); probe
  `lab/disk-probe.ps1` confirms StorageDeviceProperty, UniqueId, SCSI INQUIRY
  std/VPD80/VPD83 (direct + buffered) patched; NVMe protocol-specific Identify
  unsupported on the VM (err=1), ATA on NVMe err=50. Driver Verifier
  `/standard /driver HwidDisk.sys` flags 0x001209bb: 10/10 reboot cycles OK
  (svc Running, disk token stable, no bugcheck), `verifier /reset` -> flags 0.
  Laptop (x64 v5, test-signed on laptop, hot-swapped via rename+copy):
  StorageDeviceProperty/UniqueId/DeviceId patched (HDD binary NAA
  `5000CCA8E6F401C1` -> `56E4F52813229371`, NVMe eui -> token), SCSI INQUIRY
  std/VPD80/VPD83 direct + buffered patched on both disks, HDD ATA IDENTIFY
  buffered + direct serial/fw/model patched (NVMe ATA returns err=50 as
  expected). Expanded laptop disk surfaces = 18 paths (2 disks x
  serial/firmware/model/friendlyName/UniqueId); `disks[i].model` was later
  closed by HwidCtl v3 `diskpnp` (see LAB-36); `pnpDeviceId` stays; NVMe
  ProtocolSpecific Identify also unsupported on this Windows stack (err=1).
  Evidence: `runs/phase4/vm-disk2-after.json`,
  `runs/phase4/vm-disk-verifier-cycles.log`,
  `runs/realhw/phase3/p4-disk-probe{,-v3}.txt`, `p4-devid-probe*.txt`,
  `p3-p4v5-baseline-before.json`. Matrix: `LAB-30` (VM), `LAB-31` (laptop).
- **User-mode layer v2: all fixed NTFS volumes + GPU (LAB-32):** `HwidCtl`
  patches the NTFS VBR serial (0x48, 8 bytes) of every fixed NTFS drive letter
  (C:, D:, E:, ...) and adds a GPU layer: display-class PnP instances under
  `HKLM\SYSTEM\CurrentControlSet\Enum\PCI\*` with `ClassGUID
  "{4d36e968-e325-11ce-bfc1-08002be10318}"` whose `DeviceDesc`/`Mfg` become
  derived 12-char Crockford tokens (changes `Win32_VideoController.Name` /
  `AdapterCompatibility` live, journaled, reversible). VM selftest + apply +
  restore OK (6 records incl. GPU). Laptop: `p4all` diff vs `p4disk2` =
  exactly 6 paths (gpu name + adapterCompatibility, D:/E:
  `volumes[i].serialNumber`, D:/E: `volumeBootSectors[i].serial64`); journal
  8 records. Residual: GPU `DriverVersion`, `DriverDate`, `VideoProcessor`,
  `PNPDeviceID` unchanged. Matrix: `LAB-32`.
- **Unified seed (LAB-33):** master seed `laptop-master-20261226-d4c1e7a9`
  is now used by all layers: SMBIOS UEFI config on the ESP
  (`S:\EFI\hwidlab\smbios-config.txt` `seed=` line), `Services\HwidDisk\
  Parameters\Seed`, `hwidctl apply --seed <master> --skip-arp` (journal seed =
  master), `mac-spoof.ps1 apply -Seed <master>` (mac journal entries record
  seed). After reboot: `p4unified` baseline diff vs the clean pre-Phase-3
  baseline (`p3-before-baseline-before.json`) = 44 fields at that point:
  **40 spoofed identifier paths** (9 SMBIOS, 3 registry, 6 volumes, 18 disk,
  2 GPU, 2 MAC)
  + 2 volatile IPv4 fields + 2 unrelated OS fields (laptop took a Windows
  update to build 26300.10251 / 26H2 during the session; not a spoof). All 40
  identifiers also differ from the pre-unify state (`p4v5`; 42 diff = 40 +
  2 IPv4). Future seeds must be this master. Evidence:
  `runs/realhw/phase3/p3-p4unified-baseline-before.json`. Matrix: `LAB-33`.
- **HwidDisk laptop revert drill (LAB-34):** uninstall -> reboot: service absent,
  `UpperFilters=partmgr`, both disks' serial/uniqueId/model back to hardware
  originals (`p4diskrevert` vs clean has 0 disk paths; vs unified = the 18
  disk paths only); reinstall v5 with master seed -> reboot: identical tokens
  re-derived, `p4reinstalled` vs `p4unified` = 0 diffs. VM plain soak (LAB-35):
  20/20 reboot cycles OK (`runs/phase4/vm-disk-20cycles.log`).
  Evidence laptop: `p3-p4diskrevert-baseline-before.json`,
  `p3-p4reinstalled-baseline-before.json`.
- **Phase 5 / LAB-12..14 (2026-12-26):** `LAB-12` Pass (pulled
  `runs/phase4/lab12-dump-122626-9859-01.dmp`, `kd.exe -z` + `srv*` symbols,
  `!analyze -v` 0x1e AV_wfplwfs!LwfLowerOidRequestComplete, log
  `runs/phase4/lab12-kd-analysis.txt`). `LAB-13` Pass on laptop (`Health.ps1`
  all probes observed → `p4-lab13-health.json`; native x64 Inventory build with
  new `build-inventory.ps1 -Arch x64`, self-test + fixture 1/1/1/2 + counts
  x10 stable; LAB-07 + reboot checks). `LAB-14` Pass (real Windows feature
  update 26200.9457/25H2 -> 26300.10251/26H2 mid-session; post-update all
  layers worked/re-derived; evidence p4apply vs p4disk2 baselines).
- **HwidCtl v3 `diskpnp` + Bluetooth attempt (2026-12-26, LAB-36/37):**
  `HwidCtl` now patches DiskDrive-class PnP instances under `Enum\SCSI\*`
  `FriendlyName` with the same token HwidDisk derives for the StorageDeviceProperty
  `ProductId` (`hwidlab/disk-field/v1/product:<seed>:<orig>`, Crockford, same
  length) → `Win32_DiskDrive.Model`/`Caption` equal `Get-PhysicalDisk.Model`
  (`X356BKSXNV926WCXXQW2`, `APY0WDEHK4C1XKFZETR7Z1WY2H`); journal 10 records;
  `p3-p4diskpnp` baseline diff vs `p4reinstalled` = exactly 2 paths
  (`disks.value[0].model`, `disks.value[1].model`); vs clean = 46 fields =
  **42 spoofed identifier paths** (9 SMBIOS, 3 registry, 6 volumes, 20 disk,
  2 GPU, 2 MAC) + 2 volatile IPv4 + 2 OS-update fields. VM selftest + apply +
  restore verified (WMI model matched HwidDisk product token KX1W...).
  Bluetooth PAN (`Ligação de Rede Bluetooth 2`, class key 0004, disconnected):
  `NetworkAddress` keyword + created `Ndi\Params\NetworkAddress` were set and
  the adapter restarted, but the PAN driver ignores the keyword →
  `mac_equals_spoof=False`; reverted cleanly (`removed_value=True`,
  `removed_param_key=True`, MAC back). `mac-spoof.ps1` fixed: Windows
  PowerShell 5.1 journal flattening (Get-Journal nesting), revert now only
  touches adapters passed via `-Adapter` (with wildcard support, e.g.
  `*Bluetooth*`), journal stores the real adapter name; the two lost MAC
  journal entries (Wi-Fi 2, Ethernet 2) were rebuilt on the laptop from the
  class-key `Ndi\Params\NetworkAddress\default` originals and verified
  (derived_matches_current=True both, journal 2 entries). Negative result:
  BT PAN MAC cannot be changed via the keyword; kept as documented residual.
- **HwidCtl v4 coverage + final app (2026-12-27, LAB-38):** HwidCtl now also
  derives `ProductId` (00330-XXXXX-XXXXX-AAxxx, live in Win32_OperatingSystem.
  SerialNumber), `InstallDate` (REG_DWORD 100-599 days earlier, live in WMI) and
  the computer name `DESKTOP-XXXXXXX` (ComputerName/ActiveComputerName/Tcpip
  Hostname/NV Hostname; active after reboot -> os.computerName and
  computer.systemName). VM apply/reboot/restore verified (13 records).
  `lab/final/HwidLab.ps1`: WinForms GUI (Status / New identity / Restore) +
  CLI `-Mode status|new-identity|restore`; new-identity generates a random
  16-byte seed, restores old journal, stages SMBIOS ESP seed + HwidDisk seed,
  runs `hwidctl apply --seed`, `mac-spoof apply -Seed <seed> -NoRestart` (uses
  journal originals; adapters passed comma-joined for powershell -File), then
  prompts Restart. Laptop end-to-end: seed `master-a224fdb72c0f9719`, after
  reboot status unified YES, computer `DESKTOP-QZKH2G2`, productId
  `00330-28866-46561-AA129`, install 2026-04-10, volumes C=0288043F
  D=D6DF3651 E=FA6B902E, Wi-Fi 02-D7-86-80-05-77, Ethernet 02-69-97-70-C9-1A,
  disk0 90GSHV17Q6W9 / 518B68E305A285BD / DK429RCMVWK32884BJN4, disk1
  DKA8X4J33B59 / QM2GAYB6QJS69ASTXSHP / FJNH6NWJFD9FJ31FC7PWQA35X0, GPU
  0KQQZQ61P7DD / CXN07G6Y34F3. `p4finalnew` diff vs `p4diskpnp` = 48
  (46 spoofed paths re-derived + 2 IPv4); vs clean = 50 fields (46 spoofed =
  9 SMBIOS + computer name effects 2 + registry 4 incl ProductId + installDate
  1 + volumes 6 + disk 20 + GPU 2 + MAC 2; + 2 IPv4 + 2 OS-update). GUI
  screenshot `runs/realhw/phase3/p4-final-ui.png`. Renaming the computer made
  the T3 environment unreachable until the user re-linked `DESKTOP-QZKH2G2`
  (same environment id). HwidLab Restore wrapper not yet run end-to-end.
- **Stealth hygiene (2026-12-27, LAB-39):** `hwidctl-journal.tsv` is now v2:
  body XOR-obfuscated with a SHA-256 chained keystream seeded by
  `hwidlab/journal/v2/<seed>` and base64-encoded (v1 plain journals still
  decode); `mac-journal.json` is v2 (`# mac journal v2`, same scheme with
  `hwidlab/mac-journal/v2/<seed>`); `HwidLab.ps1` reads both. Laptop migrated
  in place (same seed): journal heads v2, `plain_scan_leaks=0`, status
  entries=2 unified YES, SPOOF ACTIVE. `HwidLab.ps1` `Clear-Artifacts` +
  manual cleanup removed logs/scripts/build leftovers and
  `C:\hwid-lab\runs\realhw`; `ProgramData\hwidlab` now holds only
  `driver\`, `setup\`, `uefi\`, `hwidctl.exe`, `hwidctl-journal.tsv`,
  `mac-journal.json`.
- **Deep clean + Restore wrapper (2026-12-27, LAB-40):** `HwidLab.ps1` gained
  `Clear-DeepTraces` (`-Mode deep-clean` / GUI button): clears Setup/System/
  Application event logs, removes `setupapi.*.log`, Minidump/MEMORY.DMP,
  LiveKernelReports, Prefetch `*.pf`, PSReadLine histories, temp hwid files and
  our own artifacts. Laptop run: 456 prefetch + 2 kernel reports removed, logs
  cleared, setupapi gone; status unchanged (SPOOF ACTIVE, unified seed
  master-a224fdb72c0f9719). Restore wrapper (`-Mode restore`) tested on the VM
  (`-NoReboot`): hwidctl restore no-journal, mac revert adapters absent, SMBIOS
  config -> probe, HwidDisk uninstall removed_from_upper=True. Full laptop
  Restore cycle not run (renaming back to LAPTOP-* would break the T3 env link
  again); individual primitives verified.
- **Realistic disk model tokens (2026-12-27, LAB-41):** `HwidDiskDeriveModel`
  (HwidDisk.c) = vendor brand from a real list (Samsung/WDC/Seagate/Toshiba/
  Kingston/Crucial/Intel/SK hynix/Micron/SanDisk) + derived alnum code with
  `-` separators, length = original model string; mirrored in HwidCtl
  `DiskProductToken` (diskpnp FriendlyName) and used for StorageDeviceProperty
  ProductId, SCSI INQUIRY product, ATA IDENTIFY model, NVMe MN. VM verified
  match (Kingston 2K810); laptop HwidDisk v6 hot-swapped (x64 sha e29339ef...),
  hwidctl v6 (sha 84e1cbb4...) restore+apply same seed: disk0 `Kingston
  VKR6F1FF-4M`, disk1 `Samsung -6BY96CMH-N6TMB3KQ` identical across
  Win32_DiskDrive/Get-Disk/Get-PhysicalDisk; p4realmodel diff vs p4finalnew =
  exactly 8 disk-model paths; vs clean still 50 fields. Note: the work VM hung
  once during a reboot and was rebuilt with `vmctl reset` (disposable clone;
  base untouched).
- **GPU name realism (2026-12-27, LAB-42):** `DerivedGpuName`/`DerivedGpuMfg`
  in HwidCtl detect the vendor from the original DeviceDesc/Mfg
  (NVIDIA/AMD/Intel) and write a plausible same-vendor model picked by seed
  hash (laptop: `NVIDIA GeForce GTX 1070` / `NVIDIA`; unsupported vendors keep
  the old token fallback). hwidctl v7 x64 sha 3049a94f...; restore+apply same
  seed; `p4gpu` diff vs `p4realmodel` = exactly 2 GPU paths; vs clean = 49 fields
  (45 distinct changed identifier paths + 2 IPv4 + 2 OS; vendor NVIDIA equals
  the original so it stops being a distinct changed path). Residual:
  `PNPDeviceID`/PCI ID and DriverVersion still show the real GTX 1060.
- **GPU consistency guard (2026-12-27, LAB-43):** recon showed Win32_VideoController
  VideoProcessor comes from the display class key `HardwareInformation.ChipType`/
  `AdapterString` (still GTX 1060) while v7 wrote Enum DeviceDesc = GTX 1070, and
  the unchangeable PCI ID (`VEN_10DE&DEV_1C20` = GTX 1060) plus VBIOS/DriverVersion
  still identify the real GPU: a mismatched name is an obvious spoof tell. HwidCtl
  v8 `DerivedGpuName` now returns the model name from the resolved INF DeviceDesc
  (after the last `;`), `DerivedGpuMfg` the vendor (NVIDIA/AMD/Intel) or original,
  and BuildPlan aligns Enum DeviceDesc/Mfg + class DriverDesc/AdapterString/ChipType
  only when they disagree (no-op on a healthy machine). Laptop: Name =
  VideoProcessor = 1060, compat NVIDIA, consistent with PCI ID; `p4consistent` diff
  vs `p4gpu` = 1 (name), vs clean = 48 fields (44 spoofed paths + 2 IPv4 + 2 OS).
  GPU name is no longer spoofed; PCI PNPDeviceID / DriverVersion / VBIOS stay.
- **Registry leak audit + residual copy cleanup (2026-12-27, LAB-44):**
  `lab/leak-audit.ps1` (needles from `lab/laptop/make-leak-needles.py`, local only)
  scans HKLM\SYSTEM, HKLM\SOFTWARE and HKCU (716k keys / 1.8M values) for 61
  needle variants in key/value names, strings and binary ascii/utf16/hex;
  uploads the detailed report to the relay and prints aggregate counts only.
  First audit: 332 hits / 18 labels. hwidctl v8b x64 sha f254f3b2... adds:
  HP/Hewlett-Packard (`CommonInfo` + `System Properties`, both views)
  SerialNumber/serialnumber -> current SMBIOS Type 1 serial (RSMB 0x07), UUID ->
  `{lowercase}` SMBIOS UUID, ProductNumber/productnumber -> SMBIOS SKU (offsets
  0x19/0x1A); `DefaultProductKey2\ProductId` + `Internet Explorer\Registration\
  ProductId` -> derived ProductId; OneSettings `deviceid` -> derived telemetry id;
  EventLog State\LastComputerName -> derived name. mac-spoof writes the spoofed
  MAC (not the original) into `Ndi\Params\NetworkAddress\default`. Second
  audit: 291 hits / 17 labels; all 8 HP areas gone; sys_serial 9->1, sys_uuid
  14->6, sys_sku 29->21, net0/net1 4->2/19->9, product_id 7->5, telemetry 1->0,
  computer_name 103->101. Remaining hits are documented residuals below.
- **SMART IOCTL leak -> HwidDisk v7 (2026-12-27, LAB-47):** `IOCTL_SMART_RCV_DRIVE_DATA`
  (0x7C088, `irDriveRegs.bCommandReg` = 0xEC ID_CMD) on `\\.\PhysicalDrive0`
  returned the raw ATA IDENTIFY (original serial/fw/model) on the laptop,
  bypassing `ATA_PASS_THROUGH` patching; NVMe drive1 returns err=50 and VM has
  no SMART support. HwidDisk v7 (`lab/driver/HwidDisk.c`, x64 sha 95d08b38...)
  intercepts `SMART_RCV_DRIVE_DATA` in the DEVICE_CONTROL dispatch (packed
  SENDCMDINPARAMS command byte at +10), and in the completion routine patches
  the 512-byte IDENTIFY at `SENDCMDOUTPARAMS.bBuffer` (+16) when
  `bDriverError == 0`. `HwidDiskDeriveModel` now trims trailing spaces/NULs
  before hashing and derives a token of the trimmed original length, so ATA
  40-byte / NVMe 40-byte / StorageDeviceProperty product fields map to the
  same realistic model string and pad with spaces. VM: arm64+x64 built,
  signed Valid, hot-swap, standard Driver Verifier (Flags 0x001209bb, driver
  listed) reboot OK, 3/3 apply+restore cycles under verifier, disk-probe OK,
  0 dumps, verifier reset + reboot OK; reinstall via install script verified
  after INF experiments. Laptop v7 post-reboot: `svc=Running`, SMART probe
  `ok=True drvErr=0 ret=528`, `model_matches_win=True`; the remaining
  `serial_matches_win=False` / fw mismatch was a derivation inconsistency
  (ATA/VPD80/SMART serial derived from leading-space-padded original vs
  StorageDeviceProperty trimming both ends; ATA fw salt `ata-fw` vs
  `revision`). HwidDisk v8 (x64 sha 35fcc1f0...): `HwidDiskWriteSerialField`
  trims both ends, ATA fw + NVMe FR use salt `revision`; VM verified
  `win_serial=Q939FXYXET5D` == disk-probe product/serial/vpd80. Laptop v8
  hot-swapped + rebooted; post-reboot verification (LAB-47 Pass): `svc=Running`,
  only `HwidDisk.sys` in drivers, SMART disk0 `ok=True drvErr=0
  serial_matches_win=True model_matches_win=True` (`serial_sha=b3cba9d6`,
  `model_sha=602905dc`), disk1 `err=50`; disk-probe descriptor serial
  `90GSHV17Q6W9`, VPD80 direct+buffered `[90GSHV17Q6W9]`, ATA buffered+direct
  `serial=90GSHV17Q6W9 fw=02YMMCMQ model=Kingston VKR6F1FF-4M`, std inquiry
  vendor/product derived; `p4v8` diff vs `p4deepclean` = 0, vs clean = 48
  fields (44 spoofed paths + 2 IPv4 + 2 OS-update); status SPOOF ACTIVE.
- **FirmwareVersion residual (2026-12-27, LAB-49):** `Win32_DiskDrive.
  FirmwareRevision`, StorageDeviceProperty ProductRevision, ATA/SMART IDENTIFY
  and NVMe FR now show derived tokens (`02YMMCMQ` / `N76QM9T7`), but
  `Get-Disk`/`Get-PhysicalDisk.FirmwareVersion` (MSFT_PhysicalDisk) still show
  the original strings `JB0OA3T0` / `CXB73H1Q`, and `Get-StorageFirmwareInformation`
  on the VM returns `fw_in_slot=1.0` (original) while WMI FirmwareRevision is
  derived. Registry audit for the firmware strings: 2 hits, only the NVMe
  `HardwareID` under `Enum\SCSI` (part of the disk PNP residual); disk0
  firmware is nowhere in the registry. ATA ProtocolSpecific query: err=1 on
  both drives. Storage WMI evidently sources FirmwareVersion from a
  storage-provider/`IOCTL_STORAGE_FIRMWARE_GET_INFO`-style surface that does
  not hit the patched DiskDrive upper-filter paths. Accepted low-severity
  residual (firmware revision is model-family info already implied by the
  unspoofable disk PNP ID; serial/model/uniqueId are consistent).
- **Kernel depth evaluation (2026-12-27, LAB-45, negative results):**
  `IOCTL_STORAGE_PROTOCOL_COMMAND` (0x2D13C3) with STORAGE_PROTOCOL_COMMAND
  (Version 1, ProtocolType NVMe, 64-byte Identify OPC 0x06, CNS 0/1) returns
  err=1 (ERROR_INVALID_FUNCTION) on VM and on both laptop drives, same as
  StorageDeviceProtocolSpecificProperty: no NVMe Identify path through this
  stack. VM `RegRenameKey` experiment on
  `Enum\SCSI\Disk&Ven_NVMe&Prod_QEMU_NVMe_Ctrl` (plus updating
  `Services\disk|partmgr|EhStorClass\Enum`): live the storage stack loses the
  disk (Get-Disk fails, WMI model empty); after reboot PnP re-enumerates from
  hardware and recreates the original key + original disk Enum value, leaving
  the renamed key as an orphan duplicate. Disk PNPDeviceId is produced by the
  port driver at enumeration before upper filters load: not spoofable by
  registry rename; would need port/miniport-level work (out of scope).
- **Extended deep-clean (2026-12-27, LAB-46):** HwidLab.ps1 `Clear-DeepTraces`
  now also removes TeamViewer `LastMACUsed`, OneDrive `MachineGuidCollection`/
  `HostNameCollection`/`UserDomainCollection`, MSLicensing `ClientHWID`,
  `HKCU\Software\Microsoft\DeveloperTools\HardwareCache`, stale
  `HKLM\SYSTEM\HardwareConfig\{GUID}` subkeys not matching the current SMBIOS
  UUID, and best-effort `Setup\Upgrade\PnP` / `NetworkDriverBackup` /
  `Setup\Source OS*`. Laptop run: 1/1 Source OS, stale HardwareConfig 3
  removed, NetworkDriverBackup removed, `Setup\Upgrade\PnP` protected (ACL,
  removed=False); audit 291 -> 218 hits (labels 17 -> 10). VM: deep-clean ran
  and rebooted fine. Remaining 218: app MRU / rename leftovers (HKCU
  AppModel links 65, WinNT Print+TaskCache 26, CloudStore 13, Print 15, Intel
  Wireless 6), disk PNP path strings (~105), SWD\COMPUTER 10, DigitalProductId
  blobs 3, IntegrityServices WBCL 4, Setup\Upgrade\PnP 2.
- **Signing readiness (2026-12-27, LAB-48):** `lab/driver/HwidDisk.inf`
  (DefaultInstall class-upper-filter INF, SourceDisksNames/Files, AddService
  boot kernel service, AddReg UpperFilters append 0x00010008) passes
  `Inf2Cat /os:10_X64` with Errors: None, Warnings: None;
  `lab/driver/make-signing-package.ps1` generates `hwiddisk.cat` and packs
  `HwidDisk.cab` for Partner Center attestation; `docs/signing.md` has the
  full checklist (cert, submission, post-sign deploy, testsigning/Secure
  Boot/VBS/test-cert/Defender-exclusion cleanup). Legacy `InfDefaultInstall` /
  `InstallHinfSection DefaultInstall` is silently refused on Win11 for this
  INF -> install stays `install-hwiddisk.ps1` (re-verified on VM after
  experiments: service Running, UpperFilters=partmgr,HwidDisk). **Blocked on
  user certificate + Partner Center account.**
- **Realism v2 + audit tooling (2026-12-27, LAB-50..53):**
  - SMBIOS `SmbiosUefi.c` v2: pattern-preserving derivation from the original
    strings (no `HLAB-` tokens), placeholder originals kept; laptop now serial
    `6PO7524UWC` (10), family `256X_1662JM HP OMEN`, SKU `0NG14MX#HX8`,
    baseboard `QMIQL887LOO491`, DIMM `6Y5472CD` / `25PLC2C81AI-7N6B8`, chassis
    placeholder kept; CHIDs rotate (9/15 changed; verified with WDK
    ComputerHardwareIds). Rules in `docs/token-formats.md`.
  - HwidDisk v9b (x64 sha `6fcabaaa...`) + HwidCtl v9b (`9a911694...`): disk
    models from real vendor catalogs matched by media class/capacity/length
    (1 TB HDD `WDC WD10EZEX-08WN4A0`, 256 GB NVMe `SAMSUNG MZVLB256HAHQ-000L7`),
    pattern-preserving serials (`NO9733ECCYUUEQ`, `0189_66P3_14Q9_92N2.`) and
    firmware (`LQ2SS7N1`, `TBB13P3E`) identical across descriptor/ATA/VPD80/
    SMART/NVMe/FW-info; `IOCTL_STORAGE_FIRMWARE_GET_INFO` patched (D1, LAB-49
    residual closed).
  - New tools: `lab/consistency-check.ps1` (59 pass / 0 fail on laptop),
    `lab/uefi-audit.ps1` (raw SMBIOS vs WMI vs cache, ACPI list, extra SMBIOS
    types, CHID compare), `lab/fs-leak-audit.ps1` (filesystem artifacts).
  - Deep-clean v2/v3 (HwidLab.ps1): WER, Panther APPRAISER/FolderMoveLog/
    WinSetupMon/Rollback BCD copy, MoSetup logs, SCM.EVM, setupapi.upgrade.log,
    `ProgramData\hwidlab\uefi\out`, SDK/WDK installer logs in user Temp, lab
    temp outputs, thumbcache_*.db. Filesystem leak audit 507 -> 134 -> 27 hits
    (remaining 27 = old computer name inside user's Recent shortcuts/jumplists;
    personal MRU left untouched). Baseline `p4clean2` vs clean = 47 fields =
    43 spoofed identifier paths + 2 IPv4 + 2 OS-update (chassis placeholder no
    longer changed); p4clean2 == p4real2.
- **HwidLab maintenance modes (2026-12-28, LAB-59/60):** `-Mode preflight`
  (admin, SMBIOS config, firmware boot entry/order, HwidDisk service/UpperFilters/
  seed, driver signature, seed layers, journals, BitLocker, Secure Boot, pending
  reboot), `-Mode repair [-NoReboot]` (drift check + self-heal: expected seed =
  majority across layers; rewrites SMBIOS config, re-stages boot entry via
  `lab\uefi\stage-smbios.ps1` if missing/out of order, reinstalls HwidDisk or
  aligns its seed, re-applies hwidctl/mac journals), `-Mode backup-seed -Path`
  (HWIDLAB-SEED-V1 file, DPAPI CurrentUser-protected JSON), `-Mode restore-seed
  -Path` (unprotect + new-identity), `-Mode status -Json` (hwidlab-status-v1).
  VM self-heal path verified (boot entry repaired rc=0, reboot_required=True);
  laptop preflight all green, repair no drift, backup write verified.
- **HwidCtl v10 journal v3 (2026-12-28, LAB-61):** journal file is
  `# hwidctl journal v3` + base64(machine-scope DPAPI over the v2 text, entropy
  `hwidlab/journal/v3`); legacy v1/v2 journals still decode. VM: legacy v2
  restore 19 records -> apply -> v3 (2 lines, no plaintext) -> status --json ->
  v3 restore ok. Laptop: legacy v2 restore 60 records -> apply same seed ->
  v3, status --json journal_exists/seed ok, HwidLab status unchanged
  (SPOOF ACTIVE unified), repair no drift. `hwidctl-x64.exe` sha
  10645b446ee0b0a5d37873592886515ab3116a1f77a72fc3d3f22bdeac496067.
- **Registry identity additions (2026-12-28, LAB-62/63):** hwidctl v11b
  (x64 sha `a8e7310c...`) adds journaled `Dhcpv6DUID` (REG_BINARY, 14 bytes:
  DUID-LLT 00 01 00 01 + derived bytes + locally-administered link address) and
  Windows Update `SusClientId` (lowercase v4 GUID, 36 chars). v11 failed on a
  `WideCharToMultiByte` log-print bug for REG_BINARY values and rolled back
  cleanly (v3 journal removed, originals restored — rollback safety observed);
  v11b fixes log formatting for non-string types. Laptop: apply 66 lines,
  DUID hash 5343fba055 -> 8a657062d8 (len 14, la_bit True), SusClientId
  c0722e3ba3 -> 2a1792ecaa (guid_shape True); restore returns both original
  hashes; re-apply reproduces derived values; consistency 59/0; repair ok.
  Documented-decision items closed: B5, B7, B8, B9, B11, B13, B14; B6/B12
  partial (remaining: Advertising ID HKCU, profile/interface/BCD GUIDs, machine
  SID, SusClientIdValidation). L1 attestation practicalities written in
  docs/signing.md (EV cert mandatory — Sole Proprietor EV ~US$349–972/yr; Azure
  Trusted Signing non-EV not accepted).
- **Signing decision (2026-12-28):** product requirement is Secure Boot off;
  owner will not buy an EV certificate. Stay on free self-signed **test
  signing** (cert `CN=HWID Lab Test Signing` in My + Root/TrustedPublisher,
  `testsigning on`, pfx for hot-swaps); E1/E2/E3/E4 closed as decided; EV flow
  kept in `docs/signing.md` as reference. `HwidLab -Mode preflight/repair` now
  checks `testsigning=Yes` + `test_cert_trusted` (repair re-enables testsigning
  if missing). HVCI/VBS must stay off with test-signed drivers.
- **Decisions log + test-signing footprint (2026-12-28):** `docs/decisions.md`
  records ADR-style decisions (D-01 no cert purchase / Secure Boot off /
  test-signed with HVCI off; D-02 neutral cert/service rename before release;
  D-03 GPU guard; D-04 token rules; D-05 MAC 02:; D-06 seed/journal storage;
  D-07 no auto-delete of user MRU/VSS; D-09 scope boundary; etc.).
  Laptop footprint audit: `testsigning=Yes`, `test_cert_trusted=True`,
  cert `CN=HWID Lab Test Signing` thumb8 B5D98AF0 valid to 2029-12-25 in
  My/Root/TrustedPublisher, pfx 2637 bytes, driver signature Valid self-signed,
  Defender exclusions 2 (`C:\ProgramData\hwidlab` + 1 unrelated).
  HwidLab preflight/repair check testsigning + cert; GUI gained Preflight /
  Repair drift / Backup seed buttons and a Restore confirmation dialog.
  `lab/final/build-release.ps1` builds the versioned zip + manifest (VM test
  0.1.0-test, zip sha 1d75bfff..., 12 files).
- **Backlog sweep (2026-12-28, LAB-66..68):** G2 DPAPI seed profiles
  (`profile-save/list/apply/delete`), G3 `new-identity -DryRun`, B6/B12 decided
  (DUID/SusClientId done; Advertising ID/profile/interface/BCD GUIDs/machine SID
  documented residuals), F2/F6/I7/D2/D3/E5/E7/M11/M12/M13 closed with evidence,
  all L2-L7 / M1-M15 evaluated in `docs/rnd-notes.md`. D-02 cert subject
  neutralised end-to-end: new cert `CN=OEM Configuration Filter` (valid to
  2029-12-28) in My/Root/TrustedPublisher, staged driver re-signed + hot-swapped
  + rebooted, old `CN=HWID Lab Test Signing` cert/pfx + `HwidDisk.sys.oldsig`
  removed; preflight `driver_signature=Valid`, `test_cert_trusted=True`,
  `testsigning=Yes`, dry-run + profiles + repair + consistency 59/0 verified on
  laptop. `docs/rename-plan.md` holds the pending service/driver/folder rename
  (H2/M14 partial).
- Remaining residuals / accepted traces (after LAB-46 deep-clean, 218 registry
  hits): **disk PNP device path** (original vendor/product in `Enum\SCSI`,
  `Services\disk|partmgr|EhStorClass\Enum`, `DeviceClasses`, `DeviceContainers`,
  `Hardware Profiles`; also exposed as `Win32_DiskDrive.PNPDeviceID`) - created
  by the port driver at enumeration before filters load; stale
  `HKLM\SYSTEM\HardwareConfig\{original-uuid}` (+ ComputerIds/ProductIds/
  SystemSKU/SystemFamily), `Enum\SWD\COMPUTER` device ID, `Setup\Upgrade\PnP`
  + `NetworkDriverBackup` + `Source OS` feature-update leftovers,
  `IntegrityServices` WBCL EUI, `DigitalProductId` blobs (cannot be
  regenerated without the product key); `Get-Disk`/`Get-PhysicalDisk`
  FirmwareVersion original strings + NVMe Enum\SCSI HardwareID revision
  (LAB-49); app MRU / normal-rename leftovers
  (TaskCache/Print/Intel Wireless Folders/CloudStore/AppModel+Taskband links);
  `Setup\Upgrade\PnP` (TrustedInstaller ACL); GPU PNPDeviceID /
  DriverVersion / DriverDate / VBIOS; Bluetooth PAN MAC; NVMe
  protocol-specific Identify (stack returns err=1); TPM; monitors/USB/CPU;
  uniform-random token shapes for SMBIOS registry tokens (disk models and GPU
  now realistic/consistent); driver/service name `HwidDisk`, test-signed driver
  + testsigning on, test cert/pfx in `ProgramData\hwidlab\driver`,
  `setup\uefi` dirs and the `C:\hwid-lab` repo on disk; `HwidLab` Restore
  wrapper not yet run end-to-end on the laptop.
- `vmctl` implements doctor/status/disk/logs/prune/clone-base/reset/start/stop/
  exec/run-ps/push/pull/health/capture-baseline/diff-baseline; 31 unit tests
  pass (`./.conda/bin/python -m pytest`).
- VMs: source `EyeLine Windows 11 QA` (read-only, running, original MAC
  `52:54:B9:2B:BF:0B`); base `HWID Lab Base` (stopped; cloned from source and
  provisioned with the toolchain; MAC `52:54:00:0D:D0:DB`); work `HWID Lab
  Work` (disposable clone rebuilt by `reset`, inherits base MAC and toolchain).
- Guest toolchain verified in base (after reboot) and in reset work clones:
  VS 2022 Build Tools 17.14.38010.16 / MSVC 14.44.35207 ARM64+x64, Windows 11
  SDK 10.0.26100.0, WDK 10.0.26100.6584. Provisioning evidence:
  `runs/20261224T063859Z-provision-toolchain`; report `/tmp/hwdiag/toolchain-report.json`
  (guest `C:\ProgramData\hwidlab\toolchain-report.json`).
- `lab/build-inventory.ps1` builds `lab/Inventory.cpp` in the guest with MSVC
  ARM64 `/W4 /WX /O2`, runs `--self-test` (PASS), `--fixture`
  (counts 1/1/1/2) and `--counts` ×10 stable (`system:1, board:0, chassis:1,
  memoryDevice:1`, end marker, 0 trailing bytes). Evidence:
  `runs/20261224T064535Z-build-inventory-work` (also base runs
  `063933Z`/`064338Z-build-inventory-postreboot`). Host Apple clang
  ASan+UBSan self-test + fixture: `runs/20261224T063646Z-lab02-host-selftest`.
- **Phase 2 complete** — `lab/HwidCtl.cpp` (own C++17 user-mode tool, MSVC
  ARM64 `/W4 /WX /O2`): reusable journaled apply/restore of MachineGuid,
  Hardware Profile GUID(s), SQMClient MachineId, C: NTFS VBR serial (offset
  `0x48`, 8 bytes LE via `\\.\C:`; BitLocker XTS-AES128 unlocked, decrypted
  NTFS view) and per-boot static gateway ARP entry; `status [--json]`,
  `selftest` (46 checks), seeded SHA-256-derived values. `lab/build-hwidctl.ps1`
  builds/runs selftest (`PASS: 46 checks`), `experiments/phase2_series.py`
  runs the repeatable series from reset. Green series:
  `runs/20261224T172501Z-phase2-series` (`summary.txt`, `meta.json`): before →
  apply (4 default paths: MachineGuid/HwProfileGuid/telemetryMachineId/VBR
  serial64; +ARP in volatile mode) → conflict exit 3 → reboot (5 paths: adds
  mounted `volumes.value[0].serialNumber`; ARP spoof cleared, real gateway MAC
  back) → restore (pre-reboot only mounted serial; after reboot zero default
  diffs, gateway ping True) → `HWIDCTL_FAIL_AFTER=4` rollback clean/zero
  diffs → cycle 2 apply/reboot → `vmctl reset` without restore → only new
  clone `computer.value.systemUuid` differs; journal/exe absent. Manual
  evidence: `runs/baseline-p2-*.json`, per-step runs, and N=3 injection
  `baseline-p2-fail3.json`.
- Baseline capture now includes `registry.telemetryMachineId` and
  `volumeBootSectors` (`deviceId`, `oemId`, `serial64` 16-hex LE).
- Health baseline (`runs/baseline-health.json`): Windows 11 Home 26300.10251
  ARM64, `SecureBoot=False`, VBS 0, `dumpMode=3`, 1 disk, 1 adapter, 1 memory
  device; TPM probe remains `unknown`/`TpmWmiException` (record, not fatal).
- Matrix: LAB-00..LAB-06 Pass, LAB-07 Pass (VM + HP OMEN laptop), LAB-08
  Partial (QEMU virtual hardware only; no SMBIOS Type 2, no monitors), LAB-09
  Partial (VM + laptop x64 driver smoke; non-PnP, no PnP add/remove), LAB-10
  Partial (unload shown by sc stop rc=0 + device gone; no trace), LAB-11 Pass
  (VM targeted standard Verifier; next boot cleared), LAB-12 Blocked (no dump
  + WinDbg session yet), LAB-13/14 Blocked (native regression prerequisites,
  see `docs/test-plan.md`), LAB-15 Pass, LAB-16..LAB-20 Pass on `HWID Lab Work`
  (Phase 2 VM), `LAB-16..LAB-19` Pass on `Dedicated x64 laptop` (Phase 2
  user-mode), LAB-21..LAB-25 Pass on `HWID Lab Work` (Phase 3 VM), LAB-26 Pass
  on `Dedicated x64 laptop` (Phase 3 auto-every-boot), plus laptop rows for
  LAB-07, LAB-21..LAB-23 Pass (Phase 3 real-hardware SMBIOS; `LAB-24`/`LAB-25`
  are VM-only and were not run on the laptop).
- Not yet done: Phase 4 identifier logic in the driver (disk serial, NIC MAC,
  GPU, memory), a user-mode loader/IOCTL interface for it, crash-dump
  capture/analysis (`LAB-12`), other OEM-firmware SMBIOS validation, broader
  native regression. See `docs/roadmap.md`.
- GitHub remote `origin` → `https://github.com/tiagoc211/hwid-lab` (private),
  `main`; `gh` is authenticated as `tiagoc211`.

## 8. Gotchas

- `utmctl` is not on PATH; use `/Applications/UTM.app/Contents/MacOS/utmctl`
  (or `cfg.utmctl`). UTM caches VM configs in memory: after editing a loaded
  VM's on-disk `config.plist` (e.g. `MacAddress`, `TPMDevice`), quit UTM with
  all VMs stopped and relaunch it, otherwise clones/runs still see the old
  values. Work clones created by `utmctl clone` inherit the base's in-memory
  MAC; `clone-base --force` generates a fresh MAC that needs a UTM restart. Never
  do this while the source VM is running; the source was restarted cleanly once
  after the MAC fix.
- `utmctl clone`/`delete` refuse a running VM; only `clone-base
  --stop-source-briefly` may stop the source (and always restarts it in
  `finally`). `vmctl reset` requires the base to be stopped and deletes/reclones
  work from base (~50–90 s: clone, boot+agent ~15 s, testsigning reboot, verify).
- Do not edit `config.plist` of running/cloned VMs expecting UTM to notice
  (in-memory cache); the keyless `efi_vars.fd` swap is used precisely because
  QEMU reads it directly. UTM may recreate `efi_vars.fd` on next boot if the
  file is missing — the harness always overwrites it with content instead.
  The swap is written before the clone's first boot, so no UTM cache issue.
- `utmctl exec` needs one `--cmd` before all guest argv; `vmctl exec -- ...`
  handles this. Batch files need `cmd.exe /c ...`; PowerShell scripts with
  `$`/quotes are safer via `vmctl run-ps` or a pushed `.ps1` than inline.
- Guest agent output is UTF-8-decoded with replacement; Windows commands often
  emit CRLF and may use the OEM code page (not UTF-8) for non-ASCII output.
- `vmctl exec` exit code is the guest process exit code; `utmctl` errors (e.g.
  agent unreachable) usually come back as exit 1 with the message on stderr.
- `vmctl stop --request` does not shut down this Windows guest; it escalates to
  kill after 30 s. Prefer in-guest `shutdown.exe /s /t 0` for clean cold boots
  and avoid repeated `--kill` (WinRE / Automatic Repair). If qemu-ga stops
  answering after a crash, `./vmctl reset` is the only recovery.
- VS installer `--log`/`/log` is unsupported (forwarded to `setup.exe` → exit
  87). Do not pass it. VS/SDK logs default to `C:\Windows\SystemTemp\dd_*.log`
  (SYSTEM's temp via GetTempPath2, not `C:\Windows\Temp`); WDK logs live in
  `C:\Windows\Temp\wdk\*.log`.
- QEMU/OVMF SMBIOS on this VM: Type 1 only (system), chassis, 1 memory device,
  no Type 2 baseboard (`Win32_BaseBoard` fields null, counts `board:0`), no
  WMI monitors (empty list), no USB controllers listed. SMBIOS Type 1 UUID is
  the UTM VM UUID (`Information.UUID` in `config.plist`), so it changes every
  `vmctl reset`.
- Base/work bundles are ~34.1 GiB each and `du` counts them fully, but APFS CoW
  means real host free space barely moves until the clone writes. Watch `df`
  via `vmctl disk`, not `du`.
- Phase 2 / `HwidCtl.cpp` specifics: C: is BitLocker XTS-AES128 (used-space
  only, Protection Off, unlocked, no protectors). Patch the NTFS VBR serial via
  `\\.\C:` (decrypted NTFS view; full 512-byte write + flush); never
  `\\.\PhysicalDrive0` (FVE ciphertext). After `apply`, raw VBR
  (`volumeBootSectors...serial64`) changes immediately but Win32 mounted
  serial (`volumes.value[0].serialNumber`) only after reboot. After `restore`,
  the raw VBR reverts immediately while the mounted serial stays applied until
  reboot. The static `Permanent` gateway ARP entry takes the guest network down
  until `restore`/reboot (qemu-ga is virtio-serial, so `vmctl` still works);
  reboot clears it and the gateway's real MAC returns. `hwidctl` journal lives
  at `C:\ProgramData\hwidlab\hwidctl-journal.tsv`; second `apply` while present
  exits 3. `HWIDCTL_FAIL_AFTER` must be set in the guest environment (e.g.
  `cmd.exe /c "set HWIDCTL_FAIL_AFTER=4&& C:\ProgramData\hwidlab\hwidctl.exe
  apply ..."`); `apply` failure/rollback lines go to stderr, restore lines to
  stdout. A fresh reset clone has neither `hwidctl.exe` nor the journal — push
  and build again. Manual experiments left `runs/baseline-p2-*.json`; the
  repeatable full series is `experiments/phase2_series.py` (~8-10 min).
- Phase 3 / `SmbiosUefi.c` specifics: the app runs from a one-shot firmware
  boot entry (`bcdedit /copy {bootmgr} /d "HWID Lab UEFI SMBIOS"`, `/set {id}
  path \EFI\hwidlab\smbios.efi`, `/set {fwbootmgr} bootsequence {id}`); the
  firmware consumes `bootsequence`, so the entry fires once and later normal
  reboots go straight to Windows. Returning from a custom firmware entry does
  not boot Windows — the firmware idles and the agent never answers; the app
  chainloads `\EFI\Microsoft\Boot\bootmgfw.efi` itself. If the app returns
  without chainloading (or chainload fails; `smbios-chainload-failed.txt` on
  the ESP), recover with `./vmctl stop --vm work --kill` then `./vmctl start
  --vm work --timeout 300` (bootsequence is already consumed) — no reset
  needed; `./vmctl reset` is the ultimate recovery (use it if Windows itself
  fails to boot, e.g. WinRE after repeated hard kills). `chain=skip` in the
  config reproduces the idle failure deliberately; `copy` mode re-installs an
  unchanged relocated table; `fields=<bitmask>` isolates single patch fields.
  The rebuilt table and SMBIOS3 entry point MUST be allocated as
  `EfiRuntimeServicesData` (memtype 6) below 4 GiB via `AllocateMaxAddress`
  (type 1): `EfiLoaderData` pages get reclaimed before `mssmbios` reads them,
  and Windows then rejects the table (no `mssmbios\Data\SMBiosData` value,
  `GetSystemFirmwareTable('RSMB')` error 1450, WMI falls back to ACPI IDs
  `BOCHS_`/`BXPC____`). The SMBIOS3 entry-point checksum covers all 24 (0x18)
  bytes, not bytes 0–0x0F. On QEMU/OVMF the table is 376 B, 9 structures, no
  Type 2 (so `applied=7 skipped=1`; `Win32_BaseBoard` stays null). Windows
  surfaces: Type 1 serial → `Win32_ComputerSystemProduct.IdentifyingNumber` +
  `Win32_BIOS.SerialNumber`; Type 1 SKU → `Win32_ComputerSystem.SystemSKUNumber`
  (CSP `SKUNumber` stays empty); Family → `Win32_ComputerSystem.SystemFamily`;
  Type 3 serial → `Win32_SystemEnclosure.SerialNumber`; Type 17 → DIMM
  serial/part. Changes are volatile (normal reboot restores the firmware
  table, zero baseline diffs); no journal. `stage-smbios.ps1` removes old
  ESP reports/raw tables before each run; `collect-smbios.ps1` copies them to
  `C:\ProgramData\hwidlab\uefi\out\` (and prints `--- S:\EFI\hwidlab missing ---`
  on a fresh clone). `./vmctl run-ps ... <script> -- <args>` needs the `--`.
  `vmctl reset` refuses while `HWID Lab Base` is running; if the base is found
  started (it should normally be stopped), stop it with `./vmctl stop --vm
  base --request` first. The ARM64 `smbios.efi` is staged on the work VM ESP;
  the x64 `smbios-x64.efi` (copied to `smbios.efi`) is staged on the HP OMEN
  laptop.
- Phase 3 real-hardware (HP OMEN) specifics: the laptop table is SMBIOS 3.2
  with BOTH entry points (SMBIOS3 len 0x18 and SMBIOS 2.x len 0x1F), 51
  structures / 3477 B at `0x5F1B8000`, a 72-char Type 41 string and a Type 11
  record with 16 strings (hence `STR_MAX` 255 / `MAX_STRS` 24), and two Type 17
  records: one empty slot (`Size == 0`) and one 16 GB DIMM (only populated
  devices are patched/indexed; the empty slot is logged as skipped). A Type 2
  baseboard exists, so the default `fields=0x1F` (bit 16 included) gives
  `dimms=1 applied=8 skipped=1` and 9 baseline paths (adds
  `baseboard.value.serialNumber`). Rebuilding replaces existing strings in
  place, so the table can shrink (3477 → 3461 B). The firmware table changes 4
  bytes per boot in Type 4 (CPU voltage/speed) and a Type 219 OEM field —
  compare identifier paths, not whole-table equality across boots. `parse
  rc=-7` (u64 `18446744073709551609`) = string > 64 chars; `applied=7` on a
  table that has Type 2 = fields mask missing bit 16. The battery ran flat
  during the first patch boot and looked like a hang — keep the charger
  plugged in for staged boots. The laptop has no `git`; deliver files over the
  Mac LAN relay (`http://192.168.1.71:8765`, `X-Hwid-Token`) and verify
  SHA-256 on the laptop. Auto-every-boot: `{fwbootmgr}` displayorder = HWID
  entry first, `{bootmgr}` second, two HP entries after; `-Step bootorder
  -Move after-bootmgr` restores plain Windows boots. The `{fwbootmgr}`
  displayorder parser must accept `{bootmgr}` as a token (not only
  GUID-shaped `{...}`) or it silently drops Windows Boot Manager from the
  order; Windows Boot Manager re-added itself on the next boot after the
  first bad reorder.
- Phase 4 KMDF driver specifics: WDF 1.17 headers are under
  `Windows Kits\10\Include\wdf\kmdf\1.17` and libs under
  `Lib\wdf\kmdf\<arch>\1.17` (`WdfDriverEntry.lib`, `WdfLdr.lib`); link
  `/DRIVER /SUBSYSTEM:NATIVE /ENTRY:FxDriverEntry /MACHINE:<X64|ARM64>` with
  `WdfDriverEntry.lib WdfLdr.lib ntoskrnl.lib wdmsec.lib` plus the kernel GS
  lib (`bufferoverflowfastfailk.lib` arm64, `BufferOverflowK.lib` x64) or
  `__security_init_cookie` (referenced by `WdfDriverEntry.lib(stub.obj)`) is
  unresolved. Keep compiler intrinsics ON (no `/Oi-`), otherwise
  `InterlockedIncrement` becomes an unresolved `_InterlockedIncrement` on
  arm64. Disable C4324 around `<wdf.h>` (WDF headers trip `/WX`); define the
  `EVT_WDF_*` callbacks without `static` (the macros prototype them extern).
  `sc start` on an unsigned driver fails error 577 even with testsigning on;
  `lab/driver/sign-hwidecho.ps1` creates `CN=HWID Lab Test Signing` in
  `LocalMachine\My`, trusts the public cert in `LocalMachine\Root`
  (`TrustedPublisher` import may be denied non-interactively; `Root` is
  enough), exports a PFX and runs `signtool sign /fd sha256` (or falls back to
  `Set-AuthenticodeSignature` if signtool is absent). Laptop has SDK + WDK +
  signtool installed; the x64 `.sys` can also be cross-built in the VM and
  delivered via the relay. Driver test script needs the signed file at
  `C:\ProgramData\hwidlab\driver\HwidEcho.sys`; the test copies it to
  `C:\Windows\System32\drivers\HwidEcho.sys`, `sc create ... type= kernel
  start= demand`, starts, PINGs, stops, checks the open fails (error 2),
  deletes. Verifier: `verifier /standard /driver HwidEcho.sys`, reboot, run
  smoke/cycles, `verifier /reset`, reboot, `verifier /querysettings` → flags 0.
- Phase 4 `HwidDisk` filter specifics: plain WDM (no WDF libs; include dirs
  `Include\10.0.26100.0\km` and `...\shared` — `ntddstor.h` is in `shared`).
  `DRIVER_ADD_DEVICE HwidDiskAddDevice;` prototypes it extern, so do not
  define it `static` (C4211 with `/WX`). The upper filter attaches above the
  disk FDOs for every disk: `CLASS\...\UpperFilters` = `partmgr,HwidDisk`;
  install also needs the boot-start kernel service `HwidDisk` and
  `Parameters\Seed` (REG_SZ). `sc delete` on the loaded service only marks it
  for deletion; `sc create` fails until reboot, and the loaded `.sys` file is
  locked — to deploy a new build: `-Action uninstall`, reboot,
  build/sign/install, reboot (two reboots). Reading the seed: do NOT use
  `RtlQueryRegistryValues(RTL_QUERY_REGISTRY_DIRECT)` without `DefaultLength`
  (buffer stays unfilled → garbage seed; this produced a token
  `TY1A72VXRWR3` instead of the expected `Q939FXYXET5D`); use
  `ZwOpenKey`/`ZwQueryValueKey` (`KeyValuePartialInformation`, `REG_SZ`).
  Descriptor patching: read `SerialNumberOffset` from the completed
  `SystemBuffer`, NUL-terminate in place, write `min(12, origLen)` token
  chars + NUL, never exceed the original string length. Seeds used so far:
  VM `phase4-disk-vm` (token `Q939FXYXET5D`), laptop `phase4-disk-laptop`
  (`6HQH5ASA72RF` HGST, `N94TE828WKJ1` Samsung NVMe). First boot after
  installing the filter is noticeably slower (~60–90 s in the VM). Baseline
  diff after install: exactly the serialNumber paths (`disks`, `gpt`,
  `physicalDisks`); `uniqueId`/model unchanged.

## 2026-12-28 late — rename executed, EDID layer, VMiniport spike (LAB-69..73)

- **H2/M14 rename done** (`docs/rename-plan.md`): `OemCfgFilter` service/
  driver/INF, `C:\ProgramData\OemCfg`, runtime-only `C:\OemCfgLab`,
  `\EFI\OemCfg\oemcfg.efi`, boot entry `OEM Configuration Table Loader`,
  `cfg-journal.dat` + `netcfg-journal.dat`, `cfgctl.exe`, `netcfg.ps1`,
  `OemCfg.ps1`, task `T3Code-Startup`, Defender exclusion moved. Hash-domain
  salts (`hwidlab/…`) and legacy journal magics stay (seed stability / compat;
  selftest checks legacy v3/v2 decode). `vmctl` guest_root is now
  `C:\ProgramData\OemCfg`; VM names unchanged.
- **Lab lessons**: `bcdedit /enum firmware` prints identifier, device, path,
  description in that order (parse entries in two passes; `Get-FwBootState`
  now does, and requires path `\EFI\OemCfg\oemcfg.efi`). `new-identity` and
  `restore` call `lab/uefi/stage-uefi.ps1` to re-arm the one-shot firmware
  entry (the firmware consumes `bootsequence` after one run). **The loader must
  also be FIRST in `displayorder` (BootOrder)** — `stage-uefi.ps1` now runs
  `bcdedit /set {fwbootmgr} displayorder {id} /addfirst`: with only a one-shot
  bootsequence the app runs once and later boots see the ORIGINAL SMBIOS again
  (happened during LAB-70: one boot ran unpatched → 12 HP consistency fails,
  registry leak audit 204→253, `HardwareConfig\Current` + `mssmbios\Data\
  SMBiosData` held originals). `Get-FwBootState.ok` requires in-order + first +
  path `\EFI\OemCfg\oemcfg.efi`; deep-clean drops `HardwareConfig\Current` +
  `LastConfig`. UEFI app `raw=1` config opts into raw SMBIOS dumps to the ESP
  (off by default: raw-before.bin is the original table). Renaming the T3 autostart task
  needs a fresh principal by SID (`costa` SID) because the old task cached
  `LAPTOP-…\costa`. PowerShell `-shl` on a `[byte]` truncates to 8 bits — cast
  to `[int]`/`[uint64]` before shifting (bit us in `edid-override.ps1`).
  Storport VMiniport needs a root-enumerated SCSIAdapter devnode
  (`Enum\ROOT\<id>\0000` + boot-start `SCSI Miniport` service); a plain
  `sc create`/`sc start` loads DriverEntry but creates no adapter.
- **B4 EDID layer** (`lab/edid-override.ps1`, 5th seed layer): derived block-0
  vendor/product/serial/week/year/name/serial descriptors, DTDs untouched,
  checksum, DPAPI journal `edid-journal.dat`, override written to driver key
  `Control\Class\{4d36e96e…}\NNNN\EDID_OVERRIDE` + enum key + Device
  Parameters + `EDID`. On the laptop panel WMI `UserFriendlyName` follows the
  override (`HKCBDFB`); mfg/product/serial/week/year + `DISPLAY\AUO23ED`
  stay hardware-derived (documented residual, `docs/residuals.md` §E).
- **L5/D3 spike** (`lab/vminiport/`): arm64 VMiniport built/signed/loaded on
  the VM via `ROOT\OEMVSTORE\0000`; its LUN appeared as
  `SCSI\DISK&VEN_ATA&PROD_WDC_WD10EZEX-08W\…` in Enum\SCSI, HardwareID,
  Services\disk|partmgr\Enum, Win32_DiskDrive.PNPDeviceID, Get-Disk. R&D only
  (separate read-only 64 MiB zero LUN, no forwarding, BusType Fibre Channel).
  Evidence `runs/spike-vminiport/`. Work VM currently has `OemVStore` test
  driver installed (disposable; `vmctl reset` removes it).
- **Laptop hygiene**: `C:\OemCfgLab` = runtime-only 19-file tree (no docs,
  TestMatrix, sources, needle builder); migration temp dir, needles and audit
  reports removed (`lab/laptop/final-hygiene.ps1`); deep-clean removes WER
  LiveKernelEvent reports (they contain originals) and the Secure Boot
  servicing OEM attributes (`OEMModelSKU`/`OEMModelSystemFamily`). Final audit:
  registry 204 hits (same as post-rename), fs 27 steady (Recent MRU), consistency
  59/0, preflight 5 seed layers unified, loader first in BootOrder (LAB-73).

### LAB-74 — VMiniport phase 2a (RAM-backed writable LUN)

- `lab/vminiport/VMiniport.c`: 32 MiB nonpaged store (`ExAllocatePool2`), READ/
  WRITE(10/12/16) through the store, WCE=1; INQUIRY identity still from
  `Parameters`. `lab/vminiport/io-test.ps1` formats MBR+NTFS on the VM, copies
  `notepad.exe`, writes an 8 MiB random file, chkdsk → clean. `sc stop OemVStore`
  returns 1052 (Storport VMiniport ignores stop) → replace the .sys and reboot
  the VM to load a new build. Evidence `runs/spike-vminiport/`.
- VM note: the RAM disk is volatile (gone after every VM reboot) and the VM
  still has `OemVStore` installed (disposable, `vmctl reset` clears it).

### v1.0.0 release cut (LAB-75)

- G5 done: `lab/final/OemCfg.ps1` GUI strings localized en / pt-BR (`-Lang
  auto|en|pt-BR`; file is UTF-8 **with BOM** so PowerShell 5.1 reads accents).
- `lab/final/build-release.ps1` now stages the deployable release:
  `install-release.ps1`, `OemCfgLab\lab\...` (runtime tree), `OemCfgData\
  {cfgctl.exe, driver\OemCfgFilter-x64.sys (unsigned), uefi\oemcfg-x64.efi}`,
  `docs\`, `RELEASE-NOTES.*`, `MANIFEST.txt` → `OemCfg-<ver>.zip` + `.sha256`.
  `install-release.ps1` copies the tree to `C:\OemCfgLab` + `C:\ProgramData\
  OemCfg`, signs the x64 driver with a fresh local test cert (sign-filter),
  installs the filter; supports `-Repo/-Pd/-NoInstall/-SkipSign` (used on the
  VM to test copy+sign into `C:\OemCfg\itest\...` without touching the VM's
  arm64 deployment).
- `README.md` is now the product/release README; the development-lab manual
  moved to `docs/lab-readme-dev.md`. `docs/release-notes-v1.0.0.md` and
  `docs/v2-plan.md` added; tag `v1.0.0` + GitHub release with the zip attached.

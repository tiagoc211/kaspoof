# Kernel runtime patch/hook component (prototype)

Status: **prototype + host-validated planner/decoder/journal vectors**.
Windows x64 WDK build, reproducibility and real-hardware validation for this
layer are **pending** (not run in the isolated host worktree). The component is
linked into the existing `OemCfgFilter.sys` image and therefore uses the
existing manual two-phase BYOVD path: Apply -> reboot -> manual `load-driver`.
No auto-load task is added and `unload-driver` still leaves the live disk
filter attached until reboot.

## Why a kernel runtime component

The disk filter already handles storage IOCTLs, and `CfgCtl` handles
registry/cache copies. Those layers cannot reach values that are produced or
cached inside kernel drivers or by direct hardware instructions. This
prototype adds a small, reusable kernel-side engine for two safe primitives:

1. **Journaled kernel data patches** (writable kernel data only) with an
   expected-byte guard, original snapshot, idempotent apply and confirmed exact
   restore.
2. **Inline detours on non-PatchGuard-protected driver functions** using an x64
   instruction decoder, a relocated trampoline and exact-byte restore.

It is deliberately not a generic user-mode arbitrary kernel-write service and
has no network/license/C2 code. It never disables Defender real-time/IOAV/
behavior/tamper protection and never patches `ci.dll!g_CiOptions` or DSE state
(DSE stays ON).

## Files and integration

| File | Role |
| --- | --- |
| `lab/driver/OemCfgRuntime.h` | ABI/types/status codes; runtime stats struct; pure helper + kernel API declarations. |
| `lab/driver/OemCfgRuntime.c` | x64 decoder/relocation planner, trampoline builder, journaled data-patch engine, MDL/IPI code writer, PE export resolver, kernel WMI query wrapper (`IoWMIOpenBlock`/`IoWMIQueryAllData`), SharedUserData ProcessorFeatures helper, hook-install-by-export helper, init self-test, restore-all. |
| `lab/driver/OemCfgFilter.c` | Calls `OemCfgRuntimeInit()` and the seed-derived SharedUserData ProcessorFeatures helper in `DriverEntry`, appends 16 `runtime_*` counters to `OEMCFG_STATS`, serves `OEMCFG_IOCTL_RUNTIME_RESTORE` (`0x00222004`) on the existing seed-derived control device, calls `OemCfgRuntimeShutdown()` from `DriverUnload`. |
| `lab/driver/byovd/OemCfgLoader.cpp` | Same appended stats struct/output (`stats` prints `runtime_*`); `unload`/`remove` sends the restore-all IOCTL before cleaning seed/service state (the disk filter itself is still not detached live); unloaded-driver trace scrub clears both KLDR `FullDllName`/`BaseDllName` and zeroes the name buffers so `MiRememberUnloadedDriver` skips appending an `MmUnloadedDrivers` entry. |
| `lab/driver/build-filter.ps1` | Compiles and links `OemCfgRuntime.c` into `OemCfgFilter.sys` (no new service, no new binary). |
| `lab/final/build-release.ps1` | Requires and hashes the runtime sources; release notes record the layer. |
| `lab/consistency-check.ps1` | Read-only `INFO runtime_hook.*` from `OemCfgLoader stats` counts only; PASS/FAIL `runtime.selftest_ok` only when loaded with magic/arch x64. |
| `tests/test_kernel_runtime_vectors.c` | Host decoder/hook-plan/data-patch journal vectors (normal + ASAN/UBSAN). |
| `tests/test_kernel_runtime_hooks.py` | Runs the host vectors plus source/doc/build/loader/stats/consistency contract checks. |

The runtime source has no CRT/kernel dependency beyond `ntoskrnl` exports already
resolved by the existing manual mapper (`KeIpiGenericCall`,
`KeQueryActiveProcessorCountEx`, `IoAllocateMdl`, `MmBuildMdlForNonPagedPool`,
`MmMapLockedPagesSpecifyCache`, `MmUnmapLockedPages`, `IoFreeMdl`,
`ExAllocatePool2`, `ExFreePoolWithTag`, `ZwQuerySystemInformation`, `IoWMIOpenBlock`, `IoWMIQueryAllData`, `ObDereferenceObject`, etc.).
Adding a future hook does not add a service, driver file, scheduled task or
network surface.

## Mechanism and safety invariants

All runtime mutations are deliberately **restore-safe**: apply paths journal originals and guard current bytes, restore paths verify our applied bytes before reverting, and the loader restores runtime state live without detaching the disk filter.

### Inline hook planner/prototype

* Decodes common legacy/0F x64 instructions and rejects VEX/EVEX, invalid
  encodings, truncated instructions and any control-flow instruction inside
  the stolen prologue (`call`, `jmp`, `ret`, `jcc`, `loop`, indirect call/jmp,
  `int3`, etc.) instead of splitting instructions.
* Chooses a 5-byte `E9 rel32` patch when the detour is within +/-2 GiB;
  otherwise requires >=14 stolen bytes and emits `FF 25 00000000 <u64 detour>`
  (absolute indirect jump, no register clobber). Unused stolen bytes are NOP
  filled.
* Copies stolen instructions into a trampoline inside the mapped image's
  executable pool and appends `FF 25 00000000 <u64 target+stolen>` to resume.
  RIP-relative operands are relocated only when the new 32-bit displacement
  fits; otherwise the plan fails closed.
* Install/remove reads the target prologue, records the exact original bytes
  and applied bytes, writes via a writable MDL alias while all processors are
  synchronized in a `KeIpiGenericCall` barrier, and verifies the current bytes
  equal the applied bytes before restoring the exact original. If another
  component changed the target, restore returns `GUARD` and leaves the journal
  intact rather than clobbering it.
* `OemCfgRuntimeHookInstall/Remove` is source-level API, not a user-mode
  arbitrary hook registration IOCTL; a future domain layer compiles fixed
  targets into the mapped image.

### Journaled data patches

* Up to 16 slots, 1..64 bytes each, kernel-range checked, writable data only
  (code patches go through the inline hook path).
* `OEMCFG_RUNTIME_PATCH_REQUIRE_EXPECTED` compares current bytes with the
  expected original before applying; mismatch increments `guard_rejects` and
  changes nothing.
* Apply snapshots exact original bytes, is idempotent when the same target
  already contains the same replacement, and rejects a conflicting active
  patch. Restore only writes when the target still equals our replacement; if
  it still equals the original it marks the slot inactive (`ALREADY`); any
  third state is a guard conflict and the journal stays active.
* `OemCfgRuntimeRestoreAll` restores hooks and patches in reverse slot order and
  is exposed through the existing control device for live cleanup without
  detaching the disk filter.

### Init self-test

On x64 `DriverEntry` calls a private self-test before the control device is
created: installs a detour on a private test function, checks the detour return
value and the trampoline's original return value, removes the hook, verifies
the original value/bytes, then applies/guards/restores a private 8-byte data
buffer (including wrong-expected rejection and idempotent apply), plus resolves
`ntoskrnl.exe!KeGetCurrentIrql` through the PE export resolver (`runtime_resolver_ok`).
Selftest transactions are reset from the user hook/patch counters; results are
exposed as `runtime_selftest*`. On non-x64 builds the engine reports
`runtime_arch_supported=0` (ARM64 package has no BYOVD loader anyway) while the
pure data-patch selftest still runs.

### Explicit limits

* Max 8 hooks / 16 data patches; prologue decode/steal cap 32 bytes; trampoline
  cap 96 bytes.
* No PatchGuard-protected targets: no SSDT/syscall table, IDT/GDT/MSR, `ntoskrnl`
  core text, `ci.dll`, or kernel structures watched by PatchGuard.
* No page-fault-tolerant arbitrary pointer scanning; target/code must be
  nonpaged kernel memory. Instruction cache coherency relies on x64 coherent
  I-cache plus MDL noncached alias and barrier.
* `KeIpiGenericCall` barrier assumes normal PASSIVE_LEVEL setup; do not call at
  raised IRQL. Processor groups above the legacy single-group IPI path are a
  documented prototype limitation.
* Hooking third-party drivers can still be detected by kernel memory integrity
  scanners/EDR/anti-cheat; this is not a stealth/evasion component.

### SharedUserData ProcessorFeatures helper (EAC kernel hash surface)

EAC's kernel component reads and hashes `KUSER_SHARED_DATA.ProcessorFeatures`
at offset `0x274` (64 BOOLEAN bytes; kernel alias `0xFFFFF78000000274`).
`OemCfgRuntimeDeriveProcessorFeatures` validates all 64 input bytes are 0/1,
preserves the defined `PF_*` indices `0..45` byte-for-byte (so
`IsProcessorFeaturePresent` answers and common AVX/SSE feature dispatch do not
change), and derives only the currently unused trailing 18 bytes `46..63` from
a domain-separated seed hash in boolean shape (`0/1`), guaranteeing at least
one byte differs. On x64 `OemCfgFilter` calls
`OemCfgRuntimeApplySharedUserDataFeatures(g_Seed, len)` after runtime init
when the seed is valid; it is a journaled data patch with expected guard and
exact restore via `OemCfgRuntimeRestoreAll`/unload/`OEMCFG_IOCTL_RUNTIME_RESTORE`.
`OemCfgRuntimeRestoreSharedUserDataFeatures` is also exposed for a future
policy toggle. Caveats: Windows versions that later define indices above 45
would need the protected-prefix constant bumped; direct `cpuid` is unchanged;
an EAC check validating trailing bytes as zero could still notice the derived
tail (build/real-hardware validation pending).

### Kernel WMI helper (`IoWMIOpenBlock`/`IoWMIQueryAllData`)

`OemCfgRuntimeWmiQueryAll(class_guid, out_buffer, in_size, out_size)` wraps
`IoWMIOpenBlock(..., WMIGUID_QUERY, ...)`, `IoWMIQueryAllData`, and
`ObDereferenceObject`. It returns the required size (`ERR_BOUNDS`) when the
buffer is too small or succeeds with data (caller buffer must be nonpaged pool
for a successful query). This is a **query helper** for fixed diagnostics or
transform prep; it does **not** intercept EAC's separate kernel WMI queries.
Intercepting `IoWMIOpenBlock`/`IoWMIQueryAllData` callers would require an
inline hook in PatchGuard-protected `ntoskrnl` text, or an upper filter on WMI
provider/NSI/TCP/NetIo device stacks — unknown filters on TCP/Nsi/NetIo are
flagged by EAC. No such interception is installed by this layer; complete
kernel-WMI answer control needs a hypervisor/EPT hook or a signed provider/filter.

### Hook-install-by-export helper

`OemCfgRuntimeHookInstallExport(module_leaf, export_name, detour, &trampoline)`
combines the PE export resolver with the guarded inline hook installer for
fixed non-PatchGuard driver targets (for example a future `ndis.sys` query
path or vendor graphics/SMBus driver export). It is source-level API only; no
user-mode hook registration IOCTL exists. Always prefer a data patch or a
reply filter for IOCTL-shaped surfaces when possible.

### EAC driver-load trace / list-consistency accounting

The existing loader already cleans `PiDDBCacheTable`, `ci.dll`
`g_KernelHashBucketList`, `WdFilter` `RuntimeDriversList`, and suppresses the
`MmUnloadedDrivers` record by zeroing the vulnerable driver's
`KLDR_DATA_TABLE_ENTRY.BaseDllName.Length` before unload. This layer extends
`CleanUnloadedDriverTrace` to also clear `FullDllName` (`+0x48`) and
`BaseDllName` (`+0x58`) lengths/max lengths and zero both pool name buffers
while the vulnerable driver is loaded. Because `MiRememberUnloadedDriver`
only appends when `SourceDriverName->Length != 0`, clearing `BaseDllName` before
`NtUnloadDriver` keeps `MmUnloadedDrivers` and the `MmLastUnloadedDriver`
counter/list consistent without touching the undocumented counter directly
(which would require build-specific symbol/pattern resolution and risks
breaking list consistency). The filter image itself is manually mapped with
no service/file/`PsLoadedModuleList` entry and a randomized pool tag with the
PE header zeroed; however a nonpaged executable pool allocation is still
discoverable by kernel memory/pool scanners (pool tag scanning, executable
pool audits), and loading the signed vulnerable helper (`NtLoadDriver`)
emits ETW/CI telemetry before cleanup. Erasing ETW/CI/event-log telemetry or
hiding executable pool would be detection-hostile anti-forensics and is
intentionally not implemented; true invisibility needs a hypervisor or a
legitimate signed driver.

## EAC direct-registry reads (accounted for, layer boundaries)

EAC's kernel component can call registry APIs directly (kernel
`ZwOpenKey`/`ZwQueryValueKey` callers; user-mode hooks do not see these), so
the **actual registry values** must be scrubbed journaledly by the user-mode
`CfgCtl` layer rather than intercepted here. Hooking `ntoskrnl` registry APIs
is PatchGuard-sensitive and would still miss other direct reads; a registry
filter/minifilter needs a signed driver. Current status of the paths listed
in the 2026 EAC reversing notes (hash/count-only audit output; no raw IDs):

| EAC direct registry read | Current layer status |
| --- | --- |
| `HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation` (`SystemManufacturer`, `SystemProductName`, `BIOSReleaseDate`, `BIOSVendor`, `ComputerHardwareIds` etc.) | Covered by `CfgCtl` SMBIOS/cache field derivation and consistency checks; actual values journaled/restored. |
| `HKLM\HARDWARE\DESCRIPTION\System\BIOS` (`BIOSVendor`, `BIOSReleaseDate`, `SystemManufacturer`, `SystemProductName`, `BaseBoard*`, serial/UUID) | Covered by `CfgCtl` BIOS cache sync + UEFI SMBIOS loader; journaled/restored. |
| `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` (`ProcessorNameString`, Identifier, vendor) | Cosmetic name/ucode caches covered by `CfgCtl`; `ProcessorId`/CPUID hardware residual (see matrix). |
| `HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-...}` / network `{4d36e972-...}` / disk `{4d36e967-...}` | Safe value surfaces (GPU/display PCI copies, NIC/disk display/HardwareID/NetworkAddress copies) covered by `CfgCtl`/`netcfg`; active PnP key path/instance IDs remain residual. |
| `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate` (`SusClientId`, `SusClientIdValidation`) | Covered by `CfgCtl` journaled derive/delete (`SusClientIdValidation` removed so reissued); other WU policy values untouched. |
| `HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port 0\Scsi Bus 0\Target Id 0\Logical Unit Id 0` (`Identifier`, `SerialNumber`) | **Not covered by current V5.0.1 CfgCtl layer** — registry-copy gap for the follow-up disk/registry workstream; kernel runtime helper cannot safely hook kernel registry APIs. Needs journaled `CfgCtl` scrub/restore (or bus/boot-level work). |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows Activation Technologies\AdminObject\Store\MachineId` | **Not covered by current V5.0.1 CfgCtl layer** — activation-store direct-registry gap; should be journaled/restored by the activation/registry workstream (value may be volatile/multi-string; preserve length/format). |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (`InstallDate`, `ProductId`, `DriverDesc`) | ProductId/InstallDate and related activation caches covered by `CfgCtl`; `DriverDesc` display strings covered for GPU/display class values. |

These two uncovered registry paths are documented as concrete residuals/next
workstream items rather than falsely claimed as patched by this kernel engine.

## Reuse pattern for a fixed domain hook

Future workstreams compile a fixed target into the mapped image; no user-mode
hook registration API is exposed:

```c
/* In OemCfgRuntime.c caller (kernel, PASSIVE_LEVEL, fixed source target). */
void *target = OemCfgRuntimeResolveExport("ndis.sys", "FixedQueryExport");
void *trampoline = NULL;
if (target != NULL &&
    OemCfgRuntimeHookInstall(target, (void *)MyDetour, &trampoline) == OEMCFG_RUNTIME_OK) {
    /* MyDetour forwards to the original via trampoline when needed and returns
     * the derived identity on the intercepted query path. */
}
/* Remove/restore checks current code bytes against our applied bytes; guard
 * conflict leaves the journal intact instead of clobbering another hook. */
/* OemCfgRuntimeDataPatchApply/DataPatchRestore are the equivalent for a small
 * writable cached identity field with an expected-byte guard. */
```

Prefer data patches for writable caches and a device-stack reply filter for
IOCTL-shaped surfaces (like the existing disk filter) over inline code hooks
where possible; use the inline engine only for non-PatchGuard `*.sys` query
paths that have no device reply surface, and keep all target offsets/patterns
inside the source build rather than accepting arbitrary user-mode addresses.

## Feasibility matrix (DSE ON, BYOVD manual map, no hypervisor, no auto-load)

Legend: **Prototype-ready** = generic engine can do it at source level with a
fixed target/decoder; **Needs per-surface work** = engine is the right primitive
but target resolution/ABI/decoder is not implemented here; **Impossible without
hypervisor/signed driver/firmware** = cannot be made complete by this component.

| Surface | Where the value comes from | Kernel runtime route | Verdict | Exact reason / minimum requirement |
| --- | --- | --- | --- | --- |
| Direct CPUID leaves (`cpuid` in game/anti-cheat/user code) | Hardware CPU executes the unprivileged `cpuid` instruction in ring 3 | None: a kernel driver cannot trap or patch every user-mode `cpuid`; only VMX/SVM CPUID exiting or SMM/firmware can | **Impossible without hypervisor/firmware** | `cpuid` does not fault or call the kernel. Requires a true hypervisor (VMX root/SVM host, EPT/CPUID exit) or firmware/SMM/microcode change; kernel text hooks/data patches cannot see it. |
| `KUSER_SHARED_DATA.ProcessorFeatures[64]` at `SharedUserData+0x274` (EAC kernel hashes 0x40 bytes) | Kernel writes fixed `KUSER_SHARED_DATA` mapping (`0xFFFFF78000000274` on x64); user/kernel `IsProcessorFeaturePresent` reads via `ntdll`/user mapping | Journaled data patch helper derives trailing bytes 46..63 from seed, preserves known PF indices 0..45 and 0/1 shape; auto-applied at filter init when seed valid, exact restore | **Implemented helper; partial/spoof-hash only** | Changes EAC's 64-byte hash consistently per seed without changing defined PF answers; does not change direct `cpuid` and could be detected if an EAC build expects trailing bytes zero or checks CPUID coherence. Complete CPUID/feature coherence needs hypervisor. |
| `Win32_Processor.ProcessorId`, vendor/family/model/stepping, cores/clock/cache, microcode | Mixed: direct CPUID in provider/user path + kernel cached processor data | Data-patch/hook cached `ntoskrnl`/registry processor copies via engine | **Needs per-surface work; direct CPUID residual** | Cached WMI/registry views may be changed only with build-specific target offsets and may be re-read from CPUID; direct CPUID remains original. |
| CPUID-derived SMBIOS Type 4 Processor ID/family | Firmware SMBIOS Type 4 strings/bytes | Existing UEFI SMBIOS loader covers manufacturer/version strings; Type 4 CPUID bytes/family enum intentionally preserved | **Firmware/boot layer** | UEFI app can rewrite SMBIOS table strings, but CPUID/family enum are hardware identity fields and should stay hardware-backed; direct CPUID still original. |
| NDIS miniport `PermanentAddress` / `MSFT_NetAdapter` WMI permanent MAC | NDIS caches `NdisMSetMiniportAttributes` permanent/current address in miniport/IF blocks at init; WMI provider reads cached block | Inline-hook NDIS WMI/query function or data-patch cached miniport block (engine can target it) | **Needs per-surface work; engine-ready** | Prior LWF OID hook proved `OID_802_3_PERMANENT_ADDRESS` is not queried live. Generic engine can hook a non-PatchGuard `ndis.sys` query path once its export/signature and structure layout are identified per Windows build; blind offsets risk bugcheck. Current layer installs no NDIS hook. |
| `MIB_IF_ROW2.PermanentPhysicalAddress` via `GetIfTable2` | `\Device\Nsi` / NSI query returns NDIS-backed interface rows | Unknown upper device filter on NSI is **flagged by EAC**; route would be fixed NSI/NDIS query hook or hypervisor | **Needs per-surface work; filter route discouraged** | EAC flags unknown device filters on TCP/Nsi/NetIo, so this component deliberately adds none. A fixed non-PatchGuard query hook or hypervisor EPT hook could patch rows; not implemented here. Registry/NDI/current MAC copies are already covered by `netcfg`. |
| NDIS OID `OID_802_3_CURRENT_ADDRESS`/vendor stats | Miniport/NDIS OID path | LWF OID interception | **Partially reachable; known ineffective for cached WMI** | Existing experiment showed cached `PermanentAddress` does not issue a live OID; driver may ignore registry `NetworkAddress` (Wi-Fi needs LAA). |
| Generic WMI kernel providers (storage/BIOS/network/processor) | Some classes come from kernel provider callbacks/data; many are user-mode WMI provider DLLs/COM | Inline-hook fixed kernel provider function or data-patch provider cache | **Needs per-surface work; user-mode providers outside kernel** | Kernel engine cannot intercept WMI COM calls handled entirely in user-mode provider DLLs. Kernel-provider classes require per-class target resolution/build offsets; not a generic WMI hook. |
| Kernel WMI queries (`IoWMIOpenBlock`/`IoWMIQueryAllData`) by anti-cheat drivers | Kernel WMI data blocks registered by WMI provider drivers; EAC can call these exports directly from kernel | Helper `OemCfgRuntimeWmiQueryAll` wraps open/query/close for fixed diagnostics; intercepting other callers requires ntoskrnl WMI text hook (PatchGuard-sensitive) or provider/NSI/TCP/NetIo filter (unknown filters flagged) | **Query helper implemented; interception needs hypervisor/signed provider** | Dynamic WMI blocks are generated per query; no generic data patch. `ntoskrnl` text hook risks PatchGuard; unknown TCP/Nsi/NetIo device filters are flagged by EAC. Complete answer control needs EPT/hypervisor hook or signed WMI provider/filter. |
| Direct registry reads from EAC kernel driver (`SystemInformation`, `BIOS`, `DeviceMap\Scsi`, `Control\Class`, `WindowsUpdate`, `WAT AdminObject Store`) | Registry hives shared kernel data; kernel driver calls `ZwOpenKey`/`ZwQueryValueKey` directly, bypassing user-mode API hooks | User-mode `CfgCtl` journaled registry scrub is the correct layer for covered values; kernel registry API hook is PatchGuard-sensitive and no-op for other direct readers | **Covered values must be scrubbed in registry; two gaps residual** | `SystemInformation`, `BIOS`, safe `Control\Class` values, `WindowsUpdate\SusClientId` are covered; `DeviceMap\Scsi` `Identifier`/`SerialNumber` and WAT `AdminObject\Store\MachineId` are **not yet covered** by V5.0.1 and need `CfgCtl` journal entries (see direct-registry table). Kernel helper does not intercept registry reads. |
| Driver-load traces: ETW/CI/PiDDBCacheTable/`MmUnloadedDrivers`/`MmLastUnloadedDriver`/pool tag scanning/list consistency | Kernel loader/CI/ETW/loader list state on signed vulnerable-driver `NtLoadDriver` + manual map | Existing loader cleans PiDDBCache/CI hash/WdFilter; new code clears KLDR FullDllName+BaseDllName and zeroes buffers so `MiRememberUnloadedDriver` skips; random pool tag + PE header wipe; no `PsLoadedModuleList` entry for mapped filter | **Partially mitigated; ETW/pool scan residual** | `MmLastUnloadedDriver`/list consistency preserved by skipping append (no count edit); ETW/CI telemetry for the signed helper load, executable nonpaged pool allocation, and memory signatures remain detectable to EAC; no ETW/CI/tamper/event-log erasure (detection-hostile, excluded). True invisibility needs hypervisor/signed legit driver. |
| Unknown device filters on TCP/Nsi/NetIo | Filter attachment visible in device stack / driver object list | Do not attach unknown device filters to TCP/Nsi/NetIo; use data patch or fixed non-PG hook only where suitable | **Flagged by EAC; not used** | EAC flags unknown filters on TCP/Nsi/NetIo; this component adds no such filter. `MIB_IF_ROW2` NSI reply filtering is therefore not implemented (needs fixed hook/hypervisor). Existing disk/spaceport filter is the pre-existing architecture and unchanged. |
| DXGI / D3DKMT adapter info (VendorId/DeviceId/Description/UUID) | `dxgi.dll` -> win32k GDI syscall / `dxgkrnl.sys` -> KMD (`KMTQAITYPE_*`) | Hook win32k/dxgkrnl query path or filter graphics driver escape/IOCTL | **Needs per-surface work; incomplete** | Win32k/session and dxgkrnl internals are Windows-version specific; user-mode DXGI/vendor DLLs can read other paths; `KMTQAITYPE_*` data is decoded in kernel and graphics kernel driver may be involved. Kernel hook is possible on a fixed build but not a stable generic coverage; complete coverage needs vendor graphics driver/hypervisor or user-mode hook. |
| NVAPI / NVML / NV-SMI GPU UUID/board serial/VBIOS live queries | Vendor user-mode DLLs (`nvapi64.dll`, `nvml.dll`, NV-SMI) calling vendor kernel driver (`nvlddmkm`/RM) or DXGI escape | Filter `\Device\NvRm`/graphics escape or hook vendor kernel function with engine | **Needs vendor-specific work; hardware/vendor-driver residual** | RM command ABI, handles and response buffers are undocumented/vendor-specific; board serial/UUID/VBIOS may be read from GPU/VBIOS strap or RM internal state. Complete control requires signed vendor driver/firmware or hypervisor; prototype intentionally does not hook vendor graphics drivers. |
| Direct PCI config space (GPU/NIC/controller VEN/DEV/subsys) | PCIe config cycles via kernel bus driver/ACPI `_ADR`/port I/O | Hook PCI config accessor/bus driver or filter device properties | **Needs per-surface work / hypervisor for raw access** | Raw PCI config reads by other drivers or firmware are hardware-backed; PnP IDs are generated at bus enumeration before runtime load. Complete requires bus filter/signed driver or hypervisor. |
| SMBus/I2C SPD EEPROM reads (`0x50`-`0x57`) | Tools issue SMBus/I2C transactions via chipset/SMBus kernel driver, MMIO or port I/O | Filter controller device IRPs and rewrite SPD replies; data-patch vendor driver cache | **Needs chipset-specific work; raw I/O needs hypervisor** | No universal Windows SMBus user API; tools use vendor-specific drivers/port I/O. A kernel filter can catch a driver's IRP path per chipset, but direct PIO/MMIO access bypasses it and needs hypervisor I/O interception/firmware SPD write (unsafe). Direct SPD writes are not attempted. |
| ACPI tables (`MSDM`, `SLIC`, DSDT/SSDT, FADT/XSDT/OEM IDs) via `GetSystemFirmwareTable` | Kernel firmware-table cache copied from firmware/ACPI tables | Data-patch cached table bytes if located, or UEFI pre-boot loader | **Kernel cache possible per build; full replacement needs UEFI/hypervisor** | `NtQuerySystemInformation(SystemFirmwareTableInformation)` has no stable public hook target; cached tables are build-specific/possibly multiple copies. MSDM/SLIC are licensing/boot-functional data and must not be blindly rewritten. Full RSDP/XSDT/DSDT replacement belongs in UEFI/firmware or hypervisor. Existing UEFI loader covers SMBIOS only. |
| Raw SMBIOS (`GetSystemFirmwareTable('RSMB')`) | Kernel SMBIOS cache / firmware table | Existing UEFI loader + V5 `mssmbios\Data\SMBiosData` cache; kernel table cache patch not implemented | **Firmware/boot covered; runtime raw cache residual** | Pre-boot unsigned UEFI app rewrites SMBIOS at boot; after boot `mssmbios` cache is patched in registry. Kernel raw table cache copy is build-specific and not touched by this prototype. |
| Bluetooth radio `BD_ADDR` | Controller firmware/radio HCI address cached by Bluetooth driver | Filter BthPort/BthEnum query/IOCTL or data-patch cached address | **Needs per-surface work; hardware/firmware-backed** | Radio address can come from controller HCI command/firmware; filter only catches a specific driver path, not direct controller access. Complete requires firmware/hypervisor USB/Bluetooth virtualization. Registry PAN copies already scrubbed by `netcfg`. |
| TPM EK/AIK/TPM2 quote/PCR measurement | TPM hardware device and `tpm.sys`/TBS; keys/PCRs in TPM NV | Hook `tpm.sys`/TBS responses or emulate TPM | **Impossible safely without vTPM/hypervisor/firmware** | Direct TPM command challenges and measured boot are hardware-rooted. User-mode registry cache scrub is already covered; kernel hooking TPM commands is fragile/boot-security hostile. Reliable mitigation is TPM disabled in firmware. |
| Disk/network/GPU PnP instance IDs / `PNPDeviceID` / Enum key paths | Kernel PnP manager/bus drivers generate instance IDs at enumeration | Data-patch/hook PnP device properties or bus filters | **Needs bus filter/signed driver; not minimal** | IDs are kernel-enumerated before runtime load and bind driver stacks/device interfaces; rewriting them live breaks PnP/binding. Complete requires bus filter/firmware or hypervisor. |
| Process/thread/kernel object concealment, callbacks, syscall hooking | Kernel core / PatchGuard-protected tables | None in this component | **Out of scope / PatchGuard-protected** | Patching SSDT/IDT/ntoskrnl core text or MSRs triggers PatchGuard (unless hypervisor/EPT or boot-time PG disable, not done). |
| Defender RTP/tamper, license/C2/anti-cheat bypass | N/A | None | **Deliberately excluded** | Not implemented by design: no `Set-MpPreference`/tamper changes, no network/license server, no anti-VM/anti-analysis/VMProtect evasion. |

## What is now implemented vs still residual

Implemented in this layer:

* The reusable kernel engine above (data patch journal, x64 detour
  planner/install/remove with exact restore, PE export resolver,
  hook-install-by-export helper, write-safe MDL alias + IPI barrier, init
  self-test).
* Seed-derived SharedUserData `ProcessorFeatures` trailing-byte derivation
  (journaled, guard-checked, exact restore; defined PF indices 0..45 preserved)
  and the kernel WMI query helper (`IoWMIOpenBlock`/`IoWMIQueryAllData`).
* Loader trace hardening: FullDllName + BaseDllName clear and buffer scrub so
  the vulnerable driver is not appended to `MmUnloadedDrivers`, preserving
  `MmLastUnloadedDriver` list consistency.
* Wire-up into the existing BYOVD-mapped filter with no new service/file/task,
  no auto-load, stats appended after the existing loader struct prefix, and a
  live restore-all IOCTL called by loader `unload`/`remove`.
* Host tests (decoder, rel32/abs14 plans, trampoline relocation, NOP padding,
  guard/range/control-flow rejections, data apply/restore/idempotence/conflict)
  and source/build/docs/consistency contract tests.

Not implemented (honest residuals, reserved for domain workstreams or true
hypervisor/signed-driver/firmware work):

* No per-domain kernel hooks are installed by default beyond the private
  self-test and the SharedUserData ProcessorFeatures data patch. NDIS
  miniport/WMI, kernel IoWMI interception, NSI, DXGI/dxgkrnl, NVAPI/NVML/NV-SMI,
  SMBus/SPD, ACPI raw tables, Bluetooth HCI and PnP instance paths remain
  original/hardware-backed unless a separate domain layer adds a fixed target
  resolver and payload decoder on top of this engine (and must not add unknown
  TCP/Nsi/NetIo device filters).
* CPUID interception is impossible from kernel mode; it requires a true
  hypervisor/SMM/firmware. SharedUserData trailing-byte spoof changes the EAC
  hash only and is not CPUID virtualization.
* Direct-registry gaps `DeviceMap\Scsi` Identifier/SerialNumber and WAT
  `AdminObject\Store\MachineId` remain for the user-mode journaled registry
  layer; ETW/CI/pool-scan driver-load telemetry is not erased.
* PatchGuard-protected core targets, TPM attestation, server-side identities
  and firmware ACLs are outside this component.

## Validation state

Host-only validation on the isolated worktree: `tests/test_kernel_runtime_vectors.c`
(normal + ASAN/UBSAN), full `PYTHONPATH=src python3 -m pytest -q`, and
`git diff --check`. No Windows host, VM, relay or DESKTOP state was touched by
this change. Windows x64 WDK compile/reproducibility and hardware validation
must be run in the normal build/test cycle; until then treat the kernel
integration as a prototype pending that validation.

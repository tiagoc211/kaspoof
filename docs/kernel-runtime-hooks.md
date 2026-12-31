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
| `lab/driver/OemCfgRuntime.c` | x64 decoder/relocation planner, trampoline builder, journaled data-patch engine, MDL/IPI code writer, PE export resolver, init self-test, restore-all. |
| `lab/driver/OemCfgFilter.c` | Calls `OemCfgRuntimeInit()` in `DriverEntry`, appends 16 `runtime_*` counters to `OEMCFG_STATS`, serves `OEMCFG_IOCTL_RUNTIME_RESTORE` (`0x00222004`) on the existing seed-derived control device, calls `OemCfgRuntimeShutdown()` from `DriverUnload`. |
| `lab/driver/byovd/OemCfgLoader.cpp` | Same appended stats struct/output (`stats` prints `runtime_*`); `unload`/`remove` sends the restore-all IOCTL before cleaning seed/service state (the disk filter itself is still not detached live). |
| `lab/driver/build-filter.ps1` | Compiles and links `OemCfgRuntime.c` into `OemCfgFilter.sys` (no new service, no new binary). |
| `lab/final/build-release.ps1` | Requires and hashes the runtime sources; release notes record the layer. |
| `lab/consistency-check.ps1` | Read-only `INFO runtime_hook.*` from `OemCfgLoader stats` counts only; PASS/FAIL `runtime.selftest_ok` only when loaded with magic/arch x64. |
| `tests/test_kernel_runtime_vectors.c` | Host decoder/hook-plan/data-patch journal vectors (normal + ASAN/UBSAN). |
| `tests/test_kernel_runtime_hooks.py` | Runs the host vectors plus source/doc/build/loader/stats/consistency contract checks. |

The runtime source has no CRT/kernel dependency beyond `ntoskrnl` exports already
resolved by the existing manual mapper (`KeIpiGenericCall`,
`KeQueryActiveProcessorCountEx`, `IoAllocateMdl`, `MmBuildMdlForNonPagedPool`,
`MmMapLockedPagesSpecifyCache`, `MmUnmapLockedPages`, `IoFreeMdl`,
`ExAllocatePool2`, `ExFreePoolWithTag`, `ZwQuerySystemInformation`, etc.).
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
| `Win32_Processor.ProcessorId`, vendor/family/model/stepping, cores/clock/cache, microcode | Mixed: direct CPUID in provider/user path + kernel cached processor data | Data-patch/hook cached `ntoskrnl`/registry processor copies via engine | **Needs per-surface work; direct CPUID residual** | Cached WMI/registry views may be changed only with build-specific target offsets and may be re-read from CPUID; direct CPUID remains original. |
| CPUID-derived SMBIOS Type 4 Processor ID/family | Firmware SMBIOS Type 4 strings/bytes | Existing UEFI SMBIOS loader covers manufacturer/version strings; Type 4 CPUID bytes/family enum intentionally preserved | **Firmware/boot layer** | UEFI app can rewrite SMBIOS table strings, but CPUID/family enum are hardware identity fields and should stay hardware-backed; direct CPUID still original. |
| NDIS miniport `PermanentAddress` / `MSFT_NetAdapter` WMI permanent MAC | NDIS caches `NdisMSetMiniportAttributes` permanent/current address in miniport/IF blocks at init; WMI provider reads cached block | Inline-hook NDIS WMI/query function or data-patch cached miniport block (engine can target it) | **Needs per-surface work; engine-ready** | Prior LWF OID hook proved `OID_802_3_PERMANENT_ADDRESS` is not queried live. Generic engine can hook a non-PatchGuard `ndis.sys` query path once its export/signature and structure layout are identified per Windows build; blind offsets risk bugcheck. Current layer installs no NDIS hook. |
| `MIB_IF_ROW2.PermanentPhysicalAddress` via `GetIfTable2` | `\Device\Nsi` / NSI query returns NDIS-backed interface rows | Upper device filter on NSI IOCTL replies (like disk filter) or hook NSI/NDIS query | **Needs per-surface work** | Safe data-only reply filtering is feasible if NSI IOCTL/struct layout is decoded; version-dependent and not implemented here. Registry/NDI/current MAC copies are already covered by `netcfg`. |
| NDIS OID `OID_802_3_CURRENT_ADDRESS`/vendor stats | Miniport/NDIS OID path | LWF OID interception | **Partially reachable; known ineffective for cached WMI** | Existing experiment showed cached `PermanentAddress` does not issue a live OID; driver may ignore registry `NetworkAddress` (Wi-Fi needs LAA). |
| Generic WMI kernel providers (storage/BIOS/network/processor) | Some classes come from kernel provider callbacks/data; many are user-mode WMI provider DLLs/COM | Inline-hook fixed kernel provider function or data-patch provider cache | **Needs per-surface work; user-mode providers outside kernel** | Kernel engine cannot intercept WMI COM calls handled entirely in user-mode provider DLLs. Kernel-provider classes require per-class target resolution/build offsets; not a generic WMI hook. |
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
  planner/install/remove with exact restore, PE export resolver, write-safe MDL
  alias + IPI barrier, init self-test).
* Wire-up into the existing BYOVD-mapped filter with no new service/file/task,
  no auto-load, stats appended after the existing loader struct prefix, and a
  live restore-all IOCTL called by loader `unload`/`remove`.
* Host tests (decoder, rel32/abs14 plans, trampoline relocation, NOP padding,
  guard/range/control-flow rejections, data apply/restore/idempotence/conflict)
  and source/build/docs/consistency contract tests.

Not implemented (honest residuals, reserved for domain workstreams or true
hypervisor/signed-driver/firmware work):

* No per-domain kernel hooks are installed by default beyond the private
  self-test. NDIS miniport/WMI, NSI, DXGI/dxgkrnl, NVAPI/NVML/NV-SMI, SMBus/
  SPD, ACPI raw tables, Bluetooth HCI and PnP instance paths remain original/
  hardware-backed unless a separate domain layer adds a fixed target resolver
  and payload decoder on top of this engine.
* CPUID interception is impossible from kernel mode; it requires a true
  hypervisor/SMM/firmware.
* PatchGuard-protected core targets, TPM attestation, server-side identities
  and firmware ACLs are outside this component.

## Validation state

Host-only validation on the isolated worktree: `tests/test_kernel_runtime_vectors.c`
(normal + ASAN/UBSAN), full `PYTHONPATH=src python3 -m pytest -q`, and
`git diff --check`. No Windows host, VM, relay or DESKTOP state was touched by
this change. Windows x64 WDK compile/reproducibility and hardware validation
must be run in the normal build/test cycle; until then treat the kernel
integration as a prototype pending that validation.

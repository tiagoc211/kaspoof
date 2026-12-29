# BYOVD disk filter loader

`OemCfgLoader.exe` (V4) embeds XOR-obfuscated copies of the signed Intel
Ethernet diagnostics driver `iqvw64e.sys` and the runtime filter
`OemCfgFilter.sys` (no plain `.sys` files are installed). At load time it writes
`iqvw64e.sys` to a temporary file with a random name, registers it under a
random service name, uses its kernel read/write primitives to manually map the
filter into executable kernel pool (PE relocations/imports, `IoCreateDriver`,
seeded from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile\LastProfileUpdate`), then overwrites/deletes the
temporary driver file, removes the random service key and unloads the
vulnerable driver. While its kernel primitives are available the loader also
cleans the vulnerable driver's traces: `PiDDBCacheTable` entry, CI
`g_KernelHashBucketList` entry, `KLDR_DATA_TABLE_ENTRY.BaseDllName` length
(MmUnloadedDrivers) and WdFilter `RuntimeDriversList`/array/count. The temp
file name matches the random service name, and the file is overwritten over
its full size before deletion. After `IoCreateDriver` succeeds the mapped
image's PE header is zeroed in kernel memory; sensitive filter strings are
XOR-decoded at runtime and the control device/symlink names are derived from
the seed. The loader's own sensitive strings (vulnerable device path, registry
paths, trace-cleanup/format labels, module/export names) are also XOR-decoded
at runtime, embedded blobs use a positional rolling XOR, and the executable
pool tag is randomized per load. No `NtLoadDriver` for the filter, no service
registration for the filter, no `loader.log`, no `PsLoadedModuleList` module
entry and no `ci.dll!g_CiOptions` patch (DSE stays enabled the whole time). The
mapped image remains until reboot. The filter also patches
`IOCTL_DISK_GET_DRIVE_LAYOUT_EX` / `IOCTL_DISK_GET_PARTITION_INFO_EX` so GPT
`DiskId`, GPT/MBR partition GUIDs and the MBR disk signature are derived from
the seed (while partition type GUIDs are preserved). Raw low-offset disk reads
(IRP_MJ_READ) containing a valid primary GPT header are also patched in the
filter: GPT DiskGUID, partition GUIDs when the complete entry array is in the
same buffer, the MBR signature, and both GPT CRCs. Raw reads of the backup GPT
or partial entry-array-only reads are not fully covered.

Requirements:
- x64 Windows, administrator, Secure Boot OFF (unsigned UEFI SMBIOS loader),
  DSE ON, Memory Integrity/HVCI OFF.
- The vulnerable driver must not be blocked by the Microsoft Vulnerable Driver
  Blocklist (`HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable=0`)
  or by antivirus/EDR; add a local exclusion for the lab folder if needed.
- `iqvw64e.sys` is a third-party signed Intel binary extracted from the
  `TheCruZ/kdmapper` project resource (`intel_driver_resource.hpp`; kdmapper is
  MIT, the Intel driver redistribution terms are separate and need review).
  The IOCTL protocol/case values follow the public kdmapper implementation.
- The runtime filter is never detached live: `unload-driver`/restore only remove
  the service key and the filter stays attached until reboot (deleting live
  storage-stack filters breaks cached handles and can kill csrss/0xEF).
- `Update-StorageProviderCache -DiscoveryLevel Full` after load is required to
  refresh Get-PhysicalDisk Model/Serial/Firmware; Get-PhysicalDisk.UniqueId
  remains a residual until reboot/provider rediscovery.

The filter is two-phase: apply + reboot stages SMBIOS/user-mode layers and the
disk filter is loaded on demand after each boot (`kaspoof -Mode load-driver`).

UEFI SMBIOS loader footprint (v4.5.17): the firmware entry uses the generic
description `Windows Boot Manager`; `stage-uefi.ps1` migrates legacy
`OEM Configuration Table Loader` entries and removes leftover staging files so
only `oemcfg.efi` + `config.txt` remain on the ESP. Verbose `report.txt` and
raw dumps are opt-in diagnostics (`report=1`/`raw=1`) and stale copies are
cleaned at boot and deep-clean. The loader derives SMBIOS Type 1
serial/UUID/SKU/Family, Type 2 serial/asset, Type 3 serial/asset/OEM-defined,
and Type 17 serial/part; ACPI/AML tables (including `MSDM`/`SLIC`) are not
rewritten. Residual: the ESP path `\EFI\OemCfg\oemcfg.efi` stays visible in
firmware NVRAM/`bcdedit /enum firmware` and `config.txt` holds mode/seed —
unavoidable for an unsigned UEFI boot application.

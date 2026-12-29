# BYOVD disk filter loader

`OemCfgLoader.exe` loads the signed Intel Ethernet diagnostics driver
`iqvw64e.sys` temporarily, uses its kernel read/write primitives to clear
`ci.dll!g_CiOptions`, starts the unsigned `OemCfgFilter.sys` runtime filter,
restores `g_CiOptions`, and unloads the vulnerable driver.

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

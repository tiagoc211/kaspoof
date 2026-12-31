// CfgCtl.cpp - OemCfg Phase 2 user-mode identifier layer.
//
// Own code, built from scratch for OemCfg. Runs as SYSTEM in the disposable
// work VM and makes reversible, journaled changes to identifiers reachable
// without a kernel driver or firmware modification:
//
//   registry  HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
//             HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\*\HwProfileGuid
//             HKLM\SOFTWARE\Microsoft\SQMClient\MachineId               (telemetry id)
//             ProductId + InstallDate (Windows NT\CurrentVersion), computer
//             name (ComputerName / ActiveComputerName / Tcpip Hostname + NV
//             Hostname -> DESKTOP-XXXXXXX; full effect after reboot)
//   activation  Windows activation/licensing registry caches:
//             DigitalProductId v3 hardware-binding fields (HardwareIdStatic/
//             Dynamic, BIOS/volume/RAM/video checksum fields) + ProductId copy
//             + CRC32; DigitalProductId v2 ProductId; DigitalProductId4
//             AdvancedPid + ActivationId GUID copy + Hash256; ProductId copies
//             incl. DefaultProductKey/2, WOW6432Node and IE Registration;
//             SoftwareProtectionPlatform identifier values (HardwareHash/
//             HardwareID/ActivationID/InstallationID/ClientMachineID) only
//             behind explicit --spp-identifiers opt-in (default-safe; safe
//             scrub guard never overwrites a refreshed value); MSLicensing
//             ClientHWID native+WOW (first 4 bytes preserved); opt-in
//             --product-keys derives DPID3/DPID4 CDKeyBytes + SPP
//             BackupProductKeyDefault/BackupProductKey; opt-in --spp-tokens
//             journals exact backup/restore of tokens.dat/data.dat/cache.dat,
//             rewrites tokens.dat v3 metadata with recomputed SHA-256 hashes
//             and restarts sppsvc (data.dat encrypted/integrity-protected is
//             backup/restore only); default-on local MSA/GDID (HKCU/HKU
//             IdentityCRL LID/PUID/GDID/DeviceId/Property, NegativeCache) +
//             OneSettings/DiagTrack/telemetry caches (--skip-msa opts out).
//             All journaled and idempotently re-scrubbed from journal
//             originals. Live WMI activation state derived from the signed/
//             encrypted physical store and server-side identities cannot be
//             changed locally.
//   gpu       display-class PnP device instances (Enum\PCI\* with ClassGUID
//             {4d36e968-...}): registry PCI identity copies (Enum HardwareID/
//             CompatibleIDs and display-class MatchingDeviceId) get a
//             deterministic identity from a curated catalog of real GPU PCI
//             IDs (known vendor VEN preserved; vendor/type matched where
//             possible), and DeviceDesc/Mfg + display-class DriverDesc/
//             ProviderName/AdapterString/ChipType/VideoProcessor align to the
//             selected catalog model/vendor. Reachable GPU UUID/graphical
//             identifier caches are also derived from the seed: NVIDIA-style
//             GPU-<uuid> strings and UUID/GUID values in display Enum/class/
//             device keys (incl. UserModeDriverGUID) plus NVIDIA Global
//             ClientUUID/PersistenceIdentifier/ChipsetMatchID caches, all
//             journaled/restored and re-scrubbed after boot. Board serial and
//             DriverVersion/DriverDate metadata copies are derived too; on
//             unwritable/protected keys DriverVersion/DriverDate stay unchanged.
//             The live UUID queried from the graphics kernel driver/DXGI/vendor
//             IOCTLs is covered by the runtime OemCfgFilter hooks via
//             gpu-live-map.dat; the instance key path (kernel PNPDeviceID) and
//             Driver/Service/ClassGUID binding remain binding-safe and active
//             boot-enumerated paths stay residual until re-enumeration; opaque
//             vendor firmware identifiers stay residual.
//   diskpnp   DiskDrive-class PnP device instances (Enum\SCSI\* with ClassGUID
//             {4d36e967-...}): FriendlyName -> disk "product" field token
//             (same derivation as OemCfgFilter's StorageDeviceProperty ProductId
//             patch), so Win32_DiskDrive Model/Caption match Get-Disk Model.
//             DeviceDesc, HardwareID, CompatibleIDs, Mfg and model-bearing disk
//             class strings are derived from the same mirror model token (and
//             canonical derived revision); generic IDs such as SCSI\GenDisk are
//             preserved. The kernel-enumerated PnP instance ID / Enum\SCSI key
//             path cannot be renamed safely (breaks device binding; recreated
//             at reboot), so Win32_DiskDrive.PNPDeviceID stays residual; the
//             cached value surfaces in Services\disk|partmgr|EhStorClass|
//             volsnap|...\Enum, Enum\STORAGE\Volume(+Snapshot),
//             DeviceClasses/volume-class value copies, ContainerID values +
//             DeviceContainers keys, per-user MountPoints2 volume-GUID keys
//             and USBSTOR serial path strings are derived/journaled/restored
//             and replayed by scrub-net. MountedDevices binary volume-ID blobs
//             remain original for boot matching (DeriveMountedVolumeBlob is a
//             pure helper; rewriting requires a boot-start filter or on-disk
//             GPT/MBR rewrite).
//   storagectrl  Storage-controller PCI PnP instances (SCSIAdapter/HDC class):
//             identifier-named string values (SerialNumber/UniqueId/FRU/etc.)
//             -> format-preserving derived tokens. PCI VEN/DEV/SUBSYS hardware
//             IDs, instance paths, FriendlyName/DeviceDesc and DeviceInstance
//             stay hardware/boot-bound.
//   nicpnp    network-class PnP device instances/class keys ({4d36e972-...}):
//             class DriverDesc/ProviderName/ComponentId/MatchingDeviceId and
//             Enum DeviceDesc/FriendlyName/Mfg/HardwareID/CompatibleIDs and
//             legacy NetworkCards Description are seed-derived (also installed
//             Bluetooth PAN/virtual/WAN class keys without a hardware-ID token).
//             Key names, NetCfgInstanceId/Linkage/Service/Driver and
//             hardware-enumerated PNPDeviceID paths are preserved for driver
//             binding (residual; interface GUID rotation intentionally not
//             attempted because it breaks miniport add after reboot).
//   volume    NTFS boot-sector serial (8 bytes at offset 0x48) of every fixed
//             NTFS volume (all drive letters: C:, D:, E:, ...), patched through
//             \\.\X: at both the primary VBR (sector 0) and the backup boot
//             sector (last logical sector, located from the NTFS BPB geometry),
//             full-sector write, flushed and verified; the mounted filesystem
//             shows it after the next reboot. Both original serials are
//             journaled and restored.
//   volguid   MountedDevices (\??\Volume{GUID}) alias value names for fixed
//             volumes are moved to seed-derived GUIDs (GPT uses the same
//             disk-part derivation as the runtime filter's PartitionId; MBR
//             uses a volume-guid domain). Value data, drive-letter entries and
//             the persistent volume-ID -> mount mapping stay untouched so the
//             boot-time mount manager still matches on-disk original IDs; the
//             new alias becomes visible after reboot. Old/new value changes are
//             journaled with the existing reg record type.
//   netprof   NetworkList profiles + signatures: rename profile keys to
//             derived UUIDs, rewrite ProfileGuid references, profile names,
//             created/last-connected dates, signature gateway MAC (matching the
//             ARP spoof for the active gateway) and DNS suffix. Journaled via
//             full registry-tree snapshots (keytree records).
//   tpm       user-mode TPM attestation cache mitigation: remove cached leaf
//             EK certificates (Endorsement\EKCertStore / EKCertStoreECC
//             Certificates) and cached EKPub, plus TPM\WMI\Admin caches:
//             SRKPub/WindowsAIKPub/PlatformQuoteKeys and
//             IntermediateCACertStore\Certificates entries (values/trees
//             journaled so restore brings them back), and journal/restore
//             Windows measured-boot event-log files under
//             C:\Windows\Logs\MeasuredBoot. scrub-net re-scrubs any cache or
//             log Windows repopulates after boot (idempotent; journaled
//             originals stay intact for restore). When TPM is absent/disabled
//             in firmware the same plan/scrub is a successful no-op or cleans
//             stale caches/logs. The hardware EK/TPM2 identity, TPM NV
//             certificates, owner/auth values, Windows Hello NGC containers,
//             BitLocker keys and root/intermediate CA stores are never
//             modified; no TPM/TBS commands are issued. Opt-in UEFI `tpm=hide`
//             strips the ACPI TPM2 table/device and SMBIOS Type 43 on the
//             pre-boot copy (BitLocker-guarded, default off, restored by
//             reboot/stage probe). Never fabricates/replaces EK keys or cert
//             chains; the firmware NVRAM EK cert copy and direct TPM/TBS
//             challenges remain hardware/firmware residuals (EK/cert mismatch
//             or a fabricated chain stays detectable), and anti-cheat
//             TPM2/Secure Boot/VBS/HVCI/IOMMU requirements are not spoofed.
//   arp       flush the IPv4 neighbor cache and add a static spoofed neighbor
//             entry for the default gateway on the active virtual NIC.
//             Neighbor cache state is volatile: a reboot clears it.
//   cpu       registry/WMI/SMBIOS identity alignment (V5.0.1): shared curated
//             CPU profile catalog (16 real Intel/AMD/ARM/virtual/generic
//             profiles, seed-selected hwidlab/cpu-profile/v2, clock suffix
//             preserved) drives journaled registry caches under
//             HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\<N>:
//             ProcessorNameString, Identifier (vendor-family-model-stepping),
//             VendorIdentifier, ProcessorId (EDX:EAX hex), FeatureSet, ~MHz,
//             Update Revision / Previous Update Revision (profile microcode
//             mixed with seed, zero-padding preserved), plus PROCESSOR_*
//             Session Manager environment copies. Live SMBIOS Type 4 CPU
//             fields (family/family2/CPUID EAX+EDX/manufacturer/version/
//             clocks/cores/threads) and Type 7 L1/L2/L3 cache sizes are
//             rewritten with variable-length canonical profile strings
//             (table rebuilt, header length updated). Volatile HARDWARE values
//             are scrubbed after boot by scrub-net from journaled originals.
//             Direct CPUID instruction, actual MSR microcode, scheduler core
//             topology, live process environments and direct SPD SMBus
//             port/MMIO reads remain hardware-backed residuals.
//
// Every change is written to a tab-separated journal before anything is
// modified, so `restore` can put the original values back (and a failed apply
// rolls itself back).  `vmctl reset` discards the whole clone instead.
//
// Commands:
//   apply [--seed TEXT] [--skip-registry] [--skip-volume] [--skip-gpu] [--skip-diskpnp] [--skip-storagectrl] [--skip-nicpnp] [--skip-arp] [--arp-spoof] [--skip-netprof]
//   restore
//   status [--json]       (also summarizes NDIS cached permanent MAC surfaces:
//                          counts/booleans only; read-only residual)
//   scrub-net [--quiet]   (boot-time cache/copy scrubber: ARP gateway neighbor
//                          reapply, DHCP gateway MAC/suffix, static DNS
//                          Domain/SearchList, OneSettings deviceid copies, NDI
//                          NetworkAddress default, DUID, NetworkList signature
//                          gateway MAC/DNS suffix, NIC PnP repair, GPU
//                          registry/VBIOS, CPU and TPM EK caches; persistent new
//                          values are write-ahead journaled before mutation)
//   selftest
//   EAC-facing surfaces: WindowsUpdate SusClientId/SusClientIdValidation,
//                        WAT AdminObject\Store MachineId (journaled/derived),
//                        Hardware\DeviceMap\Scsi Identifier/SerialNumber
//                        (mirrors storage filter model/serial), plus existing
//                        SMBIOS/CPU/GPU/network/MachineGuid telemetry copies.
//                        SharedUserData processor features stay read-only
//                        kernel-page hardware residual (reported by consistency).
//   version | help
//
// Exit codes: 0 ok, 1 failure, 2 usage error, 3 state conflict.

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <winioctl.h>
#include <winsvc.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "advapi32.lib")

namespace {

using Bytes = std::vector<uint8_t>;
using Uuid16 = std::array<uint8_t, 16>;
using Mac6 = std::array<uint8_t, 6>;
using Hash32 = std::array<uint8_t, 32>;

const wchar_t* const kVersion = L"1.0.0";
const wchar_t* const kProgramDir = L"C:\\ProgramData\\Microsoft\\Windows\\CacheData";
const wchar_t* const kJournalPath = L"C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state1.dat";
const char* const kJournalMagic = "# win-state journal v1";
const char* const kJournalMagicLegacy = "# hwidctl journal v1";  // pre-rename journals
const char* const kJournalMagicLegacy2 = "# cfgctl journal v1";  // v5.0.1 legacy journal

bool IsCpuEnvValueName(const std::wstring& name);
std::wstring LowerAscii(std::wstring s);
std::string LowerAscii(std::string s);

// mssmbios keeps a copy of the raw SMBIOS table (RawSMBIOSData: 8-byte header
// followed by the SMBIOS structure table). CfgCtl rewrites the same fields the
// UEFI loader derives so GetSystemFirmwareTable('RSMB')/WMI reflect them before
// the next reboot; the original blob is journaled and restored exactly.
const wchar_t* const kMssmbiosDataKey = L"SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data";
const wchar_t* const kMssmbiosDataValue = L"SMBiosData";
const wchar_t* const kCentralProcessorKey = L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor";
const wchar_t* const kSessionManagerEnvKey = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment";

// The master seed domain that every identifier derives from.
// Use a seed that looks like a real OEM's catalog code (e.g., "oemcfg") rather than
// a versioned string like "hwidlab/hwidctl/v1/".

const wchar_t* const kMachineGuidKey = L"SOFTWARE\\Microsoft\\Cryptography";
const wchar_t* const kMachineGuidName = L"MachineGuid";
const wchar_t* const kHwProfilesKey = L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles";
const wchar_t* const kHwProfileGuidName = L"HwProfileGuid";
const wchar_t* const kSqmKey = L"SOFTWARE\\Microsoft\\SQMClient";
const wchar_t* const kSqmMachineIdName = L"MachineId";
// Canonical mount-manager persistent name database (sibling of ControlSetNNN).
const wchar_t* const kMountedDevicesKey = L"SYSTEM\\MountedDevices";

const size_t kSectorSize = 512;
const size_t kMaxBootSectorSize = 4096;
const size_t kSerialOffset = 0x48;
const size_t kSerialLen = 8;

// Exit code carried by AppError (1 = failure, 2 = usage, 3 = state conflict).
struct AppError : std::runtime_error {
    int exitCode;
    explicit AppError(const std::string& message, int code = 1)
        : std::runtime_error(message), exitCode(code) {}
};

std::string WideToUtf8(const std::wstring& text) {
    if (text.empty()) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
                                   static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) throw AppError("WideCharToMultiByte failed", 1);
    std::string out(static_cast<size_t>(need), '\0');
    int got = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
                                  static_cast<int>(text.size()), &out[0], need, nullptr, nullptr);
    if (got != need) throw AppError("WideCharToMultiByte size mismatch", 1);
    return out;
}

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return std::wstring();
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                   static_cast<int>(text.size()), nullptr, 0);
    if (need <= 0) throw AppError("invalid UTF-8 text", 1);
    std::wstring out(static_cast<size_t>(need), L'\0');
    int got = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                                  static_cast<int>(text.size()), &out[0], need);
    if (got != need) throw AppError("MultiByteToWideChar size mismatch", 1);
    return out;
}

void WriteAll(HANDLE handle, const std::string& text) {
    size_t off = 0;
    while (off < text.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(text.size() - off, 0x10000));
        DWORD wrote = 0;
        if (!WriteFile(handle, text.data() + off, chunk, &wrote, nullptr) || wrote == 0) break;
        off += wrote;
    }
}

void Print(const std::wstring& line) {
    WriteAll(GetStdHandle(STD_OUTPUT_HANDLE), WideToUtf8(line) + "\n");
}

void PrintErr(const std::wstring& line) {
    WriteAll(GetStdHandle(STD_ERROR_HANDLE), WideToUtf8(line) + "\n");
}

std::wstring Win32Message(DWORD code) {
    wchar_t* buffer = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, code, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring msg;
    if (n > 0 && buffer != nullptr) {
        msg.assign(buffer, n);
        while (!msg.empty() && (msg.back() == L'\r' || msg.back() == L'\n' || msg.back() == L' ')) {
            msg.pop_back();
        }
    }
    if (buffer != nullptr) LocalFree(buffer);
    if (msg.empty()) msg = L"error";
    return msg + L" (" + std::to_wstring(code) + L")";
}

std::wstring Win32ErrorText(const std::wstring& what, DWORD code) {
    return what + L": " + Win32Message(code);
}

std::string HexEncode(const Bytes& data) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (uint8_t b : data) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

int HexNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes HexDecode(const std::string& text) {
    if (text.size() % 2 != 0) throw AppError("invalid hex string (odd length)", 1);
    Bytes out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        int hi = HexNibble(text[i]);
        int lo = HexNibble(text[i + 1]);
        if (hi < 0 || lo < 0) throw AppError("invalid hex string", 1);
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

Bytes StringToBytes(const std::string& text) { return Bytes(text.begin(), text.end()); }

std::string BytesToString(const Bytes& data) { return std::string(data.begin(), data.end()); }

Bytes WStringToBytes(const std::wstring& text) {
    Bytes out(text.size() * sizeof(wchar_t));
    if (!out.empty()) std::memcpy(out.data(), text.data(), out.size());
    return out;
}

std::wstring BytesToWString(const Bytes& data) {
    if (data.size() % sizeof(wchar_t) != 0) throw AppError("invalid UTF-16 byte buffer", 1);
    std::wstring out(data.size() / sizeof(wchar_t), L'\0');
    if (!out.empty()) std::memcpy(&out[0], data.data(), data.size());
    return out;
}

Bytes RegStringBytes(const std::wstring& text) {
    Bytes out = WStringToBytes(text);
    out.push_back(0);
    out.push_back(0);
    return out;
}

std::wstring RegStringFromBytes(const Bytes& data) {
    size_t chars = data.size() / sizeof(wchar_t);
    std::wstring out(chars, L'\0');
    if (chars > 0) std::memcpy(&out[0], data.data(), chars * sizeof(wchar_t));
    size_t nul = out.find(L'\0');
    if (nul != std::wstring::npos) out.resize(nul);
    return out;
}

std::vector<std::wstring> RegMultiStringFromBytes(const Bytes& data) {
    if (data.size() % sizeof(wchar_t) != 0) throw AppError("invalid UTF-16 multi-string buffer", 1);
    std::wstring text(data.size() / sizeof(wchar_t), L'\0');
    if (!text.empty()) std::memcpy(&text[0], data.data(), data.size());
    std::vector<std::wstring> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find(L'\0', pos);
        if (end == std::wstring::npos) {
            out.push_back(text.substr(pos));
            break;
        }
        if (end == pos) break;  // empty string terminates a REG_MULTI_SZ list
        out.push_back(text.substr(pos, end - pos));
        pos = end + 1;
    }
    return out;
}

Bytes RegMultiStringBytes(const std::vector<std::wstring>& items) {
    Bytes out;
    for (const std::wstring& item : items) {
        Bytes b = WStringToBytes(item);
        out.insert(out.end(), b.begin(), b.end());
        out.push_back(0);
        out.push_back(0);
    }
    if (items.empty()) {
        out.push_back(0);
        out.push_back(0);
    }
    out.push_back(0);
    out.push_back(0);
    return out;
}

bool BytesLookLikeUtf16String(const Bytes& data) {
    if (data.size() < 2 || data.size() % sizeof(wchar_t) != 0) return false;
    const std::wstring text = BytesToWString(data);
    size_t end = text.find(L'\0');
    if (end == std::wstring::npos) end = text.size();
    if (end == 0) return false;
    for (size_t i = 0; i < end; ++i) {
        const wchar_t c = text[i];
        if ((c < 0x20 && c != L'\t') || c == 0x7F) return false;
    }
    return true;
}

std::vector<std::wstring> ParseMultiSzBytes(const Bytes& data) {
    std::vector<std::wstring> items;
    if (data.size() < 2 || data.size() % sizeof(wchar_t) != 0) return items;
    const std::wstring text = BytesToWString(data);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find(L'\0', pos);
        if (end == std::wstring::npos) end = text.size();
        if (end == pos) break;
        items.push_back(text.substr(pos, end - pos));
        pos = end + 1;
    }
    return items;
}

Bytes MultiSzToBytes(const std::vector<std::wstring>& items) {
    Bytes out;
    for (const std::wstring& item : items) {
        const Bytes b = WStringToBytes(item);
        out.insert(out.end(), b.begin(), b.end());
        out.push_back(0);
        out.push_back(0);
    }
    out.push_back(0);
    out.push_back(0);
    return out;
}

std::wstring FormatMac(const Mac6& mac, wchar_t sep = L'-') {
    static const wchar_t* digits = L"0123456789ABCDEF";
    std::wstring out;
    for (size_t i = 0; i < mac.size(); ++i) {
        if (i != 0) out.push_back(sep);
        out.push_back(digits[mac[i] >> 4]);
        out.push_back(digits[mac[i] & 0x0F]);
    }
    return out;
}

Mac6 ParseMac(const std::wstring& text) {
    Mac6 out{};
    if (text.size() != 17) throw AppError("invalid MAC address text", 1);
    for (size_t i = 0; i < 6; ++i) {
        size_t pos = i * 3;
        int hi = HexNibble(static_cast<char>(text[pos]));
        int lo = HexNibble(static_cast<char>(text[pos + 1]));
        if (hi < 0 || lo < 0) throw AppError("invalid MAC address text", 1);
        if (i < 5 && text[pos + 2] != L'-' && text[pos + 2] != L':') {
            throw AppError("invalid MAC address text", 1);
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

// Little-endian 64-bit serial bytes -> 16 uppercase hex digits.
std::wstring FormatSerial64(const Bytes& serial) {
    if (serial.size() != kSerialLen) throw AppError("serial must be 8 bytes", 1);
    uint64_t value = 0;
    for (size_t i = 0; i < kSerialLen; ++i) value |= static_cast<uint64_t>(serial[i]) << (8 * i);
    wchar_t buf[32] = {};
    std::swprintf(buf, 32, L"%016llX", static_cast<unsigned long long>(value));
    return std::wstring(buf);
}

uint64_t ParseUint64(const std::wstring& text) {
    if (text.empty()) throw AppError("empty integer field", 1);
    uint64_t value = 0;
    for (wchar_t c : text) {
        if (c < L'0' || c > L'9') throw AppError("non-decimal integer field", 1);
        uint64_t digit = static_cast<uint64_t>(c - L'0');
        if (value > (UINT64_MAX - digit) / 10) throw AppError("integer field overflow", 1);
        value = value * 10 + digit;
    }
    return value;
}

std::string FormatUuid(const Uuid16& input, bool braces, bool upper, bool setV4) {
    Uuid16 b = input;
    if (setV4) {
        b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
        b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    }
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    if (braces) out.push_back('{');
    for (size_t i = 0; i < b.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out.push_back('-');
        out.push_back(digits[b[i] >> 4]);
        out.push_back(digits[b[i] & 0x0F]);
    }
    if (braces) out.push_back('}');
    return out;
}

// Windows GUID binary layout (Data1/Data2/Data3 little-endian, Data4 raw) and
// its canonical text form. Required for GPT partition GUIDs / MountedDevices.
bool ParseGuidCanonicalW(const std::wstring& text, Uuid16& out) {
    if (text.size() != 36) return false;
    if (text[8] != L'-' || text[13] != L'-' || text[18] != L'-' || text[23] != L'-') return false;
    uint8_t canonical[16] = {};
    size_t byteIndex = 0;
    int hi = 0, nibbles = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) continue;
        const wchar_t c = text[i];
        if (c > 0x7F) return false;
        const int v = HexNibble(static_cast<char>(c));
        if (v < 0) return false;
        if ((nibbles & 1) == 0) {
            hi = v;
        } else {
            if (byteIndex >= 16) return false;
            canonical[byteIndex++] = static_cast<uint8_t>((hi << 4) | v);
        }
        ++nibbles;
    }
    if (byteIndex != 16) return false;
    out[0] = canonical[3]; out[1] = canonical[2]; out[2] = canonical[1]; out[3] = canonical[0];
    out[4] = canonical[5]; out[5] = canonical[4];
    out[6] = canonical[7]; out[7] = canonical[6];
    for (size_t i = 8; i < 16; ++i) out[i] = canonical[i];
    return true;
}

std::wstring FormatGuidStructW(const Uuid16& guid, bool braces, bool upper) {
    const uint8_t canonical[16] = {
        guid[3], guid[2], guid[1], guid[0], guid[5], guid[4], guid[7], guid[6],
        guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]};
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::wstring out;
    out.reserve(braces ? 38 : 36);
    if (braces) out.push_back(L'{');
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out.push_back(L'-');
        out.push_back(static_cast<wchar_t>(digits[canonical[i] >> 4]));
        out.push_back(static_cast<wchar_t>(digits[canonical[i] & 0x0F]));
    }
    if (braces) out.push_back(L'}');
    return out;
}

bool GuidIsZero(const Uuid16& guid) {
    for (uint8_t b : guid) {
        if (b != 0) return false;
    }
    return true;
}

struct MountedVolumeAlias {
    std::wstring prefix;
    std::wstring guidText;
    std::wstring suffix;
    Uuid16 guid{};
};

// Recognize MountedDevices persistent volume-alias value names:
// \??\Volume{GUID} (or \DosDevices\Volume{GUID}) with optional trailing backslash.
bool ParseMountedVolumeAliasName(const std::wstring& name, MountedVolumeAlias& out) {
    static const wchar_t* const kPrefixes[] = {L"\\??\\Volume{", L"\\DosDevices\\Volume{"};
    for (const wchar_t* prefix : kPrefixes) {
        const size_t plen = std::wcslen(prefix);
        if (name.size() < plen + 37) continue;
        if (_wcsnicmp(name.c_str(), prefix, plen) != 0) continue;
        if (name[plen + 36] != L'}') continue;
        const std::wstring guidText = name.substr(plen, 36);
        Uuid16 guid{};
        if (!ParseGuidCanonicalW(guidText, guid)) continue;
        const std::wstring suffix = name.substr(plen + 37);
        if (!suffix.empty() && suffix != L"\\") continue;
        out.prefix = name.substr(0, plen);
        out.guidText = guidText;
        out.suffix = suffix;
        out.guid = guid;
        return true;
    }
    return false;
}

bool IsMountedVolumeAliasValueName(const std::wstring& name) {
    MountedVolumeAlias alias;
    return ParseMountedVolumeAliasName(name, alias);
}

bool GuidTextHasUpper(const std::wstring& text) {
    for (wchar_t c : text) {
        if (c >= L'A' && c <= L'F') return true;
    }
    return false;
}

bool LooksLikeUtf16Ascii(const Bytes& data) {
    if (data.size() < 4 || (data.size() % 2) != 0) return false;
    for (size_t i = 0; i < data.size(); i += 2) {
        if (data[i + 1] != 0) return false;
        if (data[i] < 0x20 || data[i] > 0x7E) return false;
    }
    return true;
}

bool MountedVolumeBlobIsGpt(const Bytes& data) {
    return data.size() == 24 && std::memcmp(data.data(), "DMIO:ID:", 8) == 0;
}

bool MountedVolumeBlobIsMbr(const Bytes& data) {
    return data.size() == 12 && !LooksLikeUtf16Ascii(data);
}

// Windows 11 24H2/26H2 also stores volume aliases as UTF-16LE device-interface
// paths (\??\...#...#{GUID}); the value name still carries the persistent
// Volume{GUID} alias. Data is left unchanged, only the alias name is renamed.
bool MountedVolumeBlobIsPath(const Bytes& data) {
    return data.size() >= 8 && (data.size() % 2) == 0 && LooksLikeUtf16Ascii(data);
}

void Sha256Into(const std::string& data, Hash32& out);

Hash32 Sha256(const std::string& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (st < 0) throw AppError("BCryptOpenAlgorithmProvider(SHA256) failed", 1);
    Hash32 out{};
    st = BCryptHash(alg, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                    static_cast<ULONG>(data.size()), out.data(), static_cast<ULONG>(out.size()));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st < 0) throw AppError("BCryptHash(SHA256) failed", 1);
    return out;
}

void Sha256Into(const std::string& data, Hash32& out) {
    out = Sha256(data);
}
using Hash20 = std::array<uint8_t, 20>;

Hash20 Sha1(const std::string& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA1_ALGORITHM, nullptr, 0);
    if (st < 0) throw AppError("BCryptOpenAlgorithmProvider(SHA1) failed", 1);
    Hash20 out{};
    st = BCryptHash(alg, nullptr, 0, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data())),
                    static_cast<ULONG>(data.size()), out.data(), static_cast<ULONG>(out.size()));
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st < 0) throw AppError("BCryptHash(SHA1) failed", 1);
    return out;
}


Bytes Derive(const std::string& seed, const std::string& domain, size_t len) {
    if (len > 32) throw AppError("Derive length too large", 1);
    // Use a domain that looks like a real manufacturer's catalog code
    // Instead of "hwidlab/hwidctl/v1/" prefix, use the seed as a catalog selector
    Hash32 h = Sha256("hwidlab/" + domain + ":" + seed);
    return Bytes(h.begin(), h.begin() + static_cast<std::ptrdiff_t>(len));
}

// UUID derivation: SMBIOS Type 1, Registry MachineGuid, etc.
// The seed selects different byte positions from the 128-bit hash
Uuid16 DeriveUuid(const std::string& seed, const std::string& domain) {
    Bytes raw = Derive(seed, domain, 16);
    Uuid16 out{};
    std::copy(raw.begin(), raw.end(), out.begin());
    return out;
}

// MAC spoof (v4.5.24): realistic globally administered unicast derivation.
// Preserve a valid global-unicast original OUI and derive the last 3 bytes
// from SHA-256("hwidlab/net/v2/" + seed + ":" + orig_lower), retrying with
// ":" + attempt on collision. LAA/multicast/all-zero/all-FF/zero-FF OUI (or
// any non-global original) uses a deterministic curated real-OUI fallback:
// SHA-256("hwidlab/net/v2/fallback/" + seed + ":" + key), OUI = list[h[0]%8],
// last 3 bytes = h[1:4], retrying on collision. Never clear bits to invent an
// unassigned OUI and never emit 02: LAA. Mirrors lab/netcfg.ps1 Get-DerivedMac.
const uint8_t kNetMacV2FallbackOuis[][3] = {
    {0x00, 0x1B, 0x21},  // Intel
    {0x00, 0xE0, 0x4C},  // Realtek
    {0x00, 0x10, 0x18},  // Broadcom
    {0x3C, 0x52, 0x82},  // Intel
    {0x50, 0xEB, 0x71},  // Intel
    {0xB4, 0x2E, 0x99},  // GIGA-BYTE
    {0xF4, 0x8E, 0x38},  // Dell
    {0x2C, 0xF0, 0x5D},  // Micro-Star
};
const size_t kNetMacV2FallbackOuiCount =
    sizeof(kNetMacV2FallbackOuis) / sizeof(kNetMacV2FallbackOuis[0]);

bool IsGlobalUnicastMac(const Mac6& mac) {
    bool allZero = true, allFF = true;
    for (uint8_t b : mac) {
        if (b != 0x00) allZero = false;
        if (b != 0xFF) allFF = false;
    }
    if (allZero || allFF) return false;
    if ((mac[0] & 0x03) != 0) return false;  // multicast bit0 / local bit1
    if (mac[0] == 0x00 && mac[1] == 0x00 && mac[2] == 0x00) return false;
    if (mac[0] == 0xFF && mac[1] == 0xFF && mac[2] == 0xFF) return false;
    return true;
}

Mac6 DeriveFallbackMac(const std::string& seed, const std::string& key,
                       const Mac6* avoid) {
    Mac6 last{};
    for (int attempt = 0; attempt < 32; ++attempt) {
        std::string input = "hwidlab/net/v2/fallback/" + seed + ":" + key;
        if (attempt > 0) input += ":" + std::to_string(attempt);
        const Hash32 h = Sha256(input);
        const uint8_t* oui = kNetMacV2FallbackOuis[h[0] % kNetMacV2FallbackOuiCount];
        Mac6 mac{oui[0], oui[1], oui[2], h[1], h[2], h[3]};
        last = mac;
        if (avoid == nullptr || !(mac == *avoid)) return mac;
    }
    if (avoid != nullptr && last == *avoid) last[5] = static_cast<uint8_t>(last[5] ^ 0x01);
    return last;
}

Mac6 DeriveMacFromOriginal(const std::string& seed, const Mac6& orig) {
    const std::string origHex = HexEncode(Bytes(orig.begin(), orig.end()));
    if (IsGlobalUnicastMac(orig)) {
        for (int attempt = 0; attempt < 32; ++attempt) {
            std::string input = "hwidlab/net/v2/" + seed + ":" + origHex;
            if (attempt > 0) input += ":" + std::to_string(attempt);
            const Hash32 h = Sha256(input);
            Mac6 mac = orig;
            mac[3] = h[0];
            mac[4] = h[1];
            mac[5] = h[2];
            if (!(mac == orig)) return mac;
        }
    }
    return DeriveFallbackMac(seed, origHex, &orig);
}

// Gateway ARP spoof has no adapter OUI; use the curated real-OUI fallback
// keyed by seed. Same value is used for active NetworkList signatures and the
// DHCP gateway cache so cached network signatures stay consistent.
Mac6 DeriveMac(const std::string& seed) {
    return DeriveFallbackMac(seed, "gateway", nullptr);
}

// Adapter MAC used by netcfg.ps1: global-unicast derivation above, then the
// LAA bit is set for Wi-Fi/Native 802.11 adapters (Windows ignores a global
// NetworkAddress there). Ethernet stays globally administered.
Mac6 DeriveAdapterMac(const std::string& seed, const Mac6& orig, bool wireless) {
    Mac6 mac = DeriveMacFromOriginal(seed, orig);
    if (wireless) mac[0] = static_cast<uint8_t>((mac[0] & 0xFE) | 2);
    return mac;
}

// PermanentAddress / NDIS cached permanent MAC diagnostics (read-only).
//
// Evidence from the Windows NDIS/WMI path:
//  * A miniport supplies PermanentMacAddress/CurrentMacAddress through
//    NdisMSetMiniportAttributes(NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES) at
//    MiniportInitializeEx; NDIS copies them into the cached NDIS IF/miniport
//    blocks. NdisReadNetworkAddress only reads the class-key NetworkAddress
//    override and drivers apply it to CurrentMacAddress, never to their
//    permanent address.
//  * Get-NetAdapter/MSFT_NetAdapter.PermanentAddress (NetAdapterCim) and
//    MIB_IF_ROW2.PermanentPhysicalAddress (GetIfTable2) report the cached
//    NDIS permanent address, not a live OID_802_3_PERMANENT_ADDRESS query.
//    An NDIS LWF OID hook therefore cannot change it (LAB-29 saw zero address
//    OIDs after boot); a signed miniport/filter/provider or unsafe kernel
//    memory patching of NDIS internals would be required.
// We never fake a registry PermanentAddress keyword or mutate NDIS blocks.
// Instead status reports only counts/booleans so the residual is visible.
struct PermanentMacPair {
    bool hasPermanent = false;
    bool wireless = false;
    Mac6 current{};
    Mac6 permanent{};
};

struct PermanentMacSummary {
    size_t adapters = 0;
    size_t withPermanent = 0;
    size_t currentEqualsPermanent = 0;
    size_t spoofMatchesCurrent = 0;
    size_t residual = 0;
};

bool IsWirelessInterfaceText(const std::string& raw) {
    std::string t;
    t.reserve(raw.size());
    for (char c : raw) {
        t.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c));
    }
    return t.find("wi-fi") != std::string::npos || t.find("wifi") != std::string::npos ||
           t.find("wireless") != std::string::npos || t.find("wlan") != std::string::npos ||
           t.find("802.11") != std::string::npos;
}

PermanentMacSummary SummarizePermanentMacs(const std::vector<PermanentMacPair>& rows,
                                           const std::string& seed, bool computeSpoof) {
    PermanentMacSummary s;
    for (const PermanentMacPair& row : rows) {
        ++s.adapters;
        if (row.hasPermanent) {
            ++s.withPermanent;
            if (row.current == row.permanent) ++s.currentEqualsPermanent;
        }
        if (!computeSpoof || seed.empty()) continue;
        const Mac6 orig = row.hasPermanent ? row.permanent : row.current;
        const Mac6 spoof = DeriveAdapterMac(seed, orig, row.wireless);
        const bool currentMatches = (spoof == row.current);
        if (currentMatches) ++s.spoofMatchesCurrent;
        if (row.hasPermanent && currentMatches && !(spoof == row.permanent)) ++s.residual;
    }
    return s;
}

bool QueryPermanentMacSummary(const std::string& seed, bool computeSpoof,
                              PermanentMacSummary& out, std::wstring& error) {
    out = PermanentMacSummary();
    error.clear();
    PMIB_IF_TABLE2 table = nullptr;
    const DWORD rc = GetIfTable2(&table);
    if (rc != NO_ERROR) {
        error = Win32ErrorText(L"GetIfTable2", rc);
        return false;
    }
    std::vector<PermanentMacPair> rows;
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IF_ROW2& row = table->Table[i];
        if (row.PhysicalAddressLength != 6) continue;
        if (static_cast<ULONG>(row.Type) == 24) continue;  // IF_TYPE_SOFTWARE_LOOPBACK
        bool anyCurrent = false;
        for (size_t k = 0; k < 6; ++k) {
            if (row.PhysicalAddress[k] != 0) anyCurrent = true;
        }
        if (!anyCurrent) continue;
        PermanentMacPair p;
        std::memcpy(p.current.data(), row.PhysicalAddress, 6);
        for (size_t k = 0; k < 6; ++k) {
            if (row.PermanentPhysicalAddress[k] != 0) p.hasPermanent = true;
        }
        std::memcpy(p.permanent.data(), row.PermanentPhysicalAddress, 6);
        p.wireless = static_cast<ULONG>(row.MediaType) == 16 ||
                     static_cast<ULONG>(row.PhysicalMediumType) == 9 ||
                     IsWirelessInterfaceText(WideToUtf8(row.Alias)) ||
                     IsWirelessInterfaceText(WideToUtf8(row.Description));
        rows.push_back(p);
    }
    if (table != nullptr) FreeMibTable(table);
    out = SummarizePermanentMacs(rows, seed, computeSpoof);
    return true;
}

// 8-byte NTFS volume serial derived from seed, drive-specific domain
Bytes DeriveSerial(const std::string& seed, const std::string& drive) {
    // Derive an 8-byte NTFS volume serial that looks like a real manufacturer's
    // OUI-derived serial. Uses the domain "volume-serial:<drive>" so the hash
    // selects different bytes from the 32-bit digest.
    Bytes serial = Derive(seed, "volume-serial:" + drive, kSerialLen);
    // Keep the low 32 bits (shown by Win32_LogicalDisk) non-zero.
    bool lowZero = true;
    for (size_t i = 0; i < 4; ++i) {
        if (serial[i] != 0) lowZero = false;
    }
    if (lowZero) serial[0] = 1;
    return serial;
}

// Same derivation as OemCfgFilter.c OemCfgFilterDeriveGuid("disk-part", ...):
// SHA-256("hwidlab/disk-bytes/v1/disk-part:" + seed + ":" + 16-byte GUID),
// first 16 bytes, RFC 4122 version 4 / variant bits.
Uuid16 DeriveFilterDiskPartGuid(const std::string& seed, const Uuid16& orig) {
    std::string input = "hwidlab/disk-bytes/v1/disk-part:" + seed + ":";
    input.append(reinterpret_cast<const char*>(orig.data()), orig.size());
    const Hash32 h = Sha256(input);
    Uuid16 out{};
    std::copy(h.begin(), h.begin() + 16, out.begin());
    out[7] = static_cast<uint8_t>((out[7] & 0x0F) | 0x40);
    out[8] = static_cast<uint8_t>((out[8] & 0x3F) | 0x80);
    return out;
}

// Seed-derived GUID in Windows GUID struct byte layout (for MBR aliases and
// collision fallback; GPT aliases use DeriveFilterDiskPartGuid above).
Uuid16 DeriveUuidStruct(const std::string& seed, const std::string& domain) {
    Uuid16 out = DeriveUuid(seed, domain);
    out[7] = static_cast<uint8_t>((out[7] & 0x0F) | 0x40);
    out[8] = static_cast<uint8_t>((out[8] & 0x3F) | 0x80);
    return out;
}

// DUID-LLT with a derived realistic globally administered link-layer address
// (curated real OUI fallback keyed by seed). Used both when planning DHCPv6
// DUID at apply time and when re-scrubbing copies later.
Bytes DeriveDhcpv6Duid(const std::string& seedUtf8, size_t size) {
    if (size < 10) size = 10;
    Bytes nd(size);
    Hash32 h = Sha256("hwidlab/net/v2/dhcpv6-duid:" + seedUtf8);
    Hash32 h2 = Sha256(std::string(reinterpret_cast<const char*>(h.data()), h.size()));
    nd[0] = 0x00; nd[1] = 0x01; nd[2] = 0x00; nd[3] = 0x01;  // DUID-LLT, Ethernet
    size_t k = 4;
    for (uint8_t b : h) { if (k < nd.size()) nd[k++] = b; }
    for (uint8_t b : h2) { if (k < nd.size()) nd[k++] = b; }
    const Mac6 ll = DeriveFallbackMac(seedUtf8, "dhcpv6-duid", nullptr);
    std::copy(ll.begin(), ll.end(), nd.end() - 6);
    return nd;
}

std::wstring RandomSeed() {
    Bytes raw(16);
    NTSTATUS st = BCryptGenRandom(nullptr, raw.data(), static_cast<ULONG>(raw.size()),
                                  BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st < 0) throw AppError("BCryptGenRandom failed", 1);
    return Utf8ToWide(HexEncode(raw));
}

// Shared seed contract (v4.5.20): non-empty printable ASCII (0x20..0x7E,
// no control/newline/NUL), 1..63 characters. Mirrors driver/UEFI/loader.
bool IsValidSeedText(const std::wstring& seed) {
    if (seed.empty() || seed.size() > 63) return false;
    for (wchar_t c : seed) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

// Seed-at-rest token v2 (shared with UEFI/PowerShell/loader/driver):
//   s2:<hex of seed_byte ^ key[i % klen] ^ ((i*0x3D + 0x5A) & 0xFF)>
// The plaintext seed is never emitted by status/journal headers.
static const char kSeedStoreKey[] = "hwidlab/seed-store/v1";
void WipeText(std::string& s) {
    if (!s.empty()) SecureZeroMemory(&s[0], s.size());
    s.clear();
}
std::string SeedTokenEncode(const std::wstring& seed) {
    const std::string raw = WideToUtf8(seed);
    static const char hex[] = "0123456789abcdef";
    const size_t kl = sizeof(kSeedStoreKey) - 1;
    std::string out = "s2:";
    for (size_t i = 0; i < raw.size(); ++i) {
        unsigned char k = static_cast<unsigned char>(kSeedStoreKey[i % kl]) ^
                          static_cast<unsigned char>((i * 0x3D + 0x5A) & 0xFF);
        unsigned char c = static_cast<unsigned char>(raw[i]) ^ k;
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0x0F]);
    }
    std::string rawCopy = raw;
    WipeText(rawCopy);
    return out;
}
bool SeedTokenDecode(const std::string& tok, std::wstring* seed) {
    if (!seed) return false;
    seed->clear();
    if (tok.size() < 5 || tok.compare(0, 3, "s2:") != 0) return false;
    const size_t hexlen = tok.size() - 3;
    if ((hexlen & 1u) || hexlen / 2 > 63) return false;
    const size_t sl = hexlen / 2;
    const size_t kl = sizeof(kSeedStoreKey) - 1;
    std::string raw(sl, '\0');
    for (size_t i = 0; i < sl; ++i) {
        auto hv = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = hv(tok[3 + i * 2]);
        int lo = hv(tok[3 + i * 2 + 1]);
        if (hi < 0 || lo < 0) { WipeText(raw); return false; }
        unsigned char k = static_cast<unsigned char>(kSeedStoreKey[i % kl]) ^
                          static_cast<unsigned char>((i * 0x3D + 0x5A) & 0xFF);
        raw[i] = static_cast<char>(((hi << 4) | lo) ^ k);
    }
    bool ok = true;
    for (char c : raw) {
        unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x20 || u > 0x7E) { ok = false; break; }
    }
    if (ok) {
        std::wstring w = Utf8ToWide(raw);
        if (IsValidSeedText(w)) *seed = w; else ok = false;
    }
    WipeText(raw);
    return ok;
}
std::wstring SeedFingerprint(const std::wstring& seed) {
    Hash32 h = Sha256(WideToUtf8(seed));
    static const wchar_t hex[] = L"0123456789abcdef";
    std::wstring out;
    for (size_t i = 0; i < 12; ++i) out.push_back(hex[(h[i] >> 4) & 0xF]), out.push_back(hex[h[i] & 0xF]);
    return out;
}

// ---------------------------------------------------------------------------
// Registry helpers (HKLM 64-bit view)
// ---------------------------------------------------------------------------

struct RegValue {
    bool exists = false;
    DWORD type = 0;
    Bytes data;
};

// Registry helpers accept HKLM\... subkeys, plus HKCU\... for current-user
// values (used for the Advertising ID). 64-bit view is used for HKLM.
void SplitRegistryRoot(const std::wstring& subkey, HKEY& root, std::wstring& path,
                       REGSAM& view) {
    root = HKEY_LOCAL_MACHINE;
    path = subkey;
    view = KEY_WOW64_64KEY;
    if (subkey.rfind(L"HKCU\\", 0) == 0) {
        root = HKEY_CURRENT_USER;
        path = subkey.substr(5);
        view = 0;
    } else if (subkey == L"HKU" || subkey == L"HKEY_USERS") {
        root = HKEY_USERS;
        path.clear();
        view = 0;
    } else if (subkey.rfind(L"HKU\\", 0) == 0) {
        root = HKEY_USERS;
        path = subkey.substr(4);
        view = 0;
    }
}

LONG OpenHklm(HKEY* key, const std::wstring& subkey, REGSAM access, bool create = false) {
    HKEY root = nullptr;
    std::wstring path;
    REGSAM view = 0;
    SplitRegistryRoot(subkey, root, path, view);
    if (create) {
        return RegCreateKeyExW(root, path.c_str(), 0, nullptr, 0,
                               access | view, nullptr, key, nullptr);
    }
    return RegOpenKeyExW(root, path.c_str(), 0, access | view, key);
}

RegValue RegQueryValue(const std::wstring& subkey, const std::wstring& name) {
    RegValue out;
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_QUERY_VALUE);
    if (rc == ERROR_FILE_NOT_FOUND) return out;
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    DWORD type = 0;
    DWORD size = 0;
    rc = RegQueryValueExW(key, name.c_str(), nullptr, &type, nullptr, &size);
    if (rc == ERROR_FILE_NOT_FOUND) {
        RegCloseKey(key);
        return out;
    }
    if (rc != ERROR_SUCCESS) {
        RegCloseKey(key);
        throw AppError(WideToUtf8(Win32ErrorText(L"query HKLM\\" + subkey + L"\\" + name,
                                                 static_cast<DWORD>(rc))));
    }
    out.exists = true;
    out.type = type;
    out.data.resize(size);
    if (size > 0) {
        rc = RegQueryValueExW(key, name.c_str(), nullptr, &type, out.data.data(), &size);
        if (rc != ERROR_SUCCESS) {
            RegCloseKey(key);
            throw AppError(WideToUtf8(Win32ErrorText(L"read HKLM\\" + subkey + L"\\" + name,
                                                     static_cast<DWORD>(rc))));
        }
        out.data.resize(size);
        out.type = type;
    }
    RegCloseKey(key);
    return out;
}

bool RegKeyWritable(const std::wstring& subkey) {
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_SET_VALUE);
    if (rc != ERROR_SUCCESS) return false;
    RegCloseKey(key);
    return true;
}

std::wstring CurrentUserSidString() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return std::wstring();
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (needed == 0) { CloseHandle(token); return std::wstring(); }
    std::vector<uint8_t> buf(needed);
    std::wstring out;
    if (GetTokenInformation(token, TokenUser, buf.data(), needed, &needed)) {
        TOKEN_USER* tu = reinterpret_cast<TOKEN_USER*>(buf.data());
        LPWSTR sidText = nullptr;
        if (ConvertSidToStringSidW(tu->User.Sid, &sidText) && sidText != nullptr) {
            out = sidText;
            LocalFree(sidText);
        }
    }
    CloseHandle(token);
    return out;
}

bool DecodeRegText(const RegValue& v, std::wstring& out) {
    if (!v.exists) return false;
    if (v.type == REG_SZ || v.type == REG_EXPAND_SZ) {
        out = RegStringFromBytes(v.data);
        return true;
    }
    if (v.type == REG_BINARY) {
        if (!BytesLookLikeUtf16String(v.data)) return false;
        out = RegStringFromBytes(v.data);
        return !out.empty();
    }
    return false;
}

// ETW-visible registry mutation burst mitigation: small pacing delay between
// registry writes/deletes. This reduces burst rate against SMBIOS/ACPI/network/
// class paths but does NOT hide registry telemetry from ETW/kernel anti-cheat.
static void PaceRegistryMutation() {
    static DWORD lastTick = 0;
    DWORD now = GetTickCount();
    if (lastTick != 0 && now >= lastTick && (now - lastTick) < 4) {
        Sleep(4 - (now - lastTick));
    }
    lastTick = GetTickCount();
}

void RegSetValueData(const std::wstring& subkey, const std::wstring& name, DWORD type,
                     const Bytes& data, bool createMissing = false) {
    PaceRegistryMutation();
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_SET_VALUE, createMissing);
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    rc = RegSetValueExW(key, name.c_str(), 0, type, data.empty() ? nullptr : data.data(),
                        static_cast<DWORD>(data.size()));
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"set HKLM\\" + subkey + L"\\" + name,
                                                 static_cast<DWORD>(rc))));
    }
}

// Windows rebuilds SYSTEM\HardwareConfig\Current at boot and the deep-clean
// trace purge may drop it; restore recreates this one self-healing key so
// journaled original values can still be written back.
bool IsRestoreSelfHealingKey(const std::wstring& subkey) {
    return _wcsicmp(subkey.c_str(), L"SYSTEM\\HardwareConfig\\Current") == 0;
}

// Returns true when a value was deleted, false when it was already absent.
bool RegDeleteValueIfExists(const std::wstring& subkey, const std::wstring& name) {
    PaceRegistryMutation();
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_SET_VALUE);
    if (rc == ERROR_FILE_NOT_FOUND) return false;
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    rc = RegDeleteValueW(key, name.c_str());
    RegCloseKey(key);
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_SUCCESS) return rc == ERROR_SUCCESS;
    throw AppError(WideToUtf8(Win32ErrorText(L"delete HKLM\\" + subkey + L"\\" + name,
                                             static_cast<DWORD>(rc))));
}

std::vector<std::wstring> RegEnumSubkeys(const std::wstring& subkey);

void CollectRegSubkeysRecursive(const std::wstring& root, std::vector<std::wstring>& out,
                                int depth = 0, size_t limit = 256) {
    if (out.size() >= limit || depth > 4) return;
    std::vector<std::wstring> subs;
    try {
        subs = RegEnumSubkeys(root);
    } catch (const std::exception&) {
        return;
    }
    for (const std::wstring& sub : subs) {
        if (out.size() >= limit) break;
        const std::wstring full = root + L"\\" + sub;
        out.push_back(full);
        CollectRegSubkeysRecursive(full, out, depth + 1, limit);
    }
}

std::vector<std::wstring> RegEnumSubkeys(const std::wstring& subkey) {
    std::vector<std::wstring> names;
    HKEY key = nullptr;
    LONG rc;
    if (subkey == L"HKU" || subkey == L"HKEY_USERS") {
        rc = RegOpenKeyExW(HKEY_USERS, L"", 0, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &key);
    } else {
        rc = OpenHklm(&key, subkey, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE);
    }
    if (rc == ERROR_FILE_NOT_FOUND) return names;
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    for (DWORD index = 0;; ++index) {
        wchar_t buf[256];
        DWORD len = static_cast<DWORD>(std::size(buf));
        rc = RegEnumKeyExW(key, index, buf, &len, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) {
            RegCloseKey(key);
            throw AppError(WideToUtf8(Win32ErrorText(L"enumerate HKLM\\" + subkey,
                                                     static_cast<DWORD>(rc))));
        }
        names.emplace_back(buf, len);
    }
    RegCloseKey(key);
    return names;
}

struct RegEnumEntry {
    std::wstring name;
    DWORD type = 0;
    Bytes data;
};

std::vector<RegEnumEntry> RegEnumValues(const std::wstring& subkey) {
    std::vector<RegEnumEntry> out;
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_READ);
    if (rc == ERROR_FILE_NOT_FOUND) return out;
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    DWORD valueCount = 0, maxName = 0, maxData = 0;
    rc = RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &valueCount,
                          &maxName, &maxData, nullptr, nullptr);
    if (rc != ERROR_SUCCESS) {
        RegCloseKey(key);
        throw AppError(WideToUtf8(Win32ErrorText(L"query info HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    for (DWORD i = 0; i < valueCount; ++i) {
        std::wstring name(maxName + 2, L'\0');
        DWORD nameLen = static_cast<DWORD>(name.size());
        DWORD type = 0;
        DWORD dataSize = maxData + 8;
        Bytes data(dataSize, 0);
        rc = RegEnumValueW(key, i, &name[0], &nameLen, nullptr, &type,
                           data.empty() ? nullptr : data.data(), &dataSize);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc == ERROR_MORE_DATA) {
            // Rare concurrent size change: retry this index with a larger buffer.
            --i;
            if (maxData < dataSize) maxData = dataSize;
            if (maxName < nameLen) maxName = nameLen;
            continue;
        }
        if (rc != ERROR_SUCCESS) {
            RegCloseKey(key);
            throw AppError(WideToUtf8(Win32ErrorText(L"enumerate value HKLM\\" + subkey,
                                                     static_cast<DWORD>(rc))));
        }
        RegEnumEntry entry;
        entry.name.assign(name.data(), nameLen);
        entry.type = type;
        entry.data.assign(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(dataSize));
        out.push_back(std::move(entry));
    }
    RegCloseKey(key);
    return out;
}

RegValue RegQueryDefaultValue(const std::wstring& subkey) {
    RegValue out;
    try {
        for (const RegEnumEntry& e : RegEnumValues(subkey)) {
            if (e.name.empty()) {
                out.exists = true;
                out.type = e.type;
                out.data = e.data;
                break;
            }
        }
    } catch (const std::exception&) {
    }
    return out;
}

// ---------------------------------------------------------------------------
// Registry subtree snapshot/restore (used for NetworkList profile key renames
// and interface GUID key moves). Serialized binary is journaled (DPAPI/XOR).
// ---------------------------------------------------------------------------

struct RegTreeValue {
    std::wstring name;
    DWORD type = REG_NONE;
    Bytes data;
};

struct RegTree {
    std::vector<RegTreeValue> values;
    std::vector<std::pair<std::wstring, RegTree>> subkeys;
};

bool RegKeyExists(const std::wstring& subkey) {
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_QUERY_VALUE);
    if (rc == ERROR_FILE_NOT_FOUND) return false;
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    RegCloseKey(key);
    return true;
}

RegTree ReadRegTreeRecursive(const std::wstring& subkey, HKEY key) {
    RegTree tree;
    DWORD valueCount = 0, subkeyCount = 0, maxValueName = 0, maxValueData = 0, maxSubkeyName = 0;
    LONG rc = RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeyCount, &maxSubkeyName, nullptr,
                               &valueCount, &maxValueName, &maxValueData, nullptr, nullptr);
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"query info HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    for (DWORD i = 0; i < valueCount; ++i) {
        std::wstring name(maxValueName + 2, L'\0');
        DWORD nameLen = static_cast<DWORD>(name.size());
        DWORD type = 0;
        DWORD dataSize = maxValueData + 4;
        Bytes data(dataSize);
        rc = RegEnumValueW(key, i, &name[0], &nameLen, nullptr, &type,
                           data.empty() ? nullptr : data.data(), &dataSize);
        if (rc != ERROR_SUCCESS) {
            throw AppError(WideToUtf8(Win32ErrorText(L"enumerate value HKLM\\" + subkey,
                                                     static_cast<DWORD>(rc))));
        }
        name.resize(nameLen);
        data.resize(dataSize);
        RegTreeValue v;
        v.name = std::move(name);
        v.type = type;
        v.data = std::move(data);
        tree.values.push_back(std::move(v));
    }
    for (DWORD i = 0; i < subkeyCount; ++i) {
        std::wstring child(maxSubkeyName + 2, L'\0');
        DWORD len = static_cast<DWORD>(child.size());
        rc = RegEnumKeyExW(key, i, &child[0], &len, nullptr, nullptr, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) {
            throw AppError(WideToUtf8(Win32ErrorText(L"enumerate subkey HKLM\\" + subkey,
                                                     static_cast<DWORD>(rc))));
        }
        child.resize(len);
        const std::wstring childPath = subkey + L"\\" + child;
        HKEY childKey = nullptr;
        rc = OpenHklm(&childKey, childPath, KEY_READ);
        if (rc != ERROR_SUCCESS) {
            throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + childPath, static_cast<DWORD>(rc))));
        }
        RegTree sub = ReadRegTreeRecursive(childPath, childKey);
        RegCloseKey(childKey);
        tree.subkeys.emplace_back(child, std::move(sub));
    }
    return tree;
}

RegTree ReadRegTree(const std::wstring& subkey) {
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_READ);
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    RegTree tree = ReadRegTreeRecursive(subkey, key);
    RegCloseKey(key);
    return tree;
}

void WriteRegTreeRecursive(const std::wstring& subkey, const RegTree& tree) {
    HKEY key = nullptr;
    HKEY root = nullptr;
    std::wstring path;
    REGSAM view = 0;
    SplitRegistryRoot(subkey, root, path, view);
    // IdentityCRL\NegativeCache is a volatile parent key; subkeys restored
    // beneath it must also be created with REG_OPTION_VOLATILE (Windows rejects
    // stable subkeys under a volatile parent with error 1021).
    const std::wstring lowerSub = LowerAscii(subkey);
    DWORD options = (lowerSub.find(L"\\identitycrl\\negativecache") != std::wstring::npos)
                        ? REG_OPTION_VOLATILE
                        : 0;
    LONG rc = RegCreateKeyExW(root, path.c_str(), 0, nullptr, options, KEY_WRITE | view,
                              nullptr, &key, nullptr);
    if (rc != ERROR_SUCCESS) {
        throw AppError(WideToUtf8(Win32ErrorText(L"create HKLM\\" + subkey, static_cast<DWORD>(rc))));
    }
    for (const RegTreeValue& v : tree.values) {
        PaceRegistryMutation();
        rc = RegSetValueExW(key, v.name.c_str(), 0, v.type, v.data.empty() ? nullptr : v.data.data(),
                            static_cast<DWORD>(v.data.size()));
        if (rc != ERROR_SUCCESS) {
            RegCloseKey(key);
            throw AppError(WideToUtf8(Win32ErrorText(L"set value HKLM\\" + subkey + L"\\" + v.name,
                                                     static_cast<DWORD>(rc))));
        }
    }
    RegCloseKey(key);
    for (const auto& child : tree.subkeys) {
        WriteRegTreeRecursive(subkey + L"\\" + child.first, child.second);
    }
}

void DeleteRegKeyTree(const std::wstring& subkey) {
    HKEY root = nullptr;
    std::wstring path;
    REGSAM view = 0;
    SplitRegistryRoot(subkey, root, path, view);
    PaceRegistryMutation();
    LONG rc = RegDeleteTreeW(root, path.c_str());
    if (rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND) return;
    if (rc != ERROR_SUCCESS) {
        HKEY probe = nullptr;
        LONG open = RegOpenKeyExW(root, path.c_str(), 0, KEY_READ | view, &probe);
        if (open == ERROR_FILE_NOT_FOUND) return;
        if (probe != nullptr) RegCloseKey(probe);
        throw AppError(WideToUtf8(Win32ErrorText(L"delete tree " + subkey, static_cast<DWORD>(rc))));
    }
    rc = RegDeleteKeyExW(root, path.c_str(), view, 0);
    if (rc != ERROR_SUCCESS && rc != ERROR_FILE_NOT_FOUND) {
        throw AppError(WideToUtf8(Win32ErrorText(L"delete key " + subkey, static_cast<DWORD>(rc))));
    }
}

void PutU32(Bytes& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

uint32_t GetU32(const Bytes& in, size_t& pos) {
    if (pos + 4 > in.size()) throw AppError("registry tree blob truncated", 1);
    uint32_t v = static_cast<uint32_t>(in[pos]) | (static_cast<uint32_t>(in[pos + 1]) << 8) |
                 (static_cast<uint32_t>(in[pos + 2]) << 16) | (static_cast<uint32_t>(in[pos + 3]) << 24);
    pos += 4;
    return v;
}

void PutStr(Bytes& out, const std::wstring& text) {
    const std::string u = WideToUtf8(text);
    PutU32(out, static_cast<uint32_t>(u.size()));
    out.insert(out.end(), u.begin(), u.end());
}

std::wstring GetStr(const Bytes& in, size_t& pos) {
    uint32_t len = GetU32(in, pos);
    if (pos + len > in.size()) throw AppError("registry tree blob truncated", 1);
    std::string u(reinterpret_cast<const char*>(in.data() + pos), len);
    pos += len;
    return Utf8ToWide(u);
}

void PutBytes(Bytes& out, const Bytes& data) {
    PutU32(out, static_cast<uint32_t>(data.size()));
    out.insert(out.end(), data.begin(), data.end());
}

Bytes GetBytes(const Bytes& in, size_t& pos) {
    uint32_t len = GetU32(in, pos);
    if (pos + len > in.size()) throw AppError("registry tree blob truncated", 1);
    Bytes out(in.begin() + static_cast<std::ptrdiff_t>(pos),
              in.begin() + static_cast<std::ptrdiff_t>(pos + len));
    pos += len;
    return out;
}

void SerializeRegTreeInto(const RegTree& tree, Bytes& out) {
    PutU32(out, static_cast<uint32_t>(tree.values.size()));
    for (const RegTreeValue& v : tree.values) {
        PutStr(out, v.name);
        PutU32(out, v.type);
        PutBytes(out, v.data);
    }
    PutU32(out, static_cast<uint32_t>(tree.subkeys.size()));
    for (const auto& child : tree.subkeys) {
        PutStr(out, child.first);
        SerializeRegTreeInto(child.second, out);
    }
}

Bytes SerializeRegTree(const RegTree& tree) {
    Bytes out;
    SerializeRegTreeInto(tree, out);
    return out;
}

RegTree DeserializeRegTreeFrom(const Bytes& in, size_t& pos, int depth = 0) {
    if (depth > 16) throw AppError("registry tree too deep", 1);
    RegTree tree;
    uint32_t valueCount = GetU32(in, pos);
    if (valueCount > 100000) throw AppError("registry tree value count out of range", 1);
    for (uint32_t i = 0; i < valueCount; ++i) {
        RegTreeValue v;
        v.name = GetStr(in, pos);
        v.type = GetU32(in, pos);
        v.data = GetBytes(in, pos);
        tree.values.push_back(std::move(v));
    }
    uint32_t subkeyCount = GetU32(in, pos);
    if (subkeyCount > 100000) throw AppError("registry tree subkey count out of range", 1);
    for (uint32_t i = 0; i < subkeyCount; ++i) {
        std::wstring name = GetStr(in, pos);
        RegTree sub = DeserializeRegTreeFrom(in, pos, depth + 1);
        tree.subkeys.emplace_back(std::move(name), std::move(sub));
    }
    return tree;
}

RegTree DeserializeRegTree(const Bytes& in) {
    size_t pos = 0;
    RegTree tree = DeserializeRegTreeFrom(in, pos);
    if (pos != in.size()) throw AppError("registry tree blob has trailing bytes", 1);
    return tree;
}

RegTreeValue* FindTreeValue(RegTree& tree, const std::wstring& name) {
    for (RegTreeValue& v : tree.values) {
        if (_wcsicmp(v.name.c_str(), name.c_str()) == 0) return &v;
    }
    return nullptr;
}

const RegTreeValue* FindTreeValue(const RegTree& tree, const std::wstring& name) {
    for (const RegTreeValue& v : tree.values) {
        if (_wcsicmp(v.name.c_str(), name.c_str()) == 0) return &v;
    }
    return nullptr;
}

void TreeSetString(RegTree& tree, const std::wstring& name, const std::wstring& value) {
    RegTreeValue* v = FindTreeValue(tree, name);
    if (v == nullptr) return;
    if (v->type != REG_SZ && v->type != REG_EXPAND_SZ) return;
    v->data = RegStringBytes(value);
}

// ---------------------------------------------------------------------------
// Volume helpers: NTFS VBR serial at offset 0x48 through \\.\X:, including
// the backup boot sector at the last logical sector of the volume.
// ---------------------------------------------------------------------------

std::wstring VolumeDevicePath(const std::wstring& drive) { return L"\\\\.\\" + drive; }

// Stable volume identity (volume GUID path) used to ensure a journaled drive
// letter still maps to the same volume before any VBR restore write.
std::wstring QueryVolumeGuid(const std::wstring& drive) {
    if (drive.size() != 2 || drive[1] != L':') {
        throw AppError("invalid drive letter for volume identity", 1);
    }
    const std::wstring root = drive + L"\\";
    wchar_t buf[512] = {};
    if (!GetVolumeNameForVolumeMountPointW(root.c_str(), buf,
                                           static_cast<DWORD>(std::size(buf)))) {
        throw AppError(WideToUtf8(Win32ErrorText(L"query volume GUID for " + drive, GetLastError())));
    }
    return std::wstring(buf);
}

bool VolumeGuidMatches(const std::wstring& recorded, const std::wstring& current) {
    return !recorded.empty() && !current.empty() && _wcsicmp(recorded.c_str(), current.c_str()) == 0;
}

void CheckNtfsBootSector(const Bytes& sector, const std::wstring& drive) {
    if (sector.size() != kSectorSize) throw AppError("short volume sector read", 1);
    if (std::memcmp(sector.data() + 3, "NTFS    ", 8) != 0) {
        throw AppError(WideToUtf8(L"volume " + drive +
                                  L" does not present an NTFS boot sector at offset 0 (not patching)"));
    }
}

void CheckNtfsBootSectorFull(const Bytes& sector, const std::wstring& drive) {
    if (sector.size() < kSectorSize || sector.size() > kMaxBootSectorSize) {
        throw AppError("invalid NTFS boot sector size", 1);
    }
    if (std::memcmp(sector.data() + 3, "NTFS    ", 8) != 0) {
        throw AppError(WideToUtf8(L"volume " + drive +
                                  L" does not present a valid NTFS boot sector (not patching)"));
    }
    if (sector[510] != 0x55 || sector[511] != 0xAA) {
        throw AppError(WideToUtf8(L"volume " + drive +
                                  L" NTFS boot sector end signature is invalid (not patching)"));
    }
}

uint16_t ReadLe16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

uint64_t ReadLe64(const uint8_t* p) {
    uint64_t value = 0;
    for (size_t i = 0; i < 8; ++i) value |= static_cast<uint64_t>(p[i]) << (8 * i);
    return value;
}

bool IsValidNtfsSectorSize(uint64_t size) {
    return size == 512 || size == 1024 || size == 2048 || size == 4096;
}

bool IsPowerOfTwo(uint64_t value) { return value != 0 && (value & (value - 1)) == 0; }

struct NtfsBootGeometry {
    uint64_t bytesPerSector = 0;
    uint64_t totalSectors = 0;
    uint64_t backupSectorOffset = 0;
};

NtfsBootGeometry ParseNtfsBootGeometry(const Bytes& sector, const std::wstring& drive) {
    CheckNtfsBootSector(sector, drive);
    CheckNtfsBootSectorFull(sector, drive);
    NtfsBootGeometry geo;
    geo.bytesPerSector = ReadLe16(sector.data() + 0x0B);
    if (!IsValidNtfsSectorSize(geo.bytesPerSector)) {
        throw AppError(WideToUtf8(L"volume " + drive +
                                  L" has an unsupported NTFS bytes-per-sector geometry"));
    }
    const uint64_t sectorsPerCluster = sector[0x0D];
    if (!IsPowerOfTwo(sectorsPerCluster) || sectorsPerCluster > 128) {
        throw AppError(WideToUtf8(L"volume " + drive + L" has an invalid NTFS sectors-per-cluster value"));
    }
    geo.totalSectors = ReadLe64(sector.data() + 0x28);
    if (geo.totalSectors < 2ULL) {
        throw AppError(WideToUtf8(L"volume " + drive +
                                  L" NTFS total-sector count is too small for a backup boot sector"));
    }
    // NTFS places the backup boot sector in the final sector of the partition,
    // one sector past the BPB total-sector count (partition size = total*bps+bps
    // on real Windows volumes, including 512e/4Kn disks).
    if (geo.totalSectors > static_cast<uint64_t>(INT64_MAX) / geo.bytesPerSector) {
        throw AppError(WideToUtf8(L"volume " + drive + L" NTFS geometry overflows the seek range"));
    }
    geo.backupSectorOffset = geo.totalSectors * geo.bytesPerSector;
    if (geo.backupSectorOffset < geo.bytesPerSector ||
        geo.backupSectorOffset > static_cast<uint64_t>(INT64_MAX) - geo.bytesPerSector) {
        throw AppError(WideToUtf8(L"volume " + drive +
                                  L" NTFS backup boot-sector offset is out of range"));
    }
    return geo;
}

#ifndef FSCTL_ALLOW_EXTENDED_DASD_IO
#define FSCTL_ALLOW_EXTENDED_DASD_IO 0x00090083
#endif
constexpr DWORD kIoctlStorageQueryProperty = 0x002D1400;

DWORD QueryVolumePhysicalSectorSize(HANDLE h) {
    struct PropQuery {
        DWORD propertyId;
        DWORD queryType;
        DWORD additional[1];
    };
    PropQuery q{5, 0, {0}};  // StorageAccessAlignmentProperty, PropertyStandardQuery
    uint8_t out[32] = {};
    DWORD got = 0;
    if (!DeviceIoControl(h, kIoctlStorageQueryProperty, &q, sizeof(q), out, sizeof(out), &got,
                         nullptr) ||
        got < 24) {
        return 4096;
    }
    DWORD value = 0;
    std::memcpy(&value, out + 20, sizeof(value));  // BytesPerPhysicalSector
    if (value < 512 || value > 65536 || (value & (value - 1)) != 0) return 4096;
    return value;
}

HANDLE OpenVolumeIoHandle(const std::wstring& drive, bool write, std::wstring& path) {
    path = VolumeDevicePath(drive);
    HANDLE h = CreateFileW(path.c_str(), write ? (GENERIC_READ | GENERIC_WRITE) : GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open " + path, GetLastError())));
    }
    // The NTFS backup boot sector sits in the last physical sector of the
    // partition, beyond the mounted volume's exposed length on 4Kn/512e disks.
    // Extended DASD I/O lets the volume handle read/write that aligned block.
    DWORD ignored = 0;
    DeviceIoControl(h, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &ignored, nullptr);
    return h;
}

size_t VolumeIoBlockSpan(HANDLE h, size_t length) {
    size_t block = QueryVolumePhysicalSectorSize(h);
    while (block < length) block <<= 1;
    if (block < kSectorSize) block = kSectorSize;
    return block;
}

void VolumeIoRange(uint64_t offset, size_t length, size_t blockSpan, uint64_t& blockStart,
                   size_t& blockLength) {
    if (offset > static_cast<uint64_t>(INT64_MAX) ||
        static_cast<uint64_t>(length) > static_cast<uint64_t>(INT64_MAX) - offset) {
        throw AppError("volume read offset out of range", 1);
    }
    const uint64_t start = offset - (offset % blockSpan);
    const uint64_t end = offset + length;
    if (end > static_cast<uint64_t>(INT64_MAX) - blockSpan) {
        throw AppError("volume read offset out of range", 1);
    }
    const uint64_t readEnd = ((end + blockSpan - 1) / blockSpan) * blockSpan;
    if (readEnd < end || readEnd - start > 65536) {
        throw AppError("volume read range too large", 1);
    }
    blockStart = start;
    blockLength = static_cast<size_t>(readEnd - start);
}

void ApplySectorPatch(Bytes& sector, size_t offset, const Bytes& replacement) {
    if (offset > sector.size() || replacement.size() > sector.size() - offset) {
        throw AppError("volume patch out of range", 1);
    }
    std::copy(replacement.begin(), replacement.end(),
              sector.begin() + static_cast<std::ptrdiff_t>(offset));
}

void ValidateVolumeSizeMatchesGeometry(const std::wstring& drive, const NtfsBootGeometry& geo) {
    const std::wstring path = VolumeDevicePath(drive);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open " + path, GetLastError())));
    }
    LARGE_INTEGER size{};
    const BOOL ok = GetFileSizeEx(h, &size);
    CloseHandle(h);
    if (!ok || size.QuadPart <= 0) return;  // BPB geometry remains authoritative
    const uint64_t volumeBytes = static_cast<uint64_t>(size.QuadPart);
    const uint64_t expectedBytes = geo.totalSectors * geo.bytesPerSector;
    if (volumeBytes != expectedBytes && volumeBytes != expectedBytes + geo.bytesPerSector) {
        throw AppError(WideToUtf8(L"volume " + drive +
                                  L" size does not match its NTFS boot-sector geometry (not patching)"));
    }
}

Bytes ReadVolumeBytesAt(const std::wstring& drive, uint64_t offset, size_t length) {
    if (length == 0 || length > kMaxBootSectorSize) throw AppError("invalid volume read size", 1);
    std::wstring path;
    HANDLE h = OpenVolumeIoHandle(drive, false, path);
    Bytes out(length);
    try {
        const size_t blockSpan = VolumeIoBlockSpan(h, length);
        uint64_t blockStart = 0;
        size_t blockLength = 0;
        VolumeIoRange(offset, length, blockSpan, blockStart, blockLength);
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(blockStart);
        Bytes block(blockLength, 0);
        DWORD got = 0;
        if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) ||
            !ReadFile(h, block.data(), static_cast<DWORD>(blockLength), &got, nullptr) ||
            got != static_cast<DWORD>(blockLength)) {
            DWORD err = GetLastError();
            throw AppError(WideToUtf8(Win32ErrorText(L"read volume " + drive + L" sector", err)));
        }
        std::memcpy(out.data(), block.data() + static_cast<size_t>(offset - blockStart), length);
    } catch (...) {
        CloseHandle(h);
        throw;
    }
    CloseHandle(h);
    return out;
}

// Read one boot sector at sectorOffset, replace [patchOffset, patchOffset+size),
// write the full aligned physical block back, flush, then read back and verify.
// Works for 512-byte and 4Kn (up to 4096-byte) NTFS sectors and for the backup
// boot sector in the final partition physical sector.
Bytes PatchVolumeBootSectorAt(const std::wstring& drive, uint64_t sectorOffset, size_t sectorSize,
                              size_t patchOffset, const Bytes& replacement) {
    if (!IsValidNtfsSectorSize(sectorSize)) throw AppError("invalid NTFS boot sector size", 1);
    if (sectorOffset > static_cast<uint64_t>(INT64_MAX) ||
        sectorSize > static_cast<uint64_t>(INT64_MAX) - sectorOffset) {
        throw AppError("volume boot sector offset out of range", 1);
    }
    if (patchOffset > sectorSize || replacement.size() > sectorSize - patchOffset) {
        throw AppError("volume patch out of range", 1);
    }
    std::wstring path;
    HANDLE h = OpenVolumeIoHandle(drive, true, path);
    Bytes sector(sectorSize, 0);
    try {
        const size_t blockSpan = VolumeIoBlockSpan(h, sectorSize);
        uint64_t blockStart = 0;
        size_t blockLength = 0;
        VolumeIoRange(sectorOffset, sectorSize, blockSpan, blockStart, blockLength);
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(blockStart);
        Bytes block(blockLength, 0);
        DWORD got = 0;
        if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) ||
            !ReadFile(h, block.data(), static_cast<DWORD>(blockLength), &got, nullptr) ||
            got != static_cast<DWORD>(blockLength)) {
            DWORD err = GetLastError();
            throw AppError(WideToUtf8(Win32ErrorText(L"read boot sector of " + drive, err)));
        }
        const size_t slice = static_cast<size_t>(sectorOffset - blockStart);
        std::copy(block.begin() + static_cast<std::ptrdiff_t>(slice),
                  block.begin() + static_cast<std::ptrdiff_t>(slice + sectorSize), sector.begin());
        CheckNtfsBootSectorFull(sector, drive);
        ApplySectorPatch(sector, patchOffset, replacement);
        std::copy(sector.begin(), sector.end(), block.begin() + static_cast<std::ptrdiff_t>(slice));
        DWORD wrote = 0;
        if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) ||
            !WriteFile(h, block.data(), static_cast<DWORD>(blockLength), &wrote, nullptr) ||
            wrote != static_cast<DWORD>(blockLength)) {
            DWORD err = GetLastError();
            throw AppError(WideToUtf8(Win32ErrorText(L"write boot sector of " + drive, err)));
        }
        if (!FlushFileBuffers(h)) {
            DWORD err = GetLastError();
            throw AppError(WideToUtf8(Win32ErrorText(L"flush boot sector of " + drive, err)));
        }
        Bytes check(blockLength, 0);
        DWORD got2 = 0;
        if (!SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) ||
            !ReadFile(h, check.data(), static_cast<DWORD>(blockLength), &got2, nullptr) ||
            got2 != static_cast<DWORD>(blockLength)) {
            DWORD err = GetLastError();
            throw AppError(WideToUtf8(Win32ErrorText(L"verify boot sector of " + drive, err)));
        }
        if (check != block) throw AppError("volume boot sector read-back did not match write", 1);
    } catch (...) {
        CloseHandle(h);
        throw;
    }
    CloseHandle(h);
    return sector;
}

Bytes ReadVolumeSector(const std::wstring& drive) {
    return ReadVolumeBytesAt(drive, 0, kSectorSize);
}

// Primary-sector patch helper retained for old journal records: offsets are
// relative to the start of the primary VBR, which is still at offset 0.
Bytes PatchVolumeBytes(const std::wstring& drive, size_t offset, const Bytes& replacement) {
    if (offset > kSectorSize || replacement.size() > kSectorSize - offset) {
        throw AppError("volume patch out of range", 1);
    }
    Bytes primary = ReadVolumeSector(drive);
    CheckNtfsBootSector(primary, drive);
    const uint64_t bps = ReadLe16(primary.data() + 0x0B);
    if (!IsValidNtfsSectorSize(bps)) throw AppError("invalid NTFS bytes-per-sector geometry", 1);
    return PatchVolumeBootSectorAt(drive, 0, static_cast<size_t>(bps), offset, replacement);
}

Bytes ReadVolumeGeometrySector(const std::wstring& drive, NtfsBootGeometry* geometry) {
    Bytes primary = ReadVolumeSector(drive);
    NtfsBootGeometry geo = ParseNtfsBootGeometry(primary, drive);
    ValidateVolumeSizeMatchesGeometry(drive, geo);
    if (geometry != nullptr) *geometry = geo;
    return primary;
}

Bytes PatchVolumeBootSectorSerial(const std::wstring& drive, uint64_t sectorOffset, size_t sectorSize,
                                  const Bytes& serial) {
    if (serial.size() != kSerialLen) throw AppError("serial must be 8 bytes", 1);
    Bytes sector = PatchVolumeBootSectorAt(drive, sectorOffset, sectorSize, kSerialOffset, serial);
    if (std::memcmp(sector.data() + kSerialOffset, serial.data(), kSerialLen) != 0) {
        throw AppError("volume boot sector serial verification failed", 1);
    }
    return sector;
}

void PatchVolumeSerial(const std::wstring& drive, uint64_t bytesPerSector, uint64_t backupSectorOffset,
                       const Bytes& serial) {
    if (serial.size() != kSerialLen) throw AppError("serial must be 8 bytes", 1);
    const size_t bps = static_cast<size_t>(bytesPerSector);
    PatchVolumeBootSectorSerial(drive, 0, bps, serial);
    PatchVolumeBootSectorSerial(drive, backupSectorOffset, bps, serial);
    // Independent post-write verification of both copies on the volume.
    const Bytes primary = ReadVolumeBytesAt(drive, 0, bps);
    const Bytes backup = ReadVolumeBytesAt(drive, backupSectorOffset, bps);
    CheckNtfsBootSectorFull(primary, drive);
    CheckNtfsBootSectorFull(backup, drive);
    if (std::memcmp(primary.data() + kSerialOffset, serial.data(), kSerialLen) != 0 ||
        std::memcmp(backup.data() + kSerialOffset, serial.data(), kSerialLen) != 0) {
        throw AppError("volume primary/backup boot sector serial verification failed", 1);
    }
}

void RestoreVolumeBackupSerial(const std::wstring& drive, uint64_t backupSectorOffset, const Bytes& serial) {
    if (serial.size() != kSerialLen) throw AppError("serial must be 8 bytes", 1);
    NtfsBootGeometry geo{};
    ReadVolumeGeometrySector(drive, &geo);
    if (backupSectorOffset != geo.backupSectorOffset) {
        throw AppError("volume backup boot-sector geometry changed since apply; not restoring");
    }
    PatchVolumeBootSectorSerial(drive, geo.backupSectorOffset, static_cast<size_t>(geo.bytesPerSector), serial);
}

// ---------------------------------------------------------------------------
// Network helpers: default route + IPv4/IPv6 neighbor table
// ---------------------------------------------------------------------------

uint32_t IpToNetwork(const std::wstring& ip) {
    in_addr addr{};
    if (InetPtonW(AF_INET, ip.c_str(), &addr) != 1) throw AppError("invalid IPv4 address", 1);
    return addr.S_un.S_addr;
}

std::wstring NetworkToIp(uint32_t networkOrder) {
    in_addr addr{};
    addr.S_un.S_addr = networkOrder;
    wchar_t buf[64] = {};
    if (InetNtopW(AF_INET, &addr, buf, std::size(buf)) == nullptr) {
        throw AppError("InetNtopW failed", 1);
    }
    return std::wstring(buf);
}

std::wstring NetworkToIp6(const in6_addr& addr) {
    wchar_t buf[96] = {};
    if (InetNtopW(AF_INET6, &addr, buf, std::size(buf)) == nullptr) {
        throw AppError("InetNtopW IPv6 failed", 1);
    }
    return std::wstring(buf);
}

uint16_t GatewayFamilyFromText(const std::wstring& gateway) {
    return gateway.find(L':') != std::wstring::npos ? AF_INET6 : AF_INET;
}

bool ValidateGatewayAddress(uint16_t family, const std::wstring& gateway) {
    if (family == AF_INET) {
        in_addr addr{};
        return InetPtonW(AF_INET, gateway.c_str(), &addr) == 1;
    }
    if (family == AF_INET6) {
        in6_addr addr{};
        return InetPtonW(AF_INET6, gateway.c_str(), &addr) == 1;
    }
    return false;
}

bool IsUnspecifiedIn6(const in6_addr& addr) {
    for (size_t i = 0; i < sizeof(addr); ++i) {
        if (reinterpret_cast<const uint8_t*>(&addr)[i] != 0) return false;
    }
    return true;
}

struct RouteInfo {
    bool found = false;
    uint16_t family = AF_INET;
    uint32_t ifIndex = 0;
    std::wstring gateway;
    ULONG metric = 0;
};

RouteInfo FindDefaultRoute(uint16_t family = AF_INET) {
    RouteInfo best;
    best.family = family;
    PMIB_IPFORWARD_TABLE2 table = nullptr;
    DWORD rc = GetIpForwardTable2(family, &table);
    if (rc != NO_ERROR) {
        throw AppError(WideToUtf8(Win32ErrorText(L"GetIpForwardTable2", rc)));
    }
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IPFORWARD_ROW2& row = table->Table[i];
        if (row.DestinationPrefix.Prefix.si_family != family) continue;
        if (row.NextHop.si_family != family) continue;
        if (row.DestinationPrefix.PrefixLength != 0) continue;
        if (row.InterfaceIndex == 0) continue;
        std::wstring gateway;
        if (family == AF_INET) {
            if (row.NextHop.Ipv4.sin_addr.S_un.S_addr == 0) continue;
            gateway = NetworkToIp(row.NextHop.Ipv4.sin_addr.S_un.S_addr);
        } else if (family == AF_INET6) {
            if (IsUnspecifiedIn6(row.NextHop.Ipv6.sin6_addr)) continue;
            gateway = NetworkToIp6(row.NextHop.Ipv6.sin6_addr);
        } else {
            continue;
        }
        if (!best.found || row.Metric < best.metric) {
            best.found = true;
            best.ifIndex = static_cast<uint32_t>(row.InterfaceIndex);
            best.gateway = gateway;
            best.metric = row.Metric;
        }
    }
    if (table != nullptr) FreeMibTable(table);
    return best;
}

struct NeighborInfo {
    bool found = false;
    NL_NEIGHBOR_STATE state = NlnsUnreachable;
    Mac6 mac{};
};

NeighborInfo QueryNeighbor(uint32_t ifIndex, const std::wstring& ip, uint16_t family = AF_INET) {
    NeighborInfo out;
    in_addr target4{};
    in6_addr target6{};
    if (family == AF_INET) {
        target4.S_un.S_addr = IpToNetwork(ip);
    } else if (family == AF_INET6) {
        if (InetPtonW(AF_INET6, ip.c_str(), &target6) != 1) {
            throw AppError("invalid IPv6 address", 1);
        }
    } else {
        throw AppError("unsupported address family", 1);
    }
    PMIB_IPNET_TABLE2 table = nullptr;
    DWORD rc = GetIpNetTable2(family, &table);
    if (rc != NO_ERROR) throw AppError(WideToUtf8(Win32ErrorText(L"GetIpNetTable2", rc)));
    for (ULONG i = 0; i < table->NumEntries; ++i) {
        const MIB_IPNET_ROW2& row = table->Table[i];
        if (row.Address.si_family != family) continue;
        if (static_cast<uint32_t>(row.InterfaceIndex) != ifIndex) continue;
        if (family == AF_INET) {
            if (row.Address.Ipv4.sin_addr.S_un.S_addr != target4.S_un.S_addr) continue;
        } else {
            if (std::memcmp(&row.Address.Ipv6.sin6_addr, &target6, sizeof(target6)) != 0) continue;
        }
        if (row.PhysicalAddressLength != 6) continue;
        out.found = true;
        out.state = row.State;
        std::memcpy(out.mac.data(), row.PhysicalAddress, 6);
        break;
    }
    if (table != nullptr) FreeMibTable(table);
    return out;
}

std::wstring NeighborStateName(NL_NEIGHBOR_STATE state) {
    switch (state) {
        case NlnsUnreachable: return L"Unreachable";
        case NlnsIncomplete: return L"Incomplete";
        case NlnsProbe: return L"Probe";
        case NlnsDelay: return L"Delay";
        case NlnsStale: return L"Stale";
        case NlnsReachable: return L"Reachable";
        case NlnsPermanent: return L"Permanent";
        default: return L"Unknown(" + std::to_wstring(static_cast<int>(state)) + L")";
    }
}

MIB_IPNET_ROW2 MakeNeighborRow(uint32_t ifIndex, const std::wstring& ip, const Mac6& mac,
                               uint16_t family = AF_INET) {
    MIB_IPNET_ROW2 row{};
    if (family == AF_INET) {
        row.Address.si_family = AF_INET;
        row.Address.Ipv4.sin_family = AF_INET;
        row.Address.Ipv4.sin_addr.S_un.S_addr = IpToNetwork(ip);
    } else if (family == AF_INET6) {
        row.Address.si_family = AF_INET6;
        row.Address.Ipv6.sin6_family = AF_INET6;
        row.Address.Ipv6.sin6_scope_id = static_cast<ULONG>(ifIndex);
        if (InetPtonW(AF_INET6, ip.c_str(), &row.Address.Ipv6.sin6_addr) != 1) {
            throw AppError("invalid IPv6 address", 1);
        }
    } else {
        throw AppError("unsupported address family", 1);
    }
    row.InterfaceIndex = static_cast<NET_IFINDEX>(ifIndex);
    row.PhysicalAddressLength = 6;
    std::memcpy(row.PhysicalAddress, mac.data(), 6);
    row.State = NlnsPermanent;
    return row;
}

bool TriggerGatewayArp(uint32_t ifIndex, const std::wstring& gateway, Mac6* resolved) {
    (void)ifIndex;
    ULONG macBuf[2] = {0, 0};
    ULONG len = 6;
    DWORD arp = SendARP(static_cast<ULONG>(IpToNetwork(gateway)), 0, macBuf, &len);
    if (arp == NO_ERROR && len == 6) {
        if (resolved != nullptr) {
            const uint8_t* bytes = reinterpret_cast<const uint8_t*>(macBuf);
            std::memcpy(resolved->data(), bytes, 6);
        }
        return true;
    }
    return false;
}

bool TriggerGatewayNeighbor(uint16_t family, uint32_t ifIndex, const std::wstring& gateway,
                            Mac6* resolved) {
    if (family == AF_INET) return TriggerGatewayArp(ifIndex, gateway, resolved);
    if (family != AF_INET6) return false;
    try {
        MIB_IPNET_ROW2 row = MakeNeighborRow(ifIndex, gateway, Mac6{}, family);
        row.PhysicalAddressLength = 0;
        row.State = NlnsUnreachable;
        const DWORD rc = ResolveIpNetEntry2(&row, nullptr);
        if (rc != NO_ERROR) return false;
        NeighborInfo n = QueryNeighbor(ifIndex, gateway, family);
        if (n.found) {
            if (resolved != nullptr) *resolved = n.mac;
            return true;
        }
        if (row.PhysicalAddressLength == 6) {
            if (resolved != nullptr) std::memcpy(resolved->data(), row.PhysicalAddress, 6);
            return true;
        }
    } catch (const std::exception&) {
    }
    return false;
}

// Delete only the gateway neighbor entry (never flush the whole interface
// neighbor cache, which can disrupt active connections). Falls back to a
// neighbor resolution probe so a failed replace leaves a dynamic entry behind.
bool DeleteGatewayNeighborEntry(uint32_t ifIndex, const std::wstring& gateway, const Mac6& mac,
                                uint16_t family = AF_INET) {
    MIB_IPNET_ROW2 row = MakeNeighborRow(ifIndex, gateway, mac, family);
    DWORD del = DeleteIpNetEntry2(&row);
    return del == NO_ERROR || del == ERROR_NOT_FOUND || del == ERROR_FILE_NOT_FOUND;
}

void AddStaticGatewayNeighbor(uint32_t ifIndex, const std::wstring& gateway, const Mac6& mac,
                              uint16_t family = AF_INET) {
    // Safe replace: remove only the gateway row if present, then create the
    // permanent spoofed row. No whole-table flush / adapter reset is issued.
    NeighborInfo cur = QueryNeighbor(ifIndex, gateway, family);
    if (cur.found) {
        (void)DeleteGatewayNeighborEntry(ifIndex, gateway, cur.mac, family);
    }
    MIB_IPNET_ROW2 row = MakeNeighborRow(ifIndex, gateway, mac, family);
    DWORD rc = CreateIpNetEntry2(&row);
    if (rc == ERROR_OBJECT_ALREADY_EXISTS || rc == ERROR_FILE_EXISTS) {
        NeighborInfo again = QueryNeighbor(ifIndex, gateway, family);
        if (again.found) (void)DeleteGatewayNeighborEntry(ifIndex, gateway, again.mac, family);
        rc = CreateIpNetEntry2(&row);
    }
    if (rc != NO_ERROR) {
        // Safe fallback: restore a dynamic gateway entry by neighbor probing.
        (void)TriggerGatewayNeighbor(family, ifIndex, gateway, nullptr);
        throw AppError(WideToUtf8(Win32ErrorText(L"CreateIpNetEntry2", rc)));
    }
}

// Remove our static spoofed entry (if present), then trigger neighbor
// resolution of the real gateway so a dynamic entry comes back. Only deletes
// when the cached entry is actually our permanent spoof (never deletes an
// unrelated entry or flushes the whole neighbor table).
void RemoveStaticGatewayNeighbor(uint32_t ifIndex, const std::wstring& gateway, const Mac6& mac,
                                 std::wstring* note, uint16_t family = AF_INET) {
    NeighborInfo cur = QueryNeighbor(ifIndex, gateway, family);
    // Only delete our exact permanent spoof row; never remove an unrelated
    // dynamic/static gateway entry if apply was skipped or nobody installed it.
    if (cur.found && cur.state == NlnsPermanent && cur.mac == mac) {
        MIB_IPNET_ROW2 delRow = MakeNeighborRow(ifIndex, gateway, mac, family);
        DWORD del = DeleteIpNetEntry2(&delRow);
        if (del != NO_ERROR && del != ERROR_NOT_FOUND && del != ERROR_FILE_NOT_FOUND) {
            if (note != nullptr) {
                *note += L" DeleteIpNetEntry2=" + Win32Message(del) + L";";
            }
        }
    } else {
        if (note != nullptr) *note += L" spoof_entry_not_present=True;";
    }
    if (TriggerGatewayNeighbor(family, ifIndex, gateway, nullptr)) {
        if (note != nullptr) *note += L" gateway_neighbor_reresolved=True;";
    } else if (note != nullptr) {
        *note += L" gateway_neighbor_reresolved=False (entry re-resolves on traffic);";
    }
}

// Restore an original permanent neighbor entry exactly when apply captured one.
bool RestoreStaticGatewayNeighbor(uint32_t ifIndex, const std::wstring& gateway, const Mac6& mac,
                                  std::wstring* note, uint16_t family = AF_INET) {
    NeighborInfo cur = QueryNeighbor(ifIndex, gateway, family);
    if (cur.found) (void)DeleteGatewayNeighborEntry(ifIndex, gateway, cur.mac, family);
    MIB_IPNET_ROW2 row = MakeNeighborRow(ifIndex, gateway, mac, family);
    DWORD rc = CreateIpNetEntry2(&row);
    if (rc != NO_ERROR) {
        (void)TriggerGatewayNeighbor(family, ifIndex, gateway, nullptr);
        if (note != nullptr) *note += L" original_static_restore=" + Win32Message(rc) + L";";
        return false;
    }
    if (note != nullptr) *note += L" original_static_restored=True;";
    return true;
}

Bytes EncodeArpOriginal(bool found, NL_NEIGHBOR_STATE state, const Mac6& mac) {
    if (!found) return Bytes();
    Bytes out(7, 0);
    out[0] = static_cast<uint8_t>(static_cast<int>(state) & 0xFF);
    std::copy(mac.begin(), mac.end(), out.begin() + 1);
    return out;
}

bool DecodeArpOriginal(const Bytes& data, bool& found, NL_NEIGHBOR_STATE& state, Mac6& mac) {
    found = false;
    if (data.size() != 7) return false;
    found = true;
    state = static_cast<NL_NEIGHBOR_STATE>(data[0]);
    std::copy(data.begin() + 1, data.begin() + 7, mac.begin());
    return true;
}

// ---------------------------------------------------------------------------
// Journal (tab-separated, hex-encoded original data)
// ---------------------------------------------------------------------------

enum class RecKind { Reg, Volume, VolumeBackup, Arp, KeyTree, File };

struct JournalRec {
    RecKind kind = RecKind::Reg;
    std::wstring a;  // reg: subkey       volume: drive   arp: ifIndex   file: absolute path
    std::wstring b;  // reg: value name   volume: offset  volume-backup: absolute sector offset
                     //                   arp: gateway IP                 file: old
    std::wstring c;  // reg: type|ABSENT  volume/backup: length  arp: spoof MAC file: PRESENT|ABSENT
    Bytes data;      // reg: old bytes    volume/backup: old serial bytes   file: old bytes
    std::wstring d;  // volume/backup: stable volume GUID path recorded at apply (v4.5.20)
};

struct JournalFile {
    std::wstring seed;
    std::vector<JournalRec> recs;
    // v4.5.19 optional header comment: "# tpm-layer active" (default apply) or
    // "# tpm-layer skipped" (--skip-tpm / --skip-registry). Legacy journals
    // lack this marker; scrub-net then infers from Endorsement records.
    bool tpmLayerKnown = false;
    bool tpmLayerActive = false;
    bool productKeysActive = false;
    bool sppTokensActive = false;
    bool machineSidActive = false;
};

std::string CheckedField(const std::wstring& text) {
    if (text.find_first_of(L"\t\r\n") != std::wstring::npos) {
        throw AppError("journal field contains a tab or newline", 1);
    }
    return WideToUtf8(text);
}

// Journal v2: originals are stored XOR-obfuscated (keystream chained from
// SHA-256("hwidlab/journal/v2/" + seed)) and base64-encoded so a plain string
// scan of C:\ProgramData\Microsoft\Windows\CacheData does not reveal the original identifiers.
std::string JournalXor(const std::string& seed, std::string data) {
    Hash32 key = Sha256("hwidlab/journal/v2/" + seed);
    size_t pos = 0;
    while (pos < data.size()) {
        for (size_t i = 0; i < key.size() && pos < data.size(); ++i, ++pos) {
            data[pos] = static_cast<char>(data[pos] ^ key[i]);
        }
        if (pos < data.size()) {
            const std::string prev(reinterpret_cast<const char*>(key.data()), key.size());
            key = Sha256(prev);
        }
    }
    return data;
}

std::string JournalBase64(const std::string& data) {
    DWORD chars = 0;
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(data.data()), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &chars)) {
        throw AppError("journal base64 encode failed", 1);
    }
    std::string out(chars, '\0');
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(data.data()), static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &out[0], &chars)) {
        throw AppError("journal base64 encode failed", 1);
    }
    out.resize(chars);
    while (!out.empty() && (out.back() == '\0' || out.back() == '\r' || out.back() == '\n')) out.pop_back();
    return out;
}

std::string JournalUnbase64(const std::string& text) {
    DWORD bytes = 0;
    if (!CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64, nullptr, &bytes,
                              nullptr, nullptr)) {
        throw AppError("journal base64 decode failed", 1);
    }
    std::string out(bytes, '\0');
    if (!CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64,
                              reinterpret_cast<BYTE *>(&out[0]), &bytes, nullptr, nullptr)) {
        throw AppError("journal base64 decode failed", 1);
    }
    out.resize(bytes);
    return out;
}

// Journal v3: the complete v2 text (XOR body + seed header) is wrapped with
// Windows DPAPI at machine scope. Without this machine's DPAPI key the file
// cannot be decoded even though the seed is present on the machine.
static const char kJournalV3Magic[] = "# win-state journal v3";
static const char kJournalV3MagicLegacy[] = "# hwidctl journal v3";  // pre-rename journals
static const char kJournalV3MagicLegacy2[] = "# cfgctl journal v3";  // v5.0.1 legacy journal
std::string JournalProtect(const std::string& plain, bool* ok) {
    static const char kEntropy[] = "hwidlab/journal/v3";
    DATA_BLOB in, out, ent;
    in.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(plain.data()));
    in.cbData = static_cast<DWORD>(plain.size());
    ent.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    ent.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);
    if (!CryptProtectData(&in, L"state store", &ent, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        if (ok) *ok = false;
        return std::string();
    }
    std::string r(reinterpret_cast<const char*>(out.pbData), out.cbData);
    LocalFree(out.pbData);
    if (ok) *ok = true;
    return r;
}
std::string JournalUnprotect(const std::string& enc, bool* ok) {
    static const char kEntropy[] = "hwidlab/journal/v3";
    DATA_BLOB in, out, ent;
    in.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(enc.data()));
    in.cbData = static_cast<DWORD>(enc.size());
    ent.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    ent.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        if (ok) *ok = false;
        return std::string();
    }
    std::string r(reinterpret_cast<const char*>(out.pbData), out.cbData);
    LocalFree(out.pbData);
    if (ok) *ok = true;
    return r;
}

std::string JournalEncode(const std::wstring& seed, const std::vector<JournalRec>& recs,
                          int tpmLayer = -1, bool productKeysActive = false,
                          bool sppTokensActive = false, bool machineSidActive = false) {
    const std::string seedUtf8 = WideToUtf8(seed);
    std::string body;
    for (const JournalRec& rec : recs) {
        const char* kind = "reg";
        if (rec.kind == RecKind::Volume) kind = "volume";
        if (rec.kind == RecKind::VolumeBackup) kind = "volume-backup";
        if (rec.kind == RecKind::Arp) kind = "arp";
        if (rec.kind == RecKind::KeyTree) kind = "keytree";
        if (rec.kind == RecKind::File) kind = "file";
        body += kind;
        body += "\t" + CheckedField(rec.a);
        body += "\t" + CheckedField(rec.b);
        body += "\t" + CheckedField(rec.c);
        body += "\t" + HexEncode(rec.data);
        if ((rec.kind == RecKind::Volume || rec.kind == RecKind::VolumeBackup) && !rec.d.empty()) {
            body += "\t" + CheckedField(rec.d);
        }
        body += "\n";
    }
    std::string v2 = "# win-state journal v2\n";
    v2 += "# seedv2 " + SeedTokenEncode(seed) + "\n";
    if (tpmLayer == 1) v2 += "# tpm-layer active\n";
    else if (tpmLayer == 0) v2 += "# tpm-layer skipped\n";
    if (productKeysActive) v2 += "# activation-product-keys active\n";
    if (sppTokensActive) v2 += "# spp-tokens active\n";
    if (machineSidActive) v2 += "# machine-sid active\n";
    v2 += JournalBase64(JournalXor(seedUtf8, body)) + "\n";
    bool ok = false;
    const std::string prot = JournalProtect(v2, &ok);
    if (ok && !prot.empty()) {
        return std::string(kJournalV3Magic) + "\n" + JournalBase64(prot) + "\n";
    }
    return v2;
}

std::vector<std::string> SplitTabs(const std::string& line) {
    std::vector<std::string> fields;
    size_t start = 0;
    for (;;) {
        size_t pos = line.find('\t', start);
        if (pos == std::string::npos) {
            fields.push_back(line.substr(start));
            break;
        }
        fields.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return fields;
}

JournalFile JournalDecodeV1(const std::string& text) {
    JournalFile out;
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size()) {
        size_t pos = text.find('\n', start);
        std::string line = (pos == std::string::npos) ? text.substr(start) : text.substr(start, pos - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    if (lines.empty() || (lines[0] != kJournalMagic && lines[0] != kJournalMagicLegacy && lines[0] != kJournalMagicLegacy2)) throw AppError("journal magic header missing", 1);
    for (size_t i = 1; i < lines.size(); ++i) {
        const std::string& line = lines[i];
        if (line.empty()) continue;
        if (line[0] == '#') {
            const std::string prefix = "# seed ";
            const std::string prefixV2 = "# seedv2 ";
            if (line.compare(0, prefixV2.size(), prefixV2) == 0) {
                if (!SeedTokenDecode(line.substr(prefixV2.size()), &out.seed)) {
                    throw AppError("journal has an invalid seed header", 1);
                }
            } else if (line.compare(0, prefix.size(), prefix) == 0) {
                try {
                    out.seed = Utf8ToWide(BytesToString(HexDecode(line.substr(prefix.size()))));
                } catch (const std::exception&) {
                    throw AppError("journal has an invalid seed header", 1);
                }
            } else if (line == "# tpm-layer active") {
                out.tpmLayerKnown = true;
                out.tpmLayerActive = true;
            } else if (line == "# tpm-layer skipped") {
                out.tpmLayerKnown = true;
                out.tpmLayerActive = false;
            } else if (line == "# activation-product-keys active") {
                out.productKeysActive = true;
            } else if (line == "# spp-tokens active") {
                out.sppTokensActive = true;
            } else if (line == "# machine-sid active") {
                out.machineSidActive = true;
            }
            continue;
        }
        std::vector<std::string> f = SplitTabs(line);
        if (f.size() != 5 && f.size() != 6) throw AppError("journal record does not have 5 fields", 1);
        JournalRec rec;
        if (f[0] == "reg") {
            rec.kind = RecKind::Reg;
        } else if (f[0] == "volume") {
            rec.kind = RecKind::Volume;
        } else if (f[0] == "volume-backup") {
            rec.kind = RecKind::VolumeBackup;
        } else if (f[0] == "arp") {
            rec.kind = RecKind::Arp;
        } else if (f[0] == "keytree") {
            rec.kind = RecKind::KeyTree;
        } else if (f[0] == "file") {
            rec.kind = RecKind::File;
        } else {
            throw AppError("journal record has an unknown kind", 1);
        }
        try {
            rec.a = Utf8ToWide(f[1]);
            rec.b = Utf8ToWide(f[2]);
            rec.c = Utf8ToWide(f[3]);
            rec.data = HexDecode(f[4]);
            if (f.size() == 6) {
                if (rec.kind != RecKind::Volume && rec.kind != RecKind::VolumeBackup) {
                    throw AppError("journal record has an unexpected extra field", 1);
                }
                rec.d = Utf8ToWide(f[5]);
            }
            if (rec.kind == RecKind::File && rec.b != L"PRESENT" && rec.b != L"ABSENT" &&
                rec.b != L"BACKUP") {
                throw AppError("journal file record has an invalid state", 1);
            }
        } catch (const AppError&) {
            throw;
        } catch (const std::exception&) {
            throw AppError("journal record has invalid text", 1);
        }
        out.recs.push_back(std::move(rec));
    }
    return out;
}

JournalFile JournalDecode(const std::string& text) {
    // v3 container: "# cfgctl journal v3" / <base64 DPAPI blob of the v2 text>
    const bool isV3 = text.compare(0, sizeof(kJournalV3Magic) - 1, kJournalV3Magic) == 0 ||
                      text.compare(0, sizeof(kJournalV3MagicLegacy) - 1, kJournalV3MagicLegacy) == 0 ||
                      text.compare(0, sizeof(kJournalV3MagicLegacy2) - 1, kJournalV3MagicLegacy2) == 0;
    if (isV3) {
        size_t p1 = text.find('\n');
        std::string blob;
        if (p1 != std::string::npos) {
            for (char c : text.substr(p1 + 1)) {
                if (c != '\r' && c != '\n' && c != ' ' && c != '\t') blob.push_back(c);
            }
        }
        if (blob.empty()) throw AppError("journal v3 truncated", 1);
        bool ok = false;
        const std::string inner = JournalUnprotect(JournalUnbase64(blob), &ok);
        if (!ok) throw AppError("journal v3 DPAPI decrypt failed (journal was created on another machine?)", 1);
        return JournalDecode(inner);
    }
    // v2 container: "# cfgctl journal v2" / "# seed <hex>" / optional
    // "# tpm-layer ..." comment / <base64 blob (possibly line-wrapped)>
    const std::string v2magic = "# win-state journal v2";
    const std::string v2magicLegacy = "# hwidctl journal v2";
    const std::string v2magicLegacy2 = "# cfgctl journal v2";
    if (text.compare(0, v2magic.size(), v2magic) == 0 ||
        text.compare(0, v2magicLegacy.size(), v2magicLegacy) == 0 ||
        text.compare(0, v2magicLegacy2.size(), v2magicLegacy2) == 0) {
        size_t p1 = text.find('\n');
        if (p1 == std::string::npos) throw AppError("journal v2 truncated", 1);
        const std::string prefix = "# seed ";
        const std::string prefixV2 = "# seedv2 ";
        std::string seedHeader;
        bool seedIsV2 = false;
        std::string extraHeaders;
        std::string blob;
        bool inBlob = false;
        size_t pos = p1 + 1;
        while (pos <= text.size()) {
            size_t eol = text.find('\n', pos);
            std::string line = (eol == std::string::npos) ? text.substr(pos) : text.substr(pos, eol - pos);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!inBlob && !line.empty() && line[0] == '#') {
                if (line.compare(0, prefixV2.size(), prefixV2) == 0) {
                    seedHeader = line.substr(prefixV2.size());
                    seedIsV2 = true;
                } else if (line.compare(0, prefix.size(), prefix) == 0) {
                    seedHeader = line.substr(prefix.size());
                    seedIsV2 = false;
                } else if (line == "# tpm-layer active" || line == "# tpm-layer skipped" ||
                           line == "# activation-product-keys active" ||
                           line == "# spp-tokens active" || line == "# machine-sid active") {
                    extraHeaders += line + "\n";
                }
            } else {
                inBlob = true;
                for (char c : line) {
                    if (c != '\r' && c != '\n' && c != ' ' && c != '\t') blob.push_back(c);
                }
            }
            if (eol == std::string::npos) break;
            pos = eol + 1;
        }
        if (seedHeader.empty()) throw AppError("journal v2 seed header missing", 1);
        std::string seedUtf8;
        if (seedIsV2) {
            std::wstring seedW;
            if (!SeedTokenDecode(seedHeader, &seedW)) throw AppError("journal has an invalid seed header", 1);
            seedUtf8 = WideToUtf8(seedW);
        } else {
            seedUtf8 = BytesToString(HexDecode(seedHeader));
        }
        const std::string body = JournalXor(seedUtf8, JournalUnbase64(blob));
        std::string v1Header = std::string(kJournalMagic) + "\n# seed " +
                               HexEncode(StringToBytes(seedUtf8)) + "\n";
        std::string decodeV1 = v1Header + extraHeaders + body;
        WipeText(seedUtf8);
        return JournalDecodeV1(decodeV1);
    }
    return JournalDecodeV1(text);
}

bool FileExists(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

// Read a regular file as raw bytes with a bounded size (journal file records
// are DPAPI-protected; measured-boot logs are small but cap defensively).
bool ReadFileBytes(const std::wstring& path, Bytes& out, size_t maxBytes = 16u * 1024u * 1024u) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > static_cast<uint64_t>(maxBytes)) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(size.QuadPart));
    size_t pos = 0;
    while (pos < out.size()) {
        DWORD got = 0;
        if (!ReadFile(h, out.data() + pos, static_cast<DWORD>(out.size() - pos), &got, nullptr)) {
            CloseHandle(h);
            return false;
        }
        if (got == 0) break;
        pos += got;
    }
    CloseHandle(h);
    out.resize(pos);
    return true;
}

bool WriteFileBytesFlushed(const std::wstring& path, const Bytes& data) {
    // Ensure the parent directory exists (measured-boot logs dir may have been
    // recreated/removed between apply and restore).
    const size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos && slash > 2) {
        const std::wstring dir = path.substr(0, slash);
        if (!CreateDirectoryW(dir.c_str(), nullptr)) {
            DWORD err = GetLastError();
            if (err != ERROR_ALREADY_EXISTS) return false;
        }
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    BOOL ok = data.empty() ? TRUE : WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &wrote, nullptr);
    if (!ok || (!data.empty() && static_cast<size_t>(wrote) != data.size())) {
        CloseHandle(h);
        return false;
    }
    ok = FlushFileBuffers(h);
    CloseHandle(h);
    return ok != FALSE;
}

std::wstring ReadStdinLineWide() {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE || h == nullptr) return std::wstring();
    std::string bytes;
    char buf[256];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf, sizeof(buf), &got, nullptr) || got == 0) break;
        bytes.append(buf, got);
        if (bytes.size() >= 258 || bytes.find('\n') != std::string::npos) break;
    }
    while (!bytes.empty() && (bytes.back() == '\n' || bytes.back() == '\r' || bytes.back() == ' ' || bytes.back() == '\t')) bytes.pop_back();
    while (!bytes.empty() && (bytes.front() == ' ' || bytes.front() == '\t' || bytes.front() == '\r' || bytes.front() == '\n')) bytes.erase(bytes.begin());
    std::wstring out = Utf8ToWide(bytes);
    if (!bytes.empty()) SecureZeroMemory(&bytes[0], bytes.size());
    return out;
}

std::string ReadTextFile(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open " + path, GetLastError())));
    }
    std::string out;
    char buf[4096];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf, static_cast<DWORD>(sizeof(buf)), &got, nullptr)) {
            DWORD err = GetLastError();
            CloseHandle(h);
            throw AppError(WideToUtf8(Win32ErrorText(L"read " + path, err)));
        }
        if (got == 0) break;
        out.append(buf, got);
    }
    CloseHandle(h);
    return out;
}

void WriteTextFileFlushed(const std::wstring& path, const std::string& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw AppError(WideToUtf8(Win32ErrorText(L"create " + path, GetLastError())));
    }
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, text.data(), static_cast<DWORD>(text.size()), &wrote, nullptr);
    DWORD err = GetLastError();
    if (!ok || wrote != text.size()) {
        CloseHandle(h);
        throw AppError(WideToUtf8(Win32ErrorText(L"write " + path, err)));
    }
    if (!FlushFileBuffers(h)) {
        err = GetLastError();
        CloseHandle(h);
        throw AppError(WideToUtf8(Win32ErrorText(L"flush " + path, err)));
    }
    CloseHandle(h);
}

std::string Sha256HexBytes(const Bytes& data) {
    const Hash32 h = data.empty()
                         ? Sha256(std::string())
                         : Sha256(std::string(reinterpret_cast<const char*>(data.data()), data.size()));
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : h) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

// Best-effort SCM control for sppsvc around token-store file writes/restores.
// Returns false only when the service exists but could not reach the desired
// state; absent service (e.g. stripped OS) is a clean success.
bool SppServiceState(bool& running) {
    running = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return true;
    SC_HANDLE svc = OpenServiceW(scm, L"sppsvc", SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return err == ERROR_SERVICE_DOES_NOT_EXIST || err == ERROR_ACCESS_DENIED;
    }
    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    const bool ok = QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                         reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) != 0;
    if (ok) running = ssp.dwCurrentState == SERVICE_RUNNING;
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool SetSppServiceRunning(bool run) {
    bool running = false;
    if (!SppServiceState(running)) return false;
    if (running == run) return true;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"sppsvc", SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        return err == ERROR_SERVICE_DOES_NOT_EXIST || err == ERROR_ACCESS_DENIED;
    }
    bool ok = true;
    if (run) {
        if (!StartServiceW(svc, 0, nullptr)) {
            const DWORD err = GetLastError();
            if (err != ERROR_SERVICE_ALREADY_RUNNING) ok = false;
        }
    } else {
        SERVICE_STATUS st{};
        if (!ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
            const DWORD err = GetLastError();
            if (err != ERROR_SERVICE_NOT_ACTIVE) ok = false;
        }
    }
    if (ok) {
        const DWORD want = run ? SERVICE_RUNNING : SERVICE_STOPPED;
        for (int i = 0; i < 150; ++i) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD needed = 0;
            if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                      reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
                break;
            }
            if (ssp.dwCurrentState == want) break;
            Sleep(100);
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

void WriteJournal(const std::wstring& seed, const std::vector<JournalRec>& recs,
                  int tpmLayer = -1, bool productKeysActive = false,
                  bool sppTokensActive = false, bool machineSidActive = false) {
    if (!CreateDirectoryW(kProgramDir, nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) {
            throw AppError(WideToUtf8(Win32ErrorText(L"create directory " + std::wstring(kProgramDir), err)));
        }
    }
    const std::wstring tmp = std::wstring(kJournalPath) + L".tmp";
    WriteTextFileFlushed(tmp, JournalEncode(seed, recs, tpmLayer, productKeysActive,
                                             sppTokensActive, machineSidActive));
    if (!MoveFileExW(tmp.c_str(), kJournalPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD err = GetLastError();
        DeleteFileW(tmp.c_str());
        throw AppError(WideToUtf8(Win32ErrorText(L"install journal", err)));
    }
}

JournalFile ReadJournal() {
    JournalFile j = JournalDecode(ReadTextFile(kJournalPath));
    return j;
}

void RemoveJournal() {
    if (!DeleteFileW(kJournalPath)) {
        DWORD err = GetLastError();
        if (err != ERROR_FILE_NOT_FOUND) {
            throw AppError(WideToUtf8(Win32ErrorText(L"remove journal", err)));
        }
    }
}

bool JournalHasKeyTreePath(const JournalFile& j, const std::wstring& path) {
    for (const JournalRec& rec : j.recs) {
        if (rec.kind != RecKind::KeyTree) continue;
        if (_wcsicmp(rec.a.c_str(), path.c_str()) == 0) return true;
    }
    return false;
}

bool JournalHasRegRecord(const JournalFile& j, const std::wstring& subkey,
                         const std::wstring& name) {
    for (const JournalRec& rec : j.recs) {
        if (rec.kind != RecKind::Reg) continue;
        if (_wcsicmp(rec.a.c_str(), subkey.c_str()) == 0 &&
            _wcsicmp(rec.b.c_str(), name.c_str()) == 0) {
            return true;
        }
    }
    return false;
}

// Write-ahead helper for boot-time scrubs that discover a value Windows
// created after apply. Records the current value (or ABSENT) before the first
// mutation so restore can always undo it. Returns true when a new record was
// appended (caller must flush the journal before writing the derived value).
bool JournalEnsureRegRecord(JournalFile& j, const std::wstring& subkey,
                            const std::wstring& name, bool& dirty) {
    if (JournalHasRegRecord(j, subkey, name)) return false;
    if (j.seed.empty() || !IsValidSeedText(j.seed)) return false;
    RegValue cur;
    try {
        cur = RegQueryValue(subkey, name);
    } catch (const std::exception&) {
        return false;
    }
    JournalRec rec;
    rec.kind = RecKind::Reg;
    rec.a = subkey;
    rec.b = name;
    if (cur.exists) {
        rec.c = std::to_wstring(cur.type);
        rec.data = cur.data;
    } else {
        rec.c = L"ABSENT";
    }
    j.recs.push_back(std::move(rec));
    dirty = true;
    return true;
}

void FlushJournalIfDirty(JournalFile& j, bool& dirty) {
    if (!dirty) return;
    int marker = -1;
    if (j.tpmLayerKnown) marker = j.tpmLayerActive ? 1 : 0;
    WriteJournal(j.seed, j.recs, marker);
    dirty = false;
}

// ---------------------------------------------------------------------------
// Plan: read current state, derive replacements, change nothing yet
// ---------------------------------------------------------------------------

struct RegChange {
    std::wstring subkey;
    std::wstring name;
    RegValue old;
    DWORD type = REG_SZ;
    Bytes newData;
    bool remove = false;
};

struct VolumeChange {
    bool enabled = false;
    std::wstring drive = L"C:";
    std::wstring volumeGuid;
    Bytes oldSector;
    Bytes oldSerial;
    Bytes oldBackupSerial;
    uint64_t bytesPerSector = 512;
    uint64_t backupSectorOffset = 0;
    Bytes newSerial;
};

struct FileChange {
    std::wstring path;
    bool oldExists = false;
    bool remove = false;
    bool existed = false;
    bool mutate = false;
    Bytes oldData;
    Bytes newData;
};

// Fixed NTFS volumes by drive letter (C:, D:, E:, ...), sorted.
std::vector<std::wstring> EnumerateFixedNtfsDrives() {
    std::vector<std::wstring> out;
    wchar_t buf[512] = {};
    DWORD n = GetLogicalDriveStringsW(static_cast<DWORD>(std::size(buf) - 1), buf);
    if (n == 0 || n >= std::size(buf)) return out;
    for (const wchar_t* p = buf; *p != 0; p += std::wcslen(p) + 1) {
        const std::wstring root(p);
        if (root.size() < 2) continue;
        if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;
        wchar_t fsName[32] = {};
        if (!GetVolumeInformationW(root.c_str(), nullptr, 0, nullptr, nullptr, nullptr, fsName,
                                   static_cast<DWORD>(std::size(fsName)))) {
            continue;
        }
        if (_wcsicmp(fsName, L"NTFS") != 0) continue;
        out.push_back(root.substr(0, 2));
    }
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

struct ArpChange {
    bool enabled = false;
    uint16_t family = AF_INET;
    uint32_t ifIndex = 0;
    std::wstring gateway;
    bool oldFound = false;
    NL_NEIGHBOR_STATE oldState = NlnsUnreachable;
    Mac6 oldMac{};
    Mac6 newMac{};
};

const std::wstring kEnumPciKey = L"SYSTEM\\CurrentControlSet\\Enum\\PCI";
const std::wstring kDisplayClassGuid = L"{4d36e968-e325-11ce-bfc1-08002be10318}";
const std::wstring kEnumScsiKey = L"SYSTEM\\CurrentControlSet\\Enum\\SCSI";
const std::wstring kDeviceMapScsiKey = L"HARDWARE\\DeviceMap\\Scsi";
const std::wstring kDiskClassGuid = L"{4d36e967-e325-11ce-bfc1-08002be10318}";
const std::wstring kScsiAdapterClassGuid = L"{4d36e97b-e325-11ce-bfc1-08002be10318}";
const std::wstring kHdcClassGuid = L"{4d36e96a-e325-11ce-bfc1-08002be10318}";
const std::wstring kNetClassGuid = L"{4d36e972-e325-11ce-bfc1-08002be10318}";
const std::wstring kNetClassRoot =
    L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
const std::wstring kNetCardsRoot = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards";

std::string CrockfordToken(const std::string& seed, const std::string& domain) {
    static const char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    Bytes raw = Derive(seed, domain, 12);
    std::string out;
    out.reserve(raw.size());
    for (uint8_t b : raw) out.push_back(kAlphabet[b & 31]);
    return out;
}

bool ContainsFold(const std::string& haystack, const char* needle) {
    std::string h, n;
    for (char c : haystack) h.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c));
    for (const char* p = needle; *p; ++p) {
        char c = *p;
        n.push_back(static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c));
    }
    return h.find(n) != std::string::npos;
}

// Realistic disk model token; MUST match OemCfgFilter.c OemCfgFilterDeriveModel() (v2):
// catalog model of the same media class (HDD/SSD) and exact original length,
// selected by hash; fallback brand + derived code when no catalog entry matches.
std::string DiskProductToken(const std::string& seed, const std::string& origRaw) {
    static const char *const kHddModels[] = {
        "ST1000DM010-2EP102", "ST2000DM008-2FR102", "ST500DM009-2F110A", "ST4000DM004-2CV104",
        "WDC WD10EZEX-08WN4A0", "WDC WD5000AZLX-00K4KA0", "WDC WD20EZBX-00AYRA0", "WDC WD10SPZX-21Z10T0",
        "TOSHIBA HDWD110", "TOSHIBA DT01ACA100", "TOSHIBA DT01ACA200", "TOSHIBA MQ04ABF100",
        "HGST HTS721010A9E630", "HGST HTS541010B7E610", "HGST HTS725050A7E630", "HGST HTS545050B7E660"};
    static const char *const kSsdModels[] = {
        "Samsung SSD 970 EVO Plus 500GB", "Samsung SSD 970 EVO Plus 1TB", "Samsung SSD 970 EVO Plus 250GB",
        "Samsung SSD 970 EVO Plus 2TB",
        "Samsung SSD 980 PRO 500GB", "Samsung SSD 980 PRO 1TB", "Samsung SSD 860 EVO 500GB",
        "Samsung SSD 870 QVO 1TB", "Samsung SSD 980 500GB",
        "SAMSUNG MZVLW256HEHP-000H1", "SAMSUNG MZVLB256HAHQ-000L7", "Micron_2200V_MTFDHBA256TCK",
        "WDC PC SN730 SDBQNTY-256G-1001", "WDC PC SN530 SDBPNPZ-512G-1002", "WDC PC SN520 SDAPNUW-256G-1006",
        "WD Blue SN550 500GB", "WD Blue SN570 1TB",
        "KINGSTON SA2000M8500G", "KINGSTON SNVS/500G", "KINGSTON SNVS/256G", "KINGSTON SNV2S/1000G", "KINGSTON SUV400S37240G",
        "CT500MX500SSD1", "CT1000MX500SSD1", "CT500P1SSD8", "CT1000P3PSSD8", "CT256MX100SSD1",
        "SK hynix PC601 HFS512GD9TNG-L2A0A", "SK hynix BC501 HFM256GDJTNG-8310A", "SK hynix PC711 HFS001TDE9X081N", "SK hynix PC601 HFS256GD9TNG-L2A0A",
        "INTEL SSDPEKNW512G8", "INTEL SSDPEKKW256G7", "INTEL SSDSC2KW512G8",
        "Micron_2200V_MTFDHBA512TCK", "Micron_2450_MTFDKBA512TFK",
        "SanDisk SDSSDH3 500G", "SanDisk SDSSDA240G",
        "TOSHIBA THNSN5256GPUK", "TOSHIBA XG6 KXG60ZNV512G", "TOSHIBA XG5 KXG50ZNV256G"};
    static const char *const kBrands[10] = {"Samsung", "WDC", "Seagate", "Toshiba", "Kingston",
                                            "Crucial", "Intel", "SK hynix", "Micron", "SanDisk"};
    static const char *const kHddMarkers[] = {
        "hgst", "hts", "hua", "travelstar", "wdc wd", "wd10", "wd20", "wd50", "wd80", "wd500",
        "st1000", "st2000", "st500", "st400", "st3000", "st4000", "st8000", "seagate",
        "toshiba hdw", "toshiba dt", "toshiba mq", "barracuda", "hitachi"};
    static const char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    auto capClass = [](const std::string& t) -> int {
        for (size_t i = 0; i < t.size();) {
            if (t[i] >= '0' && t[i] <= '9') {
                unsigned v = 0; size_t st = i;
                while (i < t.size() && t[i] >= '0' && t[i] <= '9' && i - st < 6) { v = v * 10 + (unsigned)(t[i] - '0'); ++i; }
                if (v >= 120 && v <= 128) return 128;
                if (v >= 240 && v <= 256) return 256;
                if (v >= 480 && v <= 512) return 512;
                if (v == 1000 || v == 1024) return 1024;
                if (v == 2000 || v == 2048) return 2048;
                if (v == 4000 || v == 4096) return 4096;
                if (v == 8000 || v == 8192) return 8192;
                continue;
            }
            ++i;
        }
        if (ContainsFold(t, "1TB")) return 1024;
        if (ContainsFold(t, "2TB")) return 2048;
        if (ContainsFold(t, "4TB")) return 4096;
        if (ContainsFold(t, "8TB")) return 8192;
        if (ContainsFold(t, "wd10") || ContainsFold(t, "st1000") || ContainsFold(t, "hdwd110") ||
            ContainsFold(t, "dt01aca100") || ContainsFold(t, "mq04abf100") ||
            ContainsFold(t, "hts721010") || ContainsFold(t, "hts541010")) return 1024;
        if (ContainsFold(t, "wd20") || ContainsFold(t, "st2000") || ContainsFold(t, "hdwd120") ||
            ContainsFold(t, "dt01aca200")) return 2048;
        if (ContainsFold(t, "wd5000") || ContainsFold(t, "wd50") || ContainsFold(t, "st500") ||
            ContainsFold(t, "hts725050") || ContainsFold(t, "hts545050")) return 512;
        if (ContainsFold(t, "st4000") || ContainsFold(t, "wd40")) return 4096;
        if (ContainsFold(t, "st8000") || ContainsFold(t, "wd80")) return 8192;
        return 0;
    };
    auto sameCI = [](const std::string& a, const char* b) -> bool {
        size_t i = 0;
        for (; i < a.size() && b[i]; ++i) {
            char x = a[i], y = b[i];
            if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
            if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
            if (x != y) return false;
        }
        return i == a.size() && b[i] == 0;
    };

    std::string orig = origRaw;
    while (!orig.empty() && (orig.back() == ' ' || orig.back() == '\0')) orig.pop_back();
    if (orig.empty()) return std::string(origRaw.size(), ' ');
    bool isHdd = false;
    for (const char *m : kHddMarkers) {
        if (ContainsFold(orig, m)) { isHdd = true; break; }
    }
    const char *const *catalog = isHdd ? kHddModels : kSsdModels;
    size_t count = isHdd ? sizeof(kHddModels) / sizeof(kHddModels[0]) : sizeof(kSsdModels) / sizeof(kSsdModels[0]);
    Hash32 cur = Sha256("hwidlab/disk-model/v2/" + seed + ":" + orig);
    int origCap = capClass(orig);
    auto candidate = [&](size_t k, int pass) -> bool {
        size_t l = strlen(catalog[k]);
        if (l > orig.size() || l == 0) return false;
        if (pass == 0 && l != orig.size()) return false;
        if (origCap != 0 && capClass(catalog[k]) != origCap) return false;
        if (sameCI(orig, catalog[k])) return false;
        return true;
    };
    size_t matches = 0;
    for (int pass = 0; pass < 2 && matches == 0; ++pass)
        for (size_t k = 0; k < count; ++k) if (candidate(k, pass)) matches++;
    if (matches > 0) {
        size_t pick = cur[0] % matches;
        for (int pass = 0; pass < 2; ++pass)
            for (size_t k = 0; k < count; ++k) {
                if (!candidate(k, pass)) continue;
                if (pick == 0) return std::string(catalog[k]);
                pick--;
            }
    }
    std::string out(orig.size(), ' ');
    size_t pos = 0, idx = 1;
    for (const char *p = kBrands[cur[0] % 10]; *p && pos < orig.size(); ++p) out[pos++] = *p;
    if (pos < orig.size()) out[pos++] = ' ';
    while (pos < orig.size()) {
        if (idx >= 32) {
            cur = Sha256(std::string(reinterpret_cast<const char *>(cur.data()), cur.size()));
            idx = 0;
        }
        if ((pos % 9) == 8) out[pos++] = '-';
        else out[pos++] = kAlphabet[cur[idx++] & 31];
    }
    return out;
}

// ---------------------------------------------------------------------------
// Disk PnP / Enum\SCSI identity helpers (v4.5.2)
// ---------------------------------------------------------------------------
// The disk PnP instance path is generated by the storage port/miniport at
// enumeration and cannot be renamed safely (renaming breaks live Get-Disk and
// PnP recreates the original instance on reboot). Value surfaces inside the
// instance can be aligned with the same mirror model token used by FriendlyName
// and OemCfgFilter: DeviceDesc, HardwareID, CompatibleIDs, Mfg and model-bearing
// class strings. Generic compatible IDs (SCSI\GenDisk, GenDisk, ...) stay as-is.

bool EqualsFoldAscii(const std::string& a, const char* b) {
    size_t i = 0;
    for (; i < a.size() && b[i]; ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return i == a.size() && b[i] == 0;
}

bool EqualsFoldAt(const std::string& s, size_t pos, const std::string& t) {
    if (pos > s.size() || t.size() > s.size() - pos) return false;
    for (size_t i = 0; i < t.size(); ++i) {
        char x = s[pos + i], y = t[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

bool StartsWithFoldAscii(const std::string& s, const char* prefix) {
    size_t i = 0;
    for (; prefix[i]; ++i) {
        if (i >= s.size()) return false;
        char x = s[i], y = prefix[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

bool EndsWithFoldAscii(const std::string& s, const std::string& suffix) {
    if (suffix.empty() || suffix.size() > s.size()) return false;
    return EqualsFoldAt(s, s.size() - suffix.size(), suffix);
}

size_t FindFoldAscii(const std::string& s, const char* needle) {
    const size_t len = std::strlen(needle);
    if (len == 0) return 0;
    if (s.size() < len) return std::string::npos;
    for (size_t i = 0; i + len <= s.size(); ++i) {
        if (EqualsFoldAt(s, i, std::string(needle))) return i;
    }
    return std::string::npos;
}

std::string EncodeDiskHardwareToken(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (char ch : text) {
        unsigned char c = static_cast<unsigned char>(ch);
        if (c >= 'a' && c <= 'z') out.push_back(static_cast<char>(c - 'a' + 'A'));
        else if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.')
            out.push_back(static_cast<char>(c));
        else
            out.push_back('_');
    }
    return out;
}

std::string FitDiskHardwareWidth(const std::string& token, size_t width) {
    if (token.size() >= width) return token.substr(0, width);
    return token + std::string(width - token.size(), '_');
}

std::string DerivedDiskVendorId(const std::string& model) {
    struct Brand {
        const char* prefix;
        const char* id;
    };
    static const Brand kBrands[] = {
        {"Samsung", "SAMSUNG"}, {"WDC", "WDC"}, {"WD ", "WDC"}, {"WD_", "WDC"},
        {"Seagate", "SEAGATE"}, {"ST", "SEAGATE"}, {"Toshiba", "TOSHIBA"},
        {"Kingston", "KINGSTON"}, {"Crucial", "CRUCIAL"}, {"CT", "CRUCIAL"},
        {"Intel", "INTEL"}, {"SK hynix", "SK_HYNIX"}, {"SK_HYNIX", "SK_HYNIX"},
        {"Micron", "MICRON"}, {"SanDisk", "SANDISK"}};
    for (const Brand& b : kBrands) {
        if (StartsWithFoldAscii(model, b.prefix)) return b.id;
    }
    const size_t sp = model.find(' ');
    const std::string first = (sp == std::string::npos) ? model : model.substr(0, sp);
    const std::string enc = EncodeDiskHardwareToken(first);
    return enc.empty() ? "DISK" : enc;
}

// Canonical per-disk 8-char firmware revision mirroring OemCfgFilter's
// OemCfgFilterDeriveCanonicalRevision() (v4.5.25):
// preimage = "hwidlab/disk-field/v1/revision-v2:" + seed + ":" + context.
// Usable original revisions use "rev4=<first 4 normalized uppercase chars>";
// empty/short/placeholder revisions mix normalized model/serial context.
std::string DerivedDiskRevision(const std::string& seed,
                                const std::string& originalRev = "",
                                const std::string& originalModel = "",
                                const std::string& originalSerial = "") {
    static const char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    auto norm = [](const std::string& s, size_t cap) {
        std::string out;
        size_t i = 0;
        while (i < s.size() && s[i] == ' ') i++;
        for (; i < s.size() && s[i] != 0; ++i) {
            const unsigned char c = static_cast<unsigned char>(s[i]);
            if (c < 0x20 || c > 0x7E) continue;
            if (out.size() < cap) out.push_back(static_cast<char>(c));
        }
        while (!out.empty() && out.back() == ' ') out.pop_back();
        return out;
    };
    const std::string rev = norm(originalRev, 15);
    const std::string model = norm(originalModel, 63);
    const std::string serial = norm(originalSerial, 63);
    std::string up = rev;
    for (char& c : up) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    bool hasAlpha = false;
    bool same = true;
    for (size_t i = 0; i < up.size(); ++i) {
        if (up[i] >= 'A' && up[i] <= 'Z') hasAlpha = true;
        if (i > 0 && up[i] != up[0]) same = false;
    }
    const bool placeholder =
        up.size() < 4 || !hasAlpha || same || up == "N/A" || up == "NONE" ||
        up == "NULL" || up == "UNKNOWN" || up == "DEFAULT" || up == "INVALID";
    std::string context;
    if (placeholder) {
        context = "rev=" + rev + ";model=" + model + ";serial=" + serial;
    } else {
        context = "rev4=" + up.substr(0, 4);
    }
    const Hash32 h = Sha256("hwidlab/disk-field/v1/revision-v2:" + seed + ":" + context);
    std::string out;
    out.reserve(8);
    for (size_t i = 0; i < 8; ++i) out.push_back(kAlphabet[h[i] & 31]);
    return out;
}

bool ParseDiskScsiIdParts(const std::string& text, std::string& vendor, std::string& product,
                          std::string& rev) {
    size_t pos = FindFoldAscii(text, "SCSI\\Disk&");
    if (pos == std::string::npos) return false;
    pos += std::strlen("SCSI\\Disk");
    bool any = false;
    while (pos < text.size() && text[pos] == '&') {
        const size_t next = text.find('&', pos + 1);
        const size_t end = (next == std::string::npos) ? text.size() : next;
        const std::string seg = text.substr(pos + 1, end - pos - 1);
        if (StartsWithFoldAscii(seg, "Ven_")) {
            if (vendor.empty()) vendor = seg.substr(4);
            any = true;
        } else if (StartsWithFoldAscii(seg, "Prod_")) {
            if (product.empty()) product = seg.substr(5);
            any = true;
        } else if (StartsWithFoldAscii(seg, "Rev_")) {
            if (rev.empty()) rev = seg.substr(4);
            any = true;
        }
        if (next == std::string::npos) break;
        pos = next;
    }
    return any;
}

struct DiskPnpIdentity {
    std::string oldFriendlyRaw;
    std::string oldProductRaw;
    std::string modelRaw;
    std::string modelEnc;
    std::string vendorEnc;
    std::string vendorPad8;
    std::string revision;
    std::string oldVendorPad8;
    std::string oldProductEnc;
    std::string oldFriendlyEnc;
    std::string oldRev;
};

// Rewrite a hardware/compatible ID string or a PnP text value tail. Generic IDs
// (GenDisk, SCSI\GenDisk, SCSI\Disk) are left untouched.
std::string RewriteDiskHardwareId(const std::string& id, const DiskPnpIdentity& idn) {
    if (id.empty()) return id;
    if (EqualsFoldAscii(id, "GenDisk") || EqualsFoldAscii(id, "SCSI\\GenDisk") ||
        EqualsFoldAscii(id, "SCSI\\Disk") || EqualsFoldAscii(id, "Disk")) {
        return id;
    }
    if (StartsWithFoldAscii(id, "SCSI\\Disk&") || StartsWithFoldAscii(id, "USBSTOR\\Disk&")) {
        const bool usb = StartsWithFoldAscii(id, "USBSTOR\\");
        std::string out = usb ? id.substr(0, 13) : id.substr(0, 9);
        size_t pos = usb ? 13 : 9;
        bool recognized = false;
        bool valid = true;
        while (pos < id.size()) {
            if (id[pos] != '&') {
                valid = false;
                break;
            }
            const size_t next = id.find('&', pos + 1);
            const size_t end = (next == std::string::npos) ? id.size() : next;
            const std::string seg = id.substr(pos + 1, end - pos - 1);
            if (StartsWithFoldAscii(seg, "Ven_")) {
                out += "&Ven_" + idn.vendorEnc;
                recognized = true;
            } else if (StartsWithFoldAscii(seg, "Prod_")) {
                out += "&Prod_" + idn.modelEnc;
                recognized = true;
            } else if (StartsWithFoldAscii(seg, "Rev_")) {
                out += "&Rev_" + idn.revision;
                recognized = true;
            } else {
                out += "&" + seg;
            }
            if (next == std::string::npos) {
                pos = id.size();
                break;
            }
            pos = next;
        }
        if (valid && pos == id.size() && recognized) return out;
        return id;
    }

    std::string head, rest;
    if (StartsWithFoldAscii(id, "SCSI\\Disk")) {
        head = id.substr(0, 9);
        rest = id.substr(9);
    } else if (StartsWithFoldAscii(id, "SCSI\\")) {
        head = id.substr(0, 5);
        rest = id.substr(5);
    } else if (!idn.oldVendorPad8.empty() && StartsWithFoldAscii(id, idn.oldVendorPad8.c_str())) {
        head.clear();
        rest = id;
    } else {
        return id;
    }
    if (rest.empty() || StartsWithFoldAscii(rest, "Gen")) return id;

    std::string prefixOut = head;
    bool changed = false;
    if (!idn.oldVendorPad8.empty() && StartsWithFoldAscii(rest, idn.oldVendorPad8.c_str())) {
        prefixOut += idn.vendorPad8;
        rest = rest.substr(idn.oldVendorPad8.size());
        changed = true;
    }
    size_t oldRevSuffixLen = 0;
    if (!idn.oldRev.empty()) {
        if (rest.size() >= idn.oldRev.size() && EndsWithFoldAscii(rest, idn.oldRev)) {
            oldRevSuffixLen = idn.oldRev.size();
        } else if (idn.oldRev.size() > 4) {
            const std::string rev4 = idn.oldRev.substr(0, 4);
            if (rest.size() >= rev4.size() && EndsWithFoldAscii(rest, rev4)) oldRevSuffixLen = rev4.size();
        }
    }

    // Match the longest old product/model token at the start of the remainder
    // (full product, friendly model, or the 16-char legacy hardware-ID truncation).
    std::string best;
    const std::string* candidates[] = {&idn.oldProductEnc, &idn.oldFriendlyEnc};
    for (const std::string* cand : candidates) {
        if (cand->empty()) continue;
        std::string tok = *cand;
        if (StartsWithFoldAscii(rest, tok.c_str()) && tok.size() > best.size()) best = tok;
        if (tok.size() > 16) {
            const std::string t16 = tok.substr(0, 16);
            if (StartsWithFoldAscii(rest, t16.c_str()) && t16.size() > best.size()) best = t16;
        }
    }
    if (!best.empty()) {
        rest = FitDiskHardwareWidth(idn.modelEnc, best.size()) + rest.substr(best.size());
        changed = true;
    }
    if (oldRevSuffixLen > 0 && rest.size() >= oldRevSuffixLen) {
        rest = rest.substr(0, rest.size() - oldRevSuffixLen) + idn.revision;
        changed = true;
    }
    if (!changed) return id;
    return prefixOut + rest;
}

// EAC also reads Hardware\DeviceMap\Scsi\...\Logical Unit Id 0 Identifier and
// SerialNumber. Mirror the disk filter's model/serial derivation so those
// registry copies stay coherent with the storage IOCTLs. The serial prefix
// rules mirror OemCfgFilterSerialPrefixAlnum/DeriveSerial exactly enough to
// preserve manufacturer prefixes / hex shape across all surfaces.
std::string DerivedStoragePattern(const std::string& seed, const std::string& domain,
                                  const std::string& orig);
struct Plan;
void AddRegPlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                const std::string& newText);

bool DiskSerialIsAlnumChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
bool DiskSerialIsHexAlnum(const std::string& s) {
    bool have = false;
    for (char c : s) {
        if (!DiskSerialIsAlnumChar(c)) continue;
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')))
            return false;
        have = true;
    }
    return have;
}
bool DiskSerialIsPlaceholder(const std::string& s) {
    static const char* const kPlaceholders[] = {
        "to be filled", "not applicable", "not specified", "unknown", "none",
        "default", "placeholder", "n/a", "tbd", "o.e.m", "serial number",
        "system serial", "chassis serial", "baseboard serial"};
    char first = 0;
    bool have = false, same = true;
    for (char c : s) {
        if (!DiskSerialIsAlnumChar(c)) continue;
        if (!have) { first = c; have = true; }
        else if (c != first) same = false;
    }
    if (!have || same) return true;
    const std::string low = LowerAscii(s);
    for (const char* p : kPlaceholders) {
        if (low.find(p) != std::string::npos) return true;
    }
    return false;
}
bool DiskSerialIsNvmeOuiStyle(const std::string& s) {
    if (s.size() < 19) return false;
    for (size_t i = 0; i < 19; ++i) {
        const char c = s[i];
        if ((i % 5) == 4) {
            if (c != '_') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    for (size_t i = 19; i < s.size(); ++i) {
        if (DiskSerialIsAlnumChar(s[i])) return false;
    }
    return true;
}
size_t DiskSerialPrefixAlnum(const std::string& s) {
    size_t alnum = 0;
    for (char c : s) if (DiskSerialIsAlnumChar(c)) ++alnum;
    if (alnum == 0 || alnum < 8) return 0;
    if (DiskSerialIsPlaceholder(s)) return 0;
    size_t maxPrefix = DiskSerialIsNvmeOuiStyle(s) ? 8 : 6;
    if (maxPrefix > alnum / 2) maxPrefix = alnum / 2;
    return maxPrefix;
}
std::string DerivedDiskSerial(const std::string& seed, const std::string& origRaw) {
    std::string orig = origRaw;
    while (!orig.empty() && (orig.back() == ' ' || orig.back() == '\0')) orig.pop_back();
    size_t start = 0;
    while (start < orig.size() && (orig[start] == ' ' || orig[start] == '\0')) ++start;
    if (start > 0) orig = orig.substr(start);
    if (orig.empty()) return origRaw;
    std::string out = DerivedStoragePattern(seed, "serial", orig);
    const bool hexOnly = DiskSerialIsHexAlnum(orig);
    const size_t preserve = DiskSerialPrefixAlnum(orig);
    size_t seen = 0;
    for (size_t i = 0; i < orig.size() && i < out.size(); ++i) {
        if (!DiskSerialIsAlnumChar(orig[i])) continue;
        if (seen < preserve) {
            out[i] = orig[i];
        } else if (hexOnly) {
            if (orig[i] >= 'A' && orig[i] <= 'F')
                out[i] = static_cast<char>('A' + ((out[i] - 'A') % 6));
            else if (orig[i] >= 'a' && orig[i] <= 'f')
                out[i] = static_cast<char>('a' + ((out[i] - 'a') % 6));
        }
        ++seen;
    }
    if (out == orig && seen > preserve) {
        seen = 0;
        for (size_t i = 0; i < orig.size(); ++i) {
            if (!DiskSerialIsAlnumChar(orig[i])) continue;
            if (seen == preserve) {
                const char c = orig[i];
                if (c >= '0' && c <= '9') out[i] = (c == '9') ? '0' : static_cast<char>(c + 1);
                else if (c >= 'A' && c <= 'Z')
                    out[i] = hexOnly ? ((c >= 'F') ? 'A' : static_cast<char>(c + 1))
                                     : ((c == 'Z') ? 'A' : static_cast<char>(c + 1));
                else if (c >= 'a' && c <= 'z')
                    out[i] = hexOnly ? ((c >= 'f') ? 'a' : static_cast<char>(c + 1))
                                     : ((c == 'z') ? 'a' : static_cast<char>(c + 1));
                break;
            }
            ++seen;
        }
    }
    return out;
}
void AddDeviceMapScsiPlan(Plan& plan, const std::string& seedUtf8) {
    std::function<void(const std::wstring&, int)> walk = [&](const std::wstring& key, int depth) {
        if (depth > 5) return;
        RegValue idv = RegQueryValue(key, L"Identifier");
        if (idv.exists && idv.type == REG_SZ) {
            const std::string orig = WideToUtf8(RegStringFromBytes(idv.data));
            if (!orig.empty()) {
                const std::string derived = DiskProductToken(seedUtf8, orig);
                if (!derived.empty() && derived != orig) AddRegPlan(plan, key, L"Identifier", derived);
            }
        }
        RegValue snv = RegQueryValue(key, L"SerialNumber");
        if (snv.exists && snv.type == REG_SZ) {
            const std::string orig = WideToUtf8(RegStringFromBytes(snv.data));
            if (!orig.empty()) {
                const std::string derived = DerivedDiskSerial(seedUtf8, orig);
                if (!derived.empty() && derived != orig) AddRegPlan(plan, key, L"SerialNumber", derived);
            }
        }
        for (const std::wstring& sub : RegEnumSubkeys(key)) {
            walk(key + L"\\" + sub, depth + 1);
        }
    };
    try { walk(kDeviceMapScsiKey, 0); } catch (const std::exception&) {}
}

std::string RewriteDiskIdentityText(const std::string& text, const DiskPnpIdentity& idn) {
    size_t pos = std::string::npos;
    for (const char* needle : {"SCSI\\Disk", "SCSI\\", "USBSTOR\\Disk", "USBSTOR\\"}) {
        const size_t p = FindFoldAscii(text, needle);
        if (p != std::string::npos && (pos == std::string::npos || p < pos)) pos = p;
    }
    if (pos == std::string::npos) return text;
    const std::string tail = text.substr(pos);
    const std::string rewritten = RewriteDiskHardwareId(tail, idn);
    if (rewritten == tail) return text;
    return text.substr(0, pos) + rewritten;
}

std::vector<std::wstring> ParseMultiSzList(const Bytes& data) {
    std::vector<std::wstring> items;
    const std::wstring text = BytesToWString(data);
    size_t pos = 0;
    while (pos < text.size()) {
        const size_t end = text.find(L'\0', pos);
        const size_t stop = (end == std::wstring::npos) ? text.size() : end;
        if (stop > pos) items.push_back(text.substr(pos, stop - pos));
        if (end == std::wstring::npos) break;
        pos = end + 1;
    }
    return items;
}

Bytes EncodeMultiSzList(const std::vector<std::wstring>& items) {
    Bytes data;
    for (const std::wstring& item : items) {
        const Bytes b = WStringToBytes(item);
        data.insert(data.end(), b.begin(), b.end());
        data.push_back(0);
        data.push_back(0);
    }
    data.push_back(0);
    data.push_back(0);
    return data;
}

// Format-preserving derivation mirrored from OemCfgFilter.c
// OemCfgFilterDerivePattern():
//   SHA-256("hwidlab/disk-pattern/v1/" + domain + ":" + seed + ":" + orig)
// Keeps length and character classes (digits/upper/lower; other chars unchanged).
std::string DerivedStoragePattern(const std::string& seed, const std::string& domain,
                                  const std::string& orig) {
    Hash32 digest = Sha256("hwidlab/disk-pattern/v1/" + domain + ":" + seed + ":" + orig);
    std::string out = orig;
    size_t idx = 0;
    for (size_t i = 0; i < orig.size(); ++i) {
        const char c = orig[i];
        if (idx >= 32) {
            digest = Sha256(std::string(reinterpret_cast<const char*>(digest.data()), digest.size()));
            idx = 0;
        }
        if (c >= '0' && c <= '9') out[i] = static_cast<char>('0' + (digest[idx++] % 10));
        else if (c >= 'A' && c <= 'Z') out[i] = static_cast<char>('A' + (digest[idx++] % 26));
        else if (c >= 'a' && c <= 'z') out[i] = static_cast<char>('a' + (digest[idx++] % 26));
    }
    return out;
}

bool IsStorageControllerClassGuid(const std::wstring& guid) {
    return _wcsicmp(guid.c_str(), kScsiAdapterClassGuid.c_str()) == 0 ||
           _wcsicmp(guid.c_str(), kHdcClassGuid.c_str()) == 0;
}

const wchar_t* const kStorageControllerIdentifierNames[] = {
    L"SerialNumber", L"Serial", L"UniqueId", L"UniqueIdentifier",
    L"FruId", L"AdapterSerialNumber", L"BoardSerial", L"AssetTag",
    L"StorageId"};

bool IsStorageControllerIdentifierValue(const std::wstring& name) {
    for (const wchar_t* candidate : kStorageControllerIdentifierNames) {
        if (_wcsicmp(name.c_str(), candidate) == 0) return true;
    }
    return false;
}

std::string DerivedStorageControllerValue(const std::string& seed, const std::string& orig) {
    return DerivedStoragePattern(seed, "adapter-serial", orig);
}

std::wstring LowerAscii(std::wstring s);

// ---------------------------------------------------------------------------
// Disk/volume identity helpers (v5 disk/volume full coverage layer)
// ---------------------------------------------------------------------------
// Serial derivation mirrors OemCfgFilter.c OemCfgFilterDeriveSerial() exactly
// (same "serial" pattern domain, bounded manufacturer prefix, NVMe OUI-style
// prefix, all-hex shape preservation) so registry/service/USB serial copies
// agree with the runtime disk filter and USBSTOR/SCSI serial values.
bool StorageSerialIsAlnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

bool StorageSerialIsHexAlnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
}

bool StorageSerialIsNvmeOuiStyle(const std::string& s) {
    if (s.size() < 19) return false;
    for (size_t i = 0; i < 19; ++i) {
        const size_t groupPos = i % 5;
        if (groupPos == 4) {
            if (s[i] != '_') return false;
        } else if (!StorageSerialIsHexAlnum(s[i])) {
            return false;
        }
    }
    for (size_t i = 19; i < s.size(); ++i) {
        if (StorageSerialIsAlnum(s[i])) return false;
    }
    return true;
}

bool StorageSerialIsPlaceholder(const std::string& s) {
    static const char* const kPlaceholders[] = {
        "to be filled", "not applicable", "not specified", "unknown",
        "none", "default", "placeholder", "n/a", "tbd", "o.e.m",
        "serial number", "system serial", "chassis serial", "baseboard serial"};
    size_t alnum = 0;
    char first = 0;
    bool same = true;
    for (char c : s) {
        if (!StorageSerialIsAlnum(c)) continue;
        if (alnum == 0) first = c;
        else if (c != first) same = false;
        ++alnum;
    }
    if (alnum == 0 || same) return true;
    for (const char* ph : kPlaceholders) {
        if (ContainsFold(s, ph)) return true;
    }
    return false;
}

size_t StorageSerialPrefixAlnum(const std::string& s) {
    size_t alnum = 0;
    for (char c : s) if (StorageSerialIsAlnum(c)) alnum++;
    if (alnum == 0 || alnum < 8) return 0;
    if (StorageSerialIsPlaceholder(s)) return 0;
    size_t maxPrefix = StorageSerialIsNvmeOuiStyle(s) ? 8 : 6;
    if (maxPrefix > alnum / 2) maxPrefix = alnum / 2;
    return maxPrefix;
}

char StorageSerialNextChar(char c, bool hexOnly) {
    if (c >= '0' && c <= '9') return c == '9' ? '0' : static_cast<char>(c + 1);
    if (c >= 'A' && c <= 'Z') {
        if (hexOnly) return c >= 'F' ? 'A' : static_cast<char>(c + 1);
        return c == 'Z' ? 'A' : static_cast<char>(c + 1);
    }
    if (c >= 'a' && c <= 'z') {
        if (hexOnly) return c >= 'f' ? 'a' : static_cast<char>(c + 1);
        return c == 'z' ? 'a' : static_cast<char>(c + 1);
    }
    return c;
}

std::string DerivedStorageSerial(const std::string& seed, const std::string& orig) {
    if (orig.empty()) return orig;
    std::string out = DerivedStoragePattern(seed, "serial", orig);
    bool hexOnly = true;
    bool anyAlnum = false;
    for (char c : orig) {
        if (!StorageSerialIsAlnum(c)) continue;
        anyAlnum = true;
        if (!StorageSerialIsHexAlnum(c)) hexOnly = false;
    }
    if (!anyAlnum) return out;
    const size_t preserve = StorageSerialPrefixAlnum(orig);
    size_t seen = 0;
    for (size_t i = 0; i < orig.size(); ++i) {
        if (!StorageSerialIsAlnum(orig[i])) continue;
        if (seen < preserve) {
            out[i] = orig[i];
        } else if (hexOnly) {
            if (orig[i] >= 'A' && orig[i] <= 'F') out[i] = static_cast<char>('A' + ((out[i] - 'A') % 6));
            else if (orig[i] >= 'a' && orig[i] <= 'f') out[i] = static_cast<char>('a' + ((out[i] - 'a') % 6));
        }
        seen++;
    }
    if (out == orig && seen > preserve) {
        size_t idx = 0;
        for (size_t i = 0; i < orig.size(); ++i) {
            if (!StorageSerialIsAlnum(orig[i])) continue;
            if (idx == preserve) {
                out[i] = StorageSerialNextChar(orig[i], hexOnly);
                break;
            }
            idx++;
        }
    }
    return out;
}

// Derived 4-byte MBR disk signature mirroring driver OemCfgFilterFillBytes
// ("disk-sig") exactly: SHA-256("hwidlab/disk-bytes/v1/disk-sig:" + seed +
// ":" + 4 signature bytes), first 4 bytes.
Bytes DerivedDiskSignatureBytes(const std::string& seed, const Bytes& sig4) {
    std::string input = "hwidlab/disk-bytes/v1/disk-sig:" + seed + ":";
    input.append(reinterpret_cast<const char*>(sig4.data()), sig4.size());
    const Hash32 h = Sha256(input);
    return Bytes(h.begin(), h.begin() + 4);
}

// Derive a volume-GUID alias replacement for a core GUID string (36 chars,
// no braces). Uses the shared MountedDevices map when available (GPT alias ->
// filter disk-part derivation, or MBR/path alias -> volume-guid domain), and
// falls back to the same volume-guid domain for unmapped aliases.
std::wstring DerivedVolumeGuidCore(const std::string& seed,
                                   const std::map<std::wstring, std::wstring>& volumeMap,
                                   const std::wstring& oldCore) {
    const std::wstring oldLower = LowerAscii(oldCore);
    auto it = volumeMap.find(oldLower);
    if (it != volumeMap.end() && !it->second.empty()) return it->second;
    Uuid16 orig{};
    if (!ParseGuidCanonicalW(oldCore, orig)) return oldCore;
    Uuid16 derived = DeriveUuidStruct(seed, "volume-guid:" + WideToUtf8(oldLower));
    return FormatGuidStructW(derived, false, false);
}

// Rewrite every braced canonical GUID token in text that is either in
// volumeMap or (when allowFallback) a Volume-style GUID alias.
std::wstring RewriteVolumeGuidsInText(const std::wstring& text, const std::string& seed,
                                      const std::map<std::wstring, std::wstring>& volumeMap,
                                      bool allowFallback, bool allBracedGuids = false) {
    std::wstring out = text;
    size_t pos = 0;
    while ((pos = out.find(L'{', pos)) != std::wstring::npos) {
        if (pos + 37 >= out.size() || out[pos + 37] != L'}') { pos++; continue; }
        const std::wstring core = out.substr(pos + 1, 36);
        Uuid16 parsed{};
        if (!ParseGuidCanonicalW(core, parsed)) { pos++; continue; }
        const std::wstring lower = LowerAscii(core);
        bool mapped = volumeMap.find(lower) != volumeMap.end();
        bool volumeContext = false;
        if (!mapped && allowFallback) {
            // Accept explicit Volume{...} / Volume_ / Volume# prefixes and
            // standalone GUIDs in known MountPoints2/key contexts.
            const size_t checkStart = pos >= 16 ? pos - 16 : 0;
            const std::wstring pre = LowerAscii(out.substr(checkStart, pos - checkStart));
            volumeContext = (pos >= 6 && _wcsnicmp(out.c_str() + pos - 6, L"Volume", 6) == 0) ||
                            pre.find(L"volume") != std::wstring::npos ||
                            pre.find(L"volume_") != std::wstring::npos ||
                            pre.find(L"volume#") != std::wstring::npos;
        }
        if (mapped || volumeContext || (allowFallback && allBracedGuids)) {
            const std::wstring derivedCore = DerivedVolumeGuidCore(seed, volumeMap, core);
            bool upper = false;
            for (wchar_t c : core) if (c >= L'A' && c <= L'F') { upper = true; break; }
            Uuid16 derived{};
            if (ParseGuidCanonicalW(derivedCore, derived)) {
                const std::wstring formatted = FormatGuidStructW(derived, false, upper);
                out.replace(pos + 1, 36, formatted);
            }
        }
        pos += 38;
    }
    return out;
}

// Derive a MountedDevices binary volume-ID blob (shared helper for tests,
// consistency and future boot-time/on-disk-coordinated modes). GPT blobs are
// DMIO:ID: + derived disk-part GUID; MBR blobs derive the 4-byte disk
// signature and keep the 8-byte partition offset; UTF-16 device-path blobs
// rewrite embedded Volume{GUID} tokens. NOTE: CfgCtl intentionally does not
// write these derived blobs into MountedDevices while the on-disk GPT/MBR
// still holds original IDs: the boot-time mount manager matches them before
// the manual Phase 2 disk filter loads, so rewriting them persistently would
// break volume mounting (boot safety). This helper is exercised by selftests
// and documented as the safe pure mapping.
bool DeriveMountedVolumeBlob(const std::string& seed,
                             const std::map<std::wstring, std::wstring>* volumeMap,
                             const Bytes& blob, Bytes& out) {
    static const std::map<std::wstring, std::wstring> kEmpty;
    const auto& map = volumeMap ? *volumeMap : kEmpty;
    if (MountedVolumeBlobIsGpt(blob)) {
        Uuid16 orig{};
        std::memcpy(orig.data(), blob.data() + 8, 16);
        if (GuidIsZero(orig)) return false;
        const Uuid16 derived = DeriveFilterDiskPartGuid(seed, orig);
        out = blob;
        std::memcpy(out.data() + 8, derived.data(), 16);
        return out != blob;
    }
    if (MountedVolumeBlobIsMbr(blob)) {
        Bytes sig(blob.begin(), blob.begin() + 4);
        Bytes dsig = DerivedDiskSignatureBytes(seed, sig);
        out = blob;
        std::memcpy(out.data(), dsig.data(), 4);
        return out != blob;
    }
    if (MountedVolumeBlobIsPath(blob)) {
        std::wstring text;
        try {
            text = BytesToWString(blob);
        } catch (const std::exception&) {
            return false;
        }
        if (text.find(L'{') == std::wstring::npos) return false;
        const std::wstring rewritten = RewriteVolumeGuidsInText(text, seed, map, true);
        if (rewritten == text) return false;
        out = WStringToBytes(rewritten);
        return out.size() == blob.size() && out != blob;
    }
    return false;
}

// Display identity is kept consistent with the decoy PCI identity selected
// from the curated real-GPU catalog below (v4.5.27). The original INF
// DeviceDesc still supplies the vendor/type hint and the fallback model name
// when no catalog entry applies (invalid/missing PCI identity). The canonical
// model is the text after the last ';' in the INF DeviceDesc; the catalog
// entry's canonical model/vendor is then used for Enum DeviceDesc/Mfg and the
// display-class DriverDesc/AdapterString/ChipType/VideoProcessor copies.
std::string TrimAsciiWhitespace(const std::string& text) {
    size_t a = text.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return std::string();
    size_t b = text.find_last_not_of(" \t\r\n");
    return text.substr(a, b - a + 1);
}

std::string GpuOrigDisplayName(const std::string& origDesc) {
    std::string name = origDesc;
    size_t semi = name.rfind(';');
    if (semi != std::string::npos) name = name.substr(semi + 1);
    name = TrimAsciiWhitespace(name);
    if (name.empty() || name[0] == '@') return std::string();
    return name;
}

bool IsGpuPlaceholderText(const std::string& text) {
    const std::string t = TrimAsciiWhitespace(text);
    if (t.empty() || t[0] == '@') return true;
    static const char* const kPlaceholders[] = {
        "microsoft basic", "microsoft remote", "unknown", "placeholder",
        "default", "to be filled", "generic", "oem", "not available"};
    for (const char* p : kPlaceholders) {
        if (ContainsFold(t, p)) return true;
    }
    return false;
}

std::string DerivedGpuName(const std::string& seed, const std::string& origDesc) {
    const std::string name = GpuOrigDisplayName(origDesc);
    if (name.empty()) return CrockfordToken(seed, "gpu-desc:" + origDesc);
    return name;
}

const char* KnownGpuVendorForText(const std::string& origMfg, const std::string& origDesc) {
    const std::string both = origMfg + " " + origDesc;
    if (ContainsFold(both, "nvidia")) return "NVIDIA";
    if (ContainsFold(both, "amd") || ContainsFold(both, "advanced micro") || ContainsFold(both, "radeon")) return "AMD";
    if (ContainsFold(both, "intel")) return "Intel";
    return nullptr;
}

const char* KnownGpuVendorForVen(const std::string& ven) {
    if (ven == "10DE") return "NVIDIA";
    if (ven == "1002") return "AMD";
    if (ven == "8086") return "Intel";
    return nullptr;
}

const char* ClassifyGpuType(const std::string& origMfg, const std::string& origDesc) {
    const std::string both = origMfg + " " + origDesc;
    if (ContainsFold(both, "geforce") || ContainsFold(both, "gtx") ||
        ContainsFold(both, "rtx") || ContainsFold(both, "quadro") ||
        ContainsFold(both, "titan") || ContainsFold(both, "radeon rx") ||
        ContainsFold(both, "radeon pro") || ContainsFold(both, "arc(") ||
        ContainsFold(both, "arc ")) {
        return "discrete";
    }
    if (ContainsFold(both, "uhd") || ContainsFold(both, "iris") ||
        ContainsFold(both, "hd graphics") || ContainsFold(both, "radeon(tm) graphics") ||
        ContainsFold(both, "radeon graphics") || ContainsFold(both, "vega") ||
        ContainsFold(both, "integrated") || ContainsFold(both, "apu") ||
        ContainsFold(both, "780m") || ContainsFold(both, "mobility radeon")) {
        return "integrated";
    }
    if (ContainsFold(both, "intel")) return "integrated";
    return nullptr;
}

std::string DerivedGpuMfg(const std::string& seed, const std::string& origMfg, const std::string& origDesc) {
    if (const char* known = KnownGpuVendorForText(origMfg, origDesc)) return known;
    (void)seed;
    // Unknown vendor: keep the original provider string (consistency guard).
    std::string m = origMfg;
    size_t semi = m.rfind(';');
    if (semi != std::string::npos) m = m.substr(semi + 1);
    m = TrimAsciiWhitespace(m);
    if (m.empty()) return origMfg;
    return m;
}

bool AsciiEqualsFold(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

// Curated catalog of real GPU PCI identities (v4.5.27). Decoy VEN/DEV/SUBSYS/
// REV copies are chosen from this fixed list, preferring the original GPU's
// real vendor (known VEN 10DE/1002/8086 preserved; otherwise vendor inferred
// from Mfg/DeviceDesc) and type (discrete/integrated from DeviceDesc/Mfg),
// never selecting the original identity or (when possible) the original model
// name. Entries have complete real-format 4/4/8/2 hex fields; the model string
// matches the real GPU family so all persisted display strings agree with the
// derived PCI identity. Unknown/empty values fall back deterministically to
// the any-catalog tier; malformed/absent PCI identities are left untouched.
struct GpuCatalogEntry {
    const char* vendor;
    const char* type;
    const char* model;
    const char* ven;
    const char* dev;
    const char* subsys;
    const char* rev;
};

const GpuCatalogEntry kGpuCatalog[] = {
    {"NVIDIA", "discrete", "NVIDIA GeForce GTX 1050 Ti", "10DE", "1C82", "1C8210DE", "A1"},
    {"NVIDIA", "discrete", "NVIDIA GeForce GTX 1060", "10DE", "1C03", "1C0310DE", "A1"},
    {"NVIDIA", "discrete", "NVIDIA GeForce GTX 1070", "10DE", "1B81", "1B8110DE", "A1"},
    {"NVIDIA", "discrete", "NVIDIA GeForce RTX 2060", "10DE", "1F08", "1F0810DE", "A1"},
    {"NVIDIA", "discrete", "NVIDIA GeForce RTX 3060", "10DE", "2504", "250410DE", "A1"},
    {"NVIDIA", "discrete", "NVIDIA GeForce RTX 4070", "10DE", "2786", "278610DE", "A1"},
    {"AMD", "discrete", "AMD Radeon RX 5700 XT", "1002", "731F", "731F1002", "C1"},
    {"AMD", "discrete", "AMD Radeon RX 6700 XT", "1002", "73DF", "73DF1002", "C3"},
    {"AMD", "discrete", "AMD Radeon RX 7900 XTX", "1002", "744C", "744C1002", "C8"},
    {"AMD", "integrated", "AMD Radeon(TM) Graphics", "1002", "1638", "16381002", "C9"},
    {"AMD", "integrated", "AMD Radeon 780M", "1002", "15BF", "15BF1002", "C1"},
    {"Intel", "integrated", "Intel(R) UHD Graphics 620", "8086", "5917", "59178086", "07"},
    {"Intel", "integrated", "Intel(R) UHD Graphics 630", "8086", "3E9B", "3E9B8086", "02"},
    {"Intel", "integrated", "Intel(R) Iris(R) Xe Graphics", "8086", "46A6", "46A68086", "0C"},
    {"Intel", "discrete", "Intel(R) Arc(TM) A770 Graphics", "8086", "56A0", "56A08086", "08"}
};

// Registry PCI identity copies (Enum\PCI HardwareID/CompatibleIDs and the
// display-class MatchingDeviceId) are user-mode decoys: the real GPU identity
// is kernel/PnP-enumerated from PCI config space (the Enum\PCI key path that
// forms PNPDeviceID), so only these informational copies can be rewritten.
// Values are format-valid VEN/DEV/SUBSYS/REV identities chosen deterministically
// from the curated real-GPU catalog (v4.5.27; see SelectGpuCatalogEntry) with a
// legacy hash fallback only when no catalog entry can differ. The instance key
// path, Driver/Service binding, ClassGUID, Parent and bus-reported device
// properties are intentionally untouched so GPU driver enumeration/boot binding
// keeps working.
struct GpuPciId {
    bool valid = false;
    bool hasSubsys = false;
    bool hasRev = false;
    std::string ven;     // 4 uppercase hex digits
    std::string dev;     // 4 uppercase hex digits
    std::string subsys;  // 8 uppercase hex digits
    std::string rev;     // 2 uppercase hex digits
};

int WideHexNibble(wchar_t c) {
    if (c >= L'0' && c <= L'9') return static_cast<int>(c - L'0');
    if (c >= L'a' && c <= L'f') return static_cast<int>(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return static_cast<int>(c - L'A' + 10);
    return -1;
}

wchar_t UpperWideAscii(wchar_t c) {
    if (c >= L'a' && c <= L'z') return static_cast<wchar_t>(c - L'a' + L'A');
    return c;
}

std::wstring UpperWideAsciiString(const std::wstring& text) {
    std::wstring out(text.size(), L'\0');
    for (size_t i = 0; i < text.size(); ++i) out[i] = UpperWideAscii(text[i]);
    return out;
}

bool ReadWideHex(const std::wstring& upperText, size_t pos, size_t len, std::string& out) {
    if (pos > upperText.size() || len > upperText.size() - pos) return false;
    static const char kDigits[] = "0123456789ABCDEF";
    out.clear();
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        int nib = WideHexNibble(upperText[pos + i]);
        if (nib < 0) return false;
        out.push_back(kDigits[nib]);
    }
    return true;
}

GpuPciId ParseGpuPciIdentity(const std::wstring& text) {
    GpuPciId id;
    const std::wstring up = UpperWideAsciiString(text);
    const size_t venPos = up.find(L"VEN_");
    if (venPos == std::wstring::npos) return id;
    if (!ReadWideHex(up, venPos + 4, 4, id.ven)) return id;
    const size_t devPos = up.find(L"DEV_", venPos + 8);
    if (devPos == std::wstring::npos) return id;
    if (!ReadWideHex(up, devPos + 4, 4, id.dev)) return id;
    const size_t subPos = up.find(L"SUBSYS_", devPos + 8);
    if (subPos != std::wstring::npos) {
        std::string sub;
        if (ReadWideHex(up, subPos + 7, 8, sub)) {
            id.subsys = sub;
            id.hasSubsys = true;
        }
    }
    const size_t revPos = up.find(L"REV_", devPos + 8);
    if (revPos != std::wstring::npos) {
        std::string rev;
        if (ReadWideHex(up, revPos + 4, 2, rev)) {
            id.rev = rev;
            id.hasRev = true;
        }
    }
    id.valid = true;
    return id;
}

bool PciHalfValid(const std::string& text) {
    return text.size() == 4 && text != "0000" && text != "FFFF";
}

bool PciIdFieldValid(const std::string& text, size_t bytes) {
    if (bytes == 2) return PciHalfValid(text);
    if (bytes == 4) return text.size() == 8 && PciHalfValid(text.substr(0, 4)) && PciHalfValid(text.substr(4, 4));
    return true;
}

std::string DerivePciHexField(const std::string& seed, const std::string& origKey,
                              const char* field, size_t bytes, bool checkId,
                              const std::string& avoid) {
    static const char kDigits[] = "0123456789ABCDEF";
    for (int attempt = 0; attempt < 4096; ++attempt) {
        const std::string material = "hwidlab/gpu-pci/v1/" + seed + ":" + origKey + ":" + field +
                                     ":" + std::to_string(attempt);
        const Hash32 h = Sha256(material);
        std::string cand;
        cand.reserve(bytes * 2);
        for (size_t i = 0; i < bytes; ++i) {
            const uint8_t b = h[i];
            cand.push_back(kDigits[b >> 4]);
            cand.push_back(kDigits[b & 0x0F]);
        }
        if (checkId && !PciIdFieldValid(cand, bytes)) continue;
        if (!avoid.empty() && cand == avoid) continue;
        return cand;
    }
    throw AppError("could not derive a valid GPU PCI identifier", 1);
}

GpuPciId GpuPciIdFromCatalog(const GpuCatalogEntry& entry, const GpuPciId& orig) {
    GpuPciId out;
    out.valid = true;
    out.hasSubsys = orig.hasSubsys;
    out.hasRev = orig.hasRev;
    out.ven = entry.ven;
    out.dev = entry.dev;
    out.subsys = entry.subsys;
    out.rev = entry.rev;
    return out;
}

bool GpuPciIdentityInCatalog(const GpuPciId& id) {
    if (!id.valid) return false;
    for (const GpuCatalogEntry& entry : kGpuCatalog) {
        if (id.ven == entry.ven && id.dev == entry.dev &&
            id.subsys == entry.subsys && id.rev == entry.rev) {
            return true;
        }
    }
    return false;
}

bool GpuPciIdentityDiffersEffective(const GpuPciId& orig, const GpuPciId& cand) {
    if (orig.ven != cand.ven || orig.dev != cand.dev) return true;
    if (orig.hasSubsys && orig.subsys != cand.subsys) return true;
    if (orig.hasRev && orig.rev != cand.rev) return true;
    return false;
}

// Deterministic catalog selection policy (v4.5.27):
//  1. Known original PCI vendor VEN (10DE/1002/8086) is authoritative and
//     preserved; otherwise vendor is inferred from Mfg/DeviceDesc.
//  2. Type preference (discrete/integrated) inferred from Mfg/DeviceDesc.
//  3. Candidate tiers: vendor+type, vendor, type (when vendor unknown),
//     any catalog entry. Within a tier, selection starts at a SHA-256-derived
//     index over seed + original PCI tuple + preferences and walks cyclically,
//     skipping the original effective identity and preferring a different
//     model name. Fallback to any-catalog keeps unknown/placeholder GPUs safe;
//     a malformed/missing original PCI identity yields no selection.
const GpuCatalogEntry* SelectGpuCatalogEntry(const std::string& seed, const GpuPciId& orig,
                                             const std::string& origMfg,
                                             const std::string& origDesc) {
    if (!orig.valid) return nullptr;
    const char* vendorPref = KnownGpuVendorForVen(orig.ven);
    if (vendorPref == nullptr) vendorPref = KnownGpuVendorForText(origMfg, origDesc);
    const char* typePref = ClassifyGpuType(origMfg, origDesc);
    const std::string vendorKey = vendorPref ? std::string(vendorPref) : std::string("-");
    const std::string typeKey = typePref ? std::string(typePref) : std::string("-");
    const std::string origKey = orig.ven + ":" + orig.dev + ":" + orig.subsys + ":" + orig.rev;
    const Hash32 h = Sha256("hwidlab/gpu-pci/v2/select:" + seed + ":" + origKey + ":" +
                            vendorKey + ":" + typeKey);
    const uint32_t hashIndex = (static_cast<uint32_t>(h[28]) << 24) |
                               (static_cast<uint32_t>(h[29]) << 16) |
                               (static_cast<uint32_t>(h[30]) << 8) |
                               static_cast<uint32_t>(h[31]);
    const std::string origModel = GpuOrigDisplayName(origDesc);
    const bool haveOrigModel = !origModel.empty() && !IsGpuPlaceholderText(origModel);

    auto collect = [&](bool requireVendor, bool requireType) {
        std::vector<const GpuCatalogEntry*> out;
        for (const GpuCatalogEntry& entry : kGpuCatalog) {
            if (requireVendor && vendorPref &&
                !AsciiEqualsFold(entry.vendor, vendorKey)) {
                continue;
            }
            if (requireType && typePref &&
                !AsciiEqualsFold(entry.type, typeKey)) {
                continue;
            }
            out.push_back(&entry);
        }
        return out;
    };
    std::vector<std::vector<const GpuCatalogEntry*>> tiers;
    auto addTier = [&](bool requireVendor, bool requireType) {
        std::vector<const GpuCatalogEntry*> list = collect(requireVendor, requireType);
        if (!list.empty()) tiers.push_back(std::move(list));
    };
    if (vendorPref && typePref) {
        addTier(true, true);
        addTier(true, false);
        addTier(false, true);
    } else if (vendorPref) {
        addTier(true, false);
    } else if (typePref) {
        addTier(false, true);
    }
    addTier(false, false);

    for (const auto& tier : tiers) {
        if (tier.empty()) continue;
        const size_t start = static_cast<size_t>(hashIndex % tier.size());
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t offset = 0; offset < tier.size(); ++offset) {
                const GpuCatalogEntry* entry = tier[(start + offset) % tier.size()];
                const GpuPciId cand = GpuPciIdFromCatalog(*entry, orig);
                if (!GpuPciIdentityDiffersEffective(orig, cand)) continue;
                if (pass == 0 && haveOrigModel &&
                    AsciiEqualsFold(origModel, std::string(entry->model))) {
                    continue;
                }
                return entry;
            }
        }
    }
    return nullptr;
}

GpuPciId DeriveGpuPciIdentity(const std::string& seed, const GpuPciId& orig,
                              const std::string& origMfg = std::string(),
                              const std::string& origDesc = std::string()) {
    if (!orig.valid) return GpuPciId();
    if (const GpuCatalogEntry* entry = SelectGpuCatalogEntry(seed, orig, origMfg, origDesc)) {
        return GpuPciIdFromCatalog(*entry, orig);
    }
    // Defensive fallback only when the catalog cannot yield a different real
    // identity (e.g. an exhaustive single-entry catalog matching the input).
    GpuPciId out;
    const std::string origKey = orig.ven + ":" + orig.dev + ":" + orig.subsys + ":" + orig.rev;
    out.valid = true;
    out.hasSubsys = orig.hasSubsys;
    out.hasRev = orig.hasRev;
    out.ven = DerivePciHexField(seed, origKey, "ven", 2, true, orig.ven);
    out.dev = DerivePciHexField(seed, origKey, "dev", 2, true, orig.dev);
    out.subsys = DerivePciHexField(seed, origKey, "subsys", 4, true, orig.subsys);
    out.rev = DerivePciHexField(seed, origKey, "rev", 1, false, orig.rev);
    return out;
}

// NVIDIA chip ID (arch + implementation) for the curated catalog device IDs.
// Mirrors OpenRM GPU UUID generation (chipId + PDI -> SHA1-based UUID v5).
unsigned int NvidiaChipIdForDev(const std::string& dev) {
    static const struct { const char* dev; unsigned int chipId; } kMap[] = {
        {"1C82", 0x0137u},  // GP107 (GTX 1050 Ti)
        {"1C03", 0x0136u},  // GP106 (GTX 1060)
        {"1B81", 0x0134u},  // GP104 (GTX 1070)
        {"1F08", 0x0166u},  // TU106 (RTX 2060)
        {"2504", 0x0176u},  // GA106 (RTX 3060)
        {"2786", 0x0194u},  // AD104 (RTX 4070)
    };
    for (const auto& e : kMap) {
        if (AsciiEqualsFold(dev, e.dev)) return e.chipId;
    }
    return 0;
}

unsigned int NvidiaDefaultChipId() { return 0x0136u; }

struct GpuUuidContext {
    bool isNvidia = false;
    bool isAmd = false;
    unsigned int nvidiaChipId = 0;
};

struct GpuDisplaySelection {
    bool valid = false;
    const GpuCatalogEntry* entry = nullptr;
    GpuPciId orig;
    GpuPciId derived;
    std::string model;
    std::string vendor;
    bool isNvidia = false;
    bool isAmd = false;
    unsigned int nvidiaChipId = 0;
};

GpuDisplaySelection SelectGpuDisplay(const std::string& seed, const GpuPciId& orig,
                                     const std::string& origMfg,
                                     const std::string& origDesc) {
    GpuDisplaySelection sel;
    sel.orig = orig;
    if (!orig.valid) return sel;
    sel.entry = SelectGpuCatalogEntry(seed, orig, origMfg, origDesc);
    if (sel.entry != nullptr) {
        sel.derived = GpuPciIdFromCatalog(*sel.entry, orig);
        sel.model = sel.entry->model;
        sel.vendor = sel.entry->vendor;
    } else {
        sel.derived = DeriveGpuPciIdentity(seed, orig, origMfg, origDesc);
        sel.model = DerivedGpuName(seed, origDesc);
        sel.vendor = DerivedGpuMfg(seed, origMfg, origDesc);
    }
    sel.valid = sel.derived.valid;
    if (sel.valid) {
        sel.isNvidia = (sel.derived.ven == "10DE");
        sel.isAmd = (sel.derived.ven == "1002");
        if (sel.isNvidia) {
            sel.nvidiaChipId = NvidiaChipIdForDev(sel.derived.dev);
            if (sel.nvidiaChipId == 0) sel.nvidiaChipId = NvidiaDefaultChipId();
        }
    }
    return sel;
}

GpuUuidContext GpuContextFromSelection(const GpuDisplaySelection& sel) {
    GpuUuidContext ctx;
    if (!sel.valid) return ctx;
    ctx.isNvidia = sel.isNvidia;
    ctx.isAmd = sel.isAmd;
    ctx.nvidiaChipId = sel.nvidiaChipId;
    return ctx;
}

std::wstring StyleHexWide(const std::string& upperHex, bool lower) {
    std::wstring out;
    out.reserve(upperHex.size());
    for (char c : upperHex) {
        wchar_t w = static_cast<wchar_t>(c);
        if (lower && w >= L'A' && w <= L'Z') w = static_cast<wchar_t>(w - L'A' + L'a');
        out.push_back(w);
    }
    return out;
}

std::wstring RewritePciIdentityText(const std::wstring& text, const GpuPciId& orig,
                                    const GpuPciId& derived) {
    struct Spec {
        const wchar_t* prefix;
        size_t prefixLen;
        size_t hexLen;
        const std::string* oldVal;
        const std::string* newVal;
    };
    const Spec specs[] = {
        {L"SUBSYS_", 7, 8, orig.hasSubsys ? &orig.subsys : nullptr, &derived.subsys},
        {L"VEN_", 4, 4, &orig.ven, &derived.ven},
        {L"DEV_", 4, 4, &orig.dev, &derived.dev},
        {L"REV_", 4, 2, orig.hasRev ? &orig.rev : nullptr, &derived.rev},
    };
    std::wstring out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        bool replaced = false;
        for (const Spec& sp : specs) {
            if (sp.oldVal == nullptr || sp.oldVal->empty()) continue;
            if (i + sp.prefixLen + sp.hexLen > text.size()) continue;
            bool prefixOk = true;
            for (size_t k = 0; k < sp.prefixLen; ++k) {
                if (UpperWideAscii(text[i + k]) != sp.prefix[k]) {
                    prefixOk = false;
                    break;
                }
            }
            if (!prefixOk) continue;
            std::string found;
            found.reserve(sp.hexLen);
            bool hexOk = true;
            for (size_t k = 0; k < sp.hexLen; ++k) {
                const int nib = WideHexNibble(text[i + sp.prefixLen + k]);
                if (nib < 0) {
                    hexOk = false;
                    break;
                }
                static const char kDigits[] = "0123456789ABCDEF";
                found.push_back(kDigits[nib]);
            }
            if (!hexOk || found != *sp.oldVal) continue;
            const size_t total = sp.prefixLen + sp.hexLen;
            bool lower = false;
            for (size_t k = 0; k < total; ++k) {
                const wchar_t c = text[i + k];
                if (c >= L'a' && c <= L'z') {
                    lower = true;
                    break;
                }
            }
            out.append(text, i, sp.prefixLen);
            out += StyleHexWide(*sp.newVal, lower);
            i += total;
            replaced = true;
            break;
        }
        if (!replaced) {
            out.push_back(text[i]);
            ++i;
        }
    }
    return out;
}

bool IsAsciiDigitCh(char c) { return c >= '0' && c <= '9'; }
bool IsAsciiUpperCh(char c) { return c >= 'A' && c <= 'Z'; }
bool IsAsciiLowerCh(char c) { return c >= 'a' && c <= 'z'; }
bool IsAsciiAlnumCh(char c) { return IsAsciiDigitCh(c) || IsAsciiUpperCh(c) || IsAsciiLowerCh(c); }
bool IsHexLetterCh(char c) { return (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'); }

// Format-preserving VBIOS token transform: only alphanumeric tokens that
// contain at least one digit (version/part-number tokens) are rewritten;
// pure words ("Version", "Intel", "GOP") and punctuation/separators stay.
// Digits stay digits, hex-only tokens stay uppercase/lowercase hex, other
// alphanumeric tokens keep their letter/digit classes. Derivation depends on
// the token itself, so the same version string derives identically wherever
// it appears (class key vs HARDWARE\DESCRIPTION\System).
std::string DeriveGpuToken(const std::string& seed, const std::string& domain, const std::string& token) {
    bool hasDigit = false;
    bool hexOnly = true;
    for (char c : token) {
        if (IsAsciiDigitCh(c)) {
            hasDigit = true;
        } else if (!IsHexLetterCh(c)) {
            hexOnly = false;
        }
    }
    if (!hasDigit) return token;
    Hash32 h = Sha256("hwidlab/gpu-fw/v2/" + domain + ":" + seed + ":" + token);
    std::string out = token;
    size_t byteIdx = 0;
    auto nextByte = [&]() -> unsigned int {
        if (byteIdx >= h.size()) {
            h = Sha256(std::string(reinterpret_cast<const char*>(h.data()), h.size()));
            byteIdx = 0;
        }
        return static_cast<unsigned int>(h[byteIdx++]);
    };
    for (size_t i = 0; i < token.size(); ++i) {
        const char c = token[i];
        const unsigned int b = nextByte();
        if (IsAsciiDigitCh(c)) {
            out[i] = static_cast<char>('0' + static_cast<int>(b % 10u));
        } else if (hexOnly && IsHexLetterCh(c)) {
            const char base = IsAsciiUpperCh(c) ? 'A' : 'a';
            out[i] = static_cast<char>(static_cast<int>(base) + static_cast<int>(b % 6u));
        } else if (IsAsciiUpperCh(c)) {
            out[i] = static_cast<char>('A' + static_cast<int>(b % 26u));
        } else if (IsAsciiLowerCh(c)) {
            out[i] = static_cast<char>('a' + static_cast<int>(b % 26u));
        }
    }
    if (out == token) {
        for (size_t i = 0; i < out.size(); ++i) {
            const char c = out[i];
            if (IsAsciiDigitCh(c)) {
                out[i] = static_cast<char>('0' + static_cast<int>((static_cast<unsigned int>(c - '0') + 1u) % 10u));
                break;
            }
            if (hexOnly && IsHexLetterCh(c)) {
                const char base = IsAsciiUpperCh(c) ? 'A' : 'a';
                const unsigned int idx = static_cast<unsigned int>(c - base);
                out[i] = static_cast<char>(static_cast<int>(base) + static_cast<int>((idx + 1u) % 6u));
                break;
            }
            if (IsAsciiUpperCh(c)) {
                out[i] = static_cast<char>('A' + static_cast<int>((static_cast<unsigned int>(c - 'A') + 1u) % 26u));
                break;
            }
            if (IsAsciiLowerCh(c)) {
                out[i] = static_cast<char>('a' + static_cast<int>((static_cast<unsigned int>(c - 'a') + 1u) % 26u));
                break;
            }
        }
    }
    return out;
}

std::string DeriveGpuFormatPreserving(const std::string& seed, const std::string& domain,
                                      const std::string& original) {
    if (original.empty()) return original;
    std::string out;
    out.reserve(original.size());
    bool changed = false;
    for (size_t i = 0; i < original.size();) {
        if (!IsAsciiAlnumCh(original[i])) {
            out.push_back(original[i]);
            ++i;
            continue;
        }
        size_t j = i;
        while (j < original.size() && IsAsciiAlnumCh(original[j])) ++j;
        const std::string token = original.substr(i, j - i);
        const std::string repl = DeriveGpuToken(seed, domain, token);
        if (repl != token) changed = true;
        out += repl;
        i = j;
    }
    return changed ? out : original;
}

std::string DeriveGpuBiosVersion(const std::string& seed, const std::string& original) {
    return DeriveGpuFormatPreserving(seed, "vbios-version", original);
}

bool ReadDateDigits(const std::string& text, size_t start, size_t len, uint32_t& value) {
    if (len == 0 || len > 4 || start > text.size() || len > text.size() - start) return false;
    uint32_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        const char c = text[start + i];
        if (!IsAsciiDigitCh(c)) return false;
        v = v * 10u + static_cast<uint32_t>(static_cast<unsigned char>(c - '0'));
    }
    value = v;
    return true;
}

// VBIOS date derivation preserves the surrounding text, separator characters,
// field order (MM/DD/YYYY vs YYYY-MM-DD) and zero padding, deriving a plausible
// month/day/year from the seed. Falls back to format-preserving token rewrite.
std::string DeriveGpuBiosDate(const std::string& seed, const std::string& original) {
    if (original.empty()) return original;
    size_t start = 0, end = 0;
    size_t pos[3] = {0, 0, 0};
    size_t len[3] = {0, 0, 0};
    char sep1 = 0, sep2 = 0;
    bool found = false;
    for (size_t i = 0; i < original.size() && !found; ++i) {
        if (!IsAsciiDigitCh(original[i])) continue;
        if (i > 0 && IsAsciiDigitCh(original[i - 1])) continue;
        size_t a = i;
        while (a < original.size() && IsAsciiDigitCh(original[a])) ++a;
        const size_t l1 = a - i;
        if (l1 < 1 || l1 > 4 || a >= original.size()) continue;
        const char s1 = original[a];
        if (s1 != '/' && s1 != '-' && s1 != '.') continue;
        size_t b = a + 1;
        const size_t bStart = b;
        while (b < original.size() && IsAsciiDigitCh(original[b])) ++b;
        const size_t l2 = b - bStart;
        if (l2 < 1 || l2 > 2 || b >= original.size()) continue;
        const char s2 = original[b];
        if (s2 != s1) continue;
        size_t c = b + 1;
        const size_t cStart = c;
        while (c < original.size() && IsAsciiDigitCh(original[c])) ++c;
        const size_t l3 = c - cStart;
        if (l3 < 1 || l3 > 4) continue;
        start = i;
        end = c;
        pos[0] = i; len[0] = l1;
        pos[1] = bStart; len[1] = l2;
        pos[2] = cStart; len[2] = l3;
        sep1 = s1;
        sep2 = s2;
        found = true;
    }
    if (!found) return DeriveGpuFormatPreserving(seed, "vbios-date", original);
    int yearIdx = -1;
    if (len[0] == 4 && len[1] <= 2 && len[2] <= 2) yearIdx = 0;
    else if (len[2] >= 2 && len[2] <= 4 && len[0] <= 2 && len[1] <= 2) yearIdx = 2;
    if (yearIdx < 0) return DeriveGpuFormatPreserving(seed, "vbios-date", original);
    const int monthIdx = (yearIdx == 0) ? 1 : 0;
    const int dayIdx = (yearIdx == 0) ? 2 : 1;
    uint32_t origYear = 0, origMonth = 0, origDay = 0;
    if (!ReadDateDigits(original, pos[yearIdx], len[yearIdx], origYear) ||
        !ReadDateDigits(original, pos[monthIdx], len[monthIdx], origMonth) ||
        !ReadDateDigits(original, pos[dayIdx], len[dayIdx], origDay)) {
        return DeriveGpuFormatPreserving(seed, "vbios-date", original);
    }
    if (len[yearIdx] == 1 || len[yearIdx] == 3) {
        return DeriveGpuFormatPreserving(seed, "vbios-date", original);
    }
    const Hash32 h = Sha256("hwidlab/gpu-fw/v2/vbios-date:" + seed + ":" +
                            std::to_string(origYear) + "-" + std::to_string(origMonth) + "-" +
                            std::to_string(origDay));
    uint32_t year = 0;
    if (len[yearIdx] == 4) year = 2012u + (static_cast<uint32_t>(h[0]) % 13u);
    else year = 12u + (static_cast<uint32_t>(h[0]) % 13u);
    const uint32_t month = (len[monthIdx] == 1) ? (1u + (static_cast<uint32_t>(h[1]) % 9u))
                                                : (1u + (static_cast<uint32_t>(h[1]) % 12u));
    uint32_t day = (len[dayIdx] == 1) ? (1u + (static_cast<uint32_t>(h[2]) % 9u))
                                      : (1u + (static_cast<uint32_t>(h[2]) % 28u));
    auto fmtPart = [](uint32_t value, size_t width) -> std::string {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%0*u", static_cast<int>(width), static_cast<unsigned>(value));
        return std::string(buf);
    };
    auto build = [&](uint32_t y, uint32_t mo, uint32_t d) -> std::string {
        std::string out = original.substr(0, start);
        std::string groups[3];
        groups[yearIdx] = fmtPart(y, len[yearIdx]);
        groups[monthIdx] = fmtPart(mo, len[monthIdx]);
        groups[dayIdx] = fmtPart(d, len[dayIdx]);
        out += groups[0];
        out.push_back(sep1);
        out += groups[1];
        out.push_back(sep2);
        out += groups[2];
        out += original.substr(end);
        return out;
    };
    std::string out = build(year, month, day);
    if (out == original) {
        day = (len[dayIdx] == 1) ? ((day % 9u) + 1u) : ((day % 28u) + 1u);
        out = build(year, month, day);
    }
    return out;
}

std::string DeriveGpuVbiosTextValue(const std::string& seed, const std::wstring& valueName,
                                    const std::string& original) {
    if (_wcsicmp(valueName.c_str(), L"VideoBiosDate") == 0) return DeriveGpuBiosDate(seed, original);
    return DeriveGpuBiosVersion(seed, original);
}

// Live GPU identity metadata (v5.1): board serial, driver version and driver
// date are derived format-preservingly so registry, WMI (Win32_VideoController),
// DXGI/D3DKMT registry caches and vendor user-mode caches that read these
// registry fields agree. The same strings are added to the obfuscated
// gpu-live-map.dat consumed by OemCfgFilter for live vendor-API replies.
bool EncodeStringLikeBytes(const RegValue& original, const std::wstring& newText,
                           DWORD& outType, Bytes& outData);

bool IsGpuBoardSerialValueName(const std::wstring& name) {
    std::wstring norm;
    norm.reserve(name.size());
    for (wchar_t c : name) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        if (c == L' ' || c == L'_' || c == L'-' || c == L'.') continue;
        norm.push_back(c);
    }
    return norm == L"boardserial" || norm == L"boardserialnumber" ||
           norm == L"gpuserial" || norm == L"gpusn" ||
           norm == L"gpuserialnumber" || norm == L"serialnumber" ||
           norm == L"adapterserial" || norm == L"adapterserialnumber" ||
           norm == L"hardwareinformationserial" ||
           norm == L"hardwareinformationboardserialnumber" ||
           norm == L"hardwareinformationadapterserial";
}

const wchar_t* const kGpuDriverVersionValueName = L"Driver" L"Version";
const wchar_t* const kGpuDriverDateValueName = L"Driver" L"Date";

bool IsGpuDriverVersionValueName(const std::wstring& name) {
    std::wstring norm;
    norm.reserve(name.size());
    for (wchar_t c : name) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        if (c == L' ' || c == L'_' || c == L'-' || c == L'.') continue;
        norm.push_back(c);
    }
    return norm == L"driverversion" || norm == L"driverdate" ||
           norm == L"driverdatedata" || norm == L"driverdatestamp";
}

bool IsGpuMetadataValueName(const std::wstring& name) {
    return IsGpuBoardSerialValueName(name) || IsGpuDriverVersionValueName(name);
}

std::string DeriveGpuBoardSerial(const std::string& seed, const std::string& original) {
    if (original.empty()) return original;
    return DeriveGpuFormatPreserving(seed, "gpu-board-serial", original);
}

// Dotted numeric driver version (e.g. 32.0.15.8180) keeps the exact group
// count/width/punctuation and derives plausible numeric groups from the seed.
std::string DeriveGpuDriverVersion(const std::string& seed, const std::string& original) {
    if (original.empty()) return original;
    struct Group { size_t pos; size_t len; };
    std::vector<Group> groups;
    size_t i = 0;
    bool shapeOk = true;
    while (i < original.size()) {
        if (original[i] < '0' || original[i] > '9') { shapeOk = false; break; }
        size_t a = i;
        while (i < original.size() && original[i] >= '0' && original[i] <= '9') ++i;
        if (i - a > 5 || groups.size() >= 8) { shapeOk = false; break; }
        groups.push_back(Group{a, i - a});
        if (i < original.size()) {
            if (original[i] != '.' && original[i] != ',') { shapeOk = false; break; }
            ++i;
            if (i == original.size()) { shapeOk = false; break; }
        }
    }
    if (!shapeOk || groups.size() < 2) {
        return DeriveGpuFormatPreserving(seed, "gpu-driver-version", original);
    }
    static const char* digits = "0123456789";
    for (int attempt = 0; attempt < 64; ++attempt) {
        std::string input = "hwidlab/gpu-live/v1/driver-version:" + seed + ":" + original;
        if (attempt > 0) input += ":" + std::to_string(attempt);
        const Hash32 h = Sha256(input);
        std::string out = original;
        size_t byteIdx = 0;
        auto nextByte = [&]() -> unsigned int {
            if (byteIdx >= h.size()) return 0x5Au;
            return static_cast<unsigned int>(h[byteIdx++]);
        };
        for (size_t g = 0; g < groups.size(); ++g) {
            const size_t len = groups[g].len;
            for (size_t k = 0; k < len; ++k) {
                const unsigned int b = nextByte();
                unsigned int d;
                if (g == 0 && k == 0 && len >= 2) {
                    d = 2u + (b % 2u);  // 2..3 for modern Windows GPU drivers
                } else {
                    d = b % 10u;
                }
                out[groups[g].pos + k] = digits[d];
            }
        }
        if (out != original) return out;
    }
    return DeriveGpuFormatPreserving(seed, "gpu-driver-version", original);
}

// Driver date (M-D-YYYY / MM/DD/YYYY / YYYY-MM-DD) derives a plausible
// 2019..2024 date preserving separators and zero-padding.
std::string DeriveGpuDriverDate(const std::string& seed, const std::string& original) {
    if (original.empty()) return original;
    size_t pos[3] = {0, 0, 0};
    size_t len[3] = {0, 0, 0};
    char sep1 = 0, sep2 = 0;
    bool found = false;
    size_t start = 0, end = 0;
    for (size_t i = 0; i < original.size() && !found; ++i) {
        if (!IsAsciiDigitCh(original[i])) continue;
        if (i > 0 && IsAsciiDigitCh(original[i - 1])) continue;
        size_t a = i;
        while (a < original.size() && IsAsciiDigitCh(original[a])) ++a;
        const size_t l1 = a - i;
        if (l1 < 1 || l1 > 4 || a >= original.size()) continue;
        const char s1 = original[a];
        if (s1 != '/' && s1 != '-' && s1 != '.') continue;
        size_t b = a + 1;
        const size_t bStart = b;
        while (b < original.size() && IsAsciiDigitCh(original[b])) ++b;
        const size_t l2 = b - bStart;
        if (l2 < 1 || l2 > 2 || b >= original.size()) continue;
        const char s2 = original[b];
        if (s2 != s1) continue;
        size_t c = b + 1;
        const size_t cStart = c;
        while (c < original.size() && IsAsciiDigitCh(original[c])) ++c;
        const size_t l3 = c - cStart;
        if (l3 < 2 || l3 > 4) continue;
        start = i; end = c;
        pos[0] = i; len[0] = l1;
        pos[1] = bStart; len[1] = l2;
        pos[2] = cStart; len[2] = l3;
        sep1 = s1; sep2 = s2;
        found = true;
    }
    if (!found) return DeriveGpuFormatPreserving(seed, "gpu-driver-date", original);
    int yearIdx = -1;
    if (len[0] == 4 && len[1] <= 2 && len[2] <= 2) yearIdx = 0;
    else if (len[2] >= 2 && len[2] <= 4 && len[0] <= 2 && len[1] <= 2) yearIdx = 2;
    if (yearIdx < 0) return DeriveGpuFormatPreserving(seed, "gpu-driver-date", original);
    const int monthIdx = (yearIdx == 0) ? 1 : 0;
    const int dayIdx = (yearIdx == 0) ? 2 : 1;
    uint32_t origYear = 0, origMonth = 0, origDay = 0;
    if (!ReadDateDigits(original, pos[yearIdx], len[yearIdx], origYear) ||
        !ReadDateDigits(original, pos[monthIdx], len[monthIdx], origMonth) ||
        !ReadDateDigits(original, pos[dayIdx], len[dayIdx], origDay) ||
        len[yearIdx] == 3) {
        return DeriveGpuFormatPreserving(seed, "gpu-driver-date", original);
    }
    auto fmtPart = [](uint32_t value, size_t width) -> std::string {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "%0*u", static_cast<int>(width), static_cast<unsigned>(value));
        return std::string(buf);
    };
    for (int attempt = 0; attempt < 64; ++attempt) {
        std::string input = "hwidlab/gpu-live/v1/driver-date:" + seed + ":" + original;
        if (attempt > 0) input += ":" + std::to_string(attempt);
        const Hash32 h = Sha256(input);
        const uint32_t y = (len[yearIdx] == 4) ? (2019u + (static_cast<uint32_t>(h[0]) % 6u))
                                               : (19u + (static_cast<uint32_t>(h[0]) % 6u));
        const uint32_t mo = 1u + (static_cast<uint32_t>(h[1]) % 12u);
        const uint32_t d = 1u + (static_cast<uint32_t>(h[2]) % 28u);
        std::string out = original.substr(0, start);
        std::string groups[3];
        groups[yearIdx] = fmtPart(y, len[yearIdx]);
        groups[monthIdx] = fmtPart(mo, len[monthIdx]);
        groups[dayIdx] = fmtPart(d, len[dayIdx]);
        out += groups[0];
        out.push_back(sep1);
        out += groups[1];
        out.push_back(sep2);
        out += groups[2];
        out += original.substr(end);
        if (out != original) return out;
    }
    return DeriveGpuFormatPreserving(seed, "gpu-driver-date", original);
}

bool DeriveGpuDriverDateFileTime(const std::string& seed, uint64_t original, uint64_t& out) {
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(original & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(original >> 32);
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return false;
    for (int attempt = 0; attempt < 64; ++attempt) {
        std::string input = "hwidlab/gpu-live/v1/driver-date-ft:" + seed + ":" +
                            std::to_string(original);
        if (attempt > 0) input += ":" + std::to_string(attempt);
        const Hash32 h = Sha256(input);
        SYSTEMTIME n = st;
        n.wYear = static_cast<WORD>(2019u + (static_cast<uint32_t>(h[0]) % 6u));
        n.wMonth = static_cast<WORD>(1u + (static_cast<uint32_t>(h[1]) % 12u));
        n.wDay = static_cast<WORD>(1u + (static_cast<uint32_t>(h[2]) % 28u));
        FILETIME nf{};
        if (!SystemTimeToFileTime(&n, &nf)) continue;
        const uint64_t v = (static_cast<uint64_t>(nf.dwHighDateTime) << 32) | nf.dwLowDateTime;
        if (v != original) {
            out = v;
            return true;
        }
    }
    return false;
}

// Parse M-D-YYYY / MM/DD/YYYY / YYYY-MM-DD / D-M-YYYY into y/m/d and build a
// UTC-midnight FILETIME (Windows PnP DriverDate convention). WMI converts it
// to local time (often the previous evening west of UTC); the audit compares
// WMI's UTC-normalized date against the registry DriverDate string.
bool ParseGpuDateParts(const std::string& text, int& year, int& month, int& day) {
    std::vector<std::pair<int, int>> groups;
    size_t i = 0;
    while (i < text.size()) {
        if (text[i] < '0' || text[i] > '9') { ++i; continue; }
        size_t st = i;
        int v = 0;
        while (i < text.size() && text[i] >= '0' && text[i] <= '9') {
            v = v * 10 + (text[i] - '0');
            ++i;
            if (i - st > 6) return false;
        }
        groups.push_back({v, static_cast<int>(i - st)});
        if (groups.size() > 3) return false;
    }
    if (groups.size() != 3) return false;
    int a = groups[0].first, b = groups[1].first, c = groups[2].first;
    if (groups[0].second == 4) {
        year = a; month = b; day = c;
    } else {
        year = c; month = a; day = b;
        if (month > 12 && day <= 12) { int t = month; month = day; day = t; }
    }
    if (year < 1970 || year > 2200 || month < 1 || month > 12 || day < 1 || day > 31) return false;
    return true;
}

bool GpuDateTextToUtcMidnightFileTime(const std::string& text, uint64_t& outFileTime) {
    int y = 0, m = 0, d = 0;
    if (!ParseGpuDateParts(text, y, m, d)) return false;
    SYSTEMTIME utc{};
    utc.wYear = static_cast<WORD>(y);
    utc.wMonth = static_cast<WORD>(m);
    utc.wDay = static_cast<WORD>(d);
    utc.wHour = 0; utc.wMinute = 0; utc.wSecond = 0; utc.wMilliseconds = 0;
    FILETIME ft{};
    if (!SystemTimeToFileTime(&utc, &ft)) return false;
    outFileTime = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    return true;
}

std::wstring GpuClassKeyForInstance(const std::wstring& instKey) {
    RegValue drv;
    try { drv = RegQueryValue(instKey, L"Driver"); } catch (const std::exception&) { return std::wstring(); }
    if (!drv.exists || drv.type != REG_SZ) return std::wstring();
    const std::wstring driver = RegStringFromBytes(drv.data);
    if (driver.empty() || driver.front() != L'{') return std::wstring();
    return std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + driver;
}

bool IsGpuBoardSerialPlaceholder(const std::string& text) {
    const std::string t = TrimAsciiWhitespace(text);
    if (t.empty()) return true;
    const std::string low = [&]() {
        std::string x = t;
        for (char& c : x) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return x;
    }();
    if (low == "n/a" || low == "na" || low == "none" || low == "null" ||
        low == "unknown" || low == "not available" || low == "not applicable" ||
        low == "not supported" || low == "default" || low == "0" ||
        low == "00000000" || low == "0000000000000000") return true;
    bool allZero = true;
    for (char c : low) {
        if (c != '0' && c != ' ') { allZero = false; break; }
    }
    return allZero;
}

bool BuildDerivedGpuMetadataData(const std::string& seedUtf8, const std::wstring& name,
                                 const RegValue& original, DWORD& outType, Bytes& outData) {
    if (!original.exists || !IsGpuMetadataValueName(name)) return false;
    const bool dateName = _wcsicmp(name.c_str(), kGpuDriverDateValueName) == 0;
    const bool dateDataName = _wcsicmp(name.c_str(), L"DriverDateData") == 0 ||
                              _wcsicmp(name.c_str(), L"DriverDateStamp") == 0;
    if (dateDataName && original.type == REG_BINARY && original.data.size() == 8) {
        uint64_t orig = 0;
        for (int i = 0; i < 8; ++i) orig |= static_cast<uint64_t>(original.data[i]) << (8 * i);
        uint64_t next = 0;
        if (!DeriveGpuDriverDateFileTime(seedUtf8, orig, next)) return false;
        outType = REG_BINARY;
        outData.assign(8, 0);
        for (int i = 0; i < 8; ++i) outData[i] = static_cast<uint8_t>((next >> (8 * i)) & 0xFF);
        return outData != original.data;
    }
    if (original.type == REG_MULTI_SZ) {
        const std::vector<std::wstring> items = ParseMultiSzBytes(original.data);
        if (items.empty()) return false;
        std::vector<std::wstring> derived;
        derived.reserve(items.size());
        bool changed = false;
        for (const std::wstring& item : items) {
            const std::string orig = WideToUtf8(item);
            std::string repl = orig;
            if (IsGpuBoardSerialValueName(name)) {
                if (!IsGpuBoardSerialPlaceholder(orig)) repl = DeriveGpuBoardSerial(seedUtf8, orig);
            } else if (dateName) {
                repl = DeriveGpuDriverDate(seedUtf8, orig);
            } else {
                repl = DeriveGpuDriverVersion(seedUtf8, orig);
            }
            if (repl != orig) changed = true;
            derived.push_back(Utf8ToWide(repl));
        }
        if (!changed) return false;
        outType = REG_MULTI_SZ;
        outData = MultiSzToBytes(derived);
        return outData != original.data;
    }
    if (original.type == REG_SZ || original.type == REG_EXPAND_SZ || original.type == REG_BINARY) {
        std::wstring text;
        if (!DecodeRegText(original, text) || text.empty()) return false;
        const std::string orig = WideToUtf8(text);
        std::string repl;
        if (IsGpuBoardSerialValueName(name)) {
            if (IsGpuBoardSerialPlaceholder(orig)) return false;
            repl = DeriveGpuBoardSerial(seedUtf8, orig);
        }
        else if (dateName) repl = DeriveGpuDriverDate(seedUtf8, orig);
        else repl = DeriveGpuDriverVersion(seedUtf8, orig);
        if (repl == orig) return false;
        if (!EncodeStringLikeBytes(original, Utf8ToWide(repl), outType, outData)) return false;
        return outData != original.data;
    }
    return false;
}

// Shared VBIOS derivation for apply planning and boot scrub replay. Preserves
// the original registry representation (REG_MULTI_SZ, REG_SZ/EXPAND_SZ or
// binary UTF-16 REG_BINARY), returns false when the value is absent/empty/
// unsupported or unchanged (e.g. no-digit version token). Existing VBIOS
// behavior is unchanged by the v4.5.27 GPU catalog: it applies to every GPU
// and is preserved when no catalog entry supplies the identity.
bool BuildDerivedVbiosData(const std::string& seedUtf8, const std::wstring& name,
                           const RegValue& original, DWORD& outType, Bytes& outData) {
    if (original.type == REG_MULTI_SZ) {
        const std::vector<std::wstring> items = ParseMultiSzBytes(original.data);
        if (items.empty()) return false;
        std::vector<std::wstring> derived;
        derived.reserve(items.size());
        bool changed = false;
        for (const std::wstring& item : items) {
            const std::string orig = WideToUtf8(item);
            const std::string repl = DeriveGpuVbiosTextValue(seedUtf8, name, orig);
            std::wstring w = Utf8ToWide(repl);
            if (w != item) changed = true;
            derived.push_back(std::move(w));
        }
        if (!changed) return false;
        outType = REG_MULTI_SZ;
        outData = MultiSzToBytes(derived);
        return outData != original.data;
    }
    if (original.type == REG_SZ || original.type == REG_EXPAND_SZ || original.type == REG_BINARY) {
        std::wstring text;
        if (!DecodeRegText(original, text) || text.empty()) return false;
        const std::string orig = WideToUtf8(text);
        const std::string repl = DeriveGpuVbiosTextValue(seedUtf8, name, orig);
        if (repl == orig) return false;
        outType = original.type;
        if (original.type == REG_BINARY) {
            outData = WStringToBytes(Utf8ToWide(repl));
            const bool hadNul = original.data.size() >= 2 && original.data[original.data.size() - 1] == 0 &&
                                original.data[original.data.size() - 2] == 0;
            if (hadNul) {
                outData.push_back(0);
                outData.push_back(0);
            }
        } else {
            outData = RegStringBytes(Utf8ToWide(repl));
        }
        return outData != original.data;
    }
    return false;
}

// Synthetic SMBIOS identity layer: Windows reads the BIOS-derived catalog via
// GetSystemFirmwareTable('RSMB', 0, ...) and presents it as a Type 1 SMBIOS
// record. The fields (serial, uuid, sku, family, product) are all derived from
// a master seed, but rendered organically like a real OEM's catalog entry.
struct SmbiosIdentity {
    bool ok = false;
    bool hasType0 = false, hasType1 = false, hasType2 = false, hasType3 = false, hasType4 = false;
    std::string serial, uuid, sku, family, product, manufacturer, version;
    Uuid16 uuidStd{};
    bool hasUuidStd = false;
    std::string biosVendor, biosVersion, biosDate;
    std::string boardManufacturer, boardProduct, boardVersion, boardSerial, boardAsset;
    std::string chassisManufacturer, chassisVersion, chassisSerial, chassisAsset;
    std::string processorManufacturer, processorVersion;
    uint8_t processorFamily = 0;
    uint16_t processorFamily2 = 0;
    uint8_t processorId[8] = {0};
    bool hasProcessorId = false;
    uint16_t processorCores = 0, processorThreads = 0;
    uint16_t processorMaxSpeed = 0, processorCurrentSpeed = 0;
};

std::string SmbiosString(const uint8_t* p, const uint8_t* end, uint8_t idx) {
    if (idx == 0) return std::string();
    uint32_t cur = 1;
    while (p < end) {
        if (*p == 0) return std::string();
        const uint8_t* start = p;
        while (p < end && *p != 0) ++p;
        if (cur == idx) return std::string(reinterpret_cast<const char*>(start), static_cast<size_t>(p - start));
        ++cur;
        if (p < end) ++p;
    }
    return std::string();
}

bool SmbiosEqualsFold(const std::string& a, const char* b) {
    size_t i = 0;
    for (; i < a.size() && b[i]; ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return i == a.size() && b[i] == 0;
}

// Mirrors lab/uefi/OemCfgUefi.c is_placeholder().
bool IsSmbiosPlaceholder(const std::string& s) {
    static const char* const kPh[] = {
        "", "None", "N/A", "Not Specified", "Not Available", "Unknown", "Default",
        "Default string", "To Be Filled By O.E.M.", "To be filled by O.E.M.",
        "System Serial Number", "System SKU Number", "System Family",
        "System Product Name", "Base Board Serial Number", "Baseboard Serial Number",
        "Baseboard Asset Tag", "Base Board Asset Tag",
        "Chassis Serial Number", "Chassis Serial", "Chassis Asset Tag",
        "System Asset Tag", "Asset Tag", "Asset Tag Number", "Asset-1234567890",
        "No Asset Tag", "OEM Asset Tag", "Not Applicable", "Not Present",
        "Not Known", "Serial Number", "Part Number", "0123456789", "123456789",
        "00000000", "XXXXXXXX", "OEM", "O.E.M.", "Notebook", "x.x", "0"
    };
    for (const char* p : kPh) {
        if (SmbiosEqualsFold(s, p)) return true;
    }
    return false;
}

// Multi-instance SMBIOS types mirror lab/uefi/OemCfgUefi.c make_domain_occ():
// occurrence 0 keeps the legacy unindexed domain; later occurrences get :<n>.
std::string SmbiosOccurrenceDomain(const std::string& base, size_t index) {
    if (index == 0) return base;
    return base + ":" + std::to_string(index);
}

// Mirrors lab/uefi/OemCfgUefi.c derive_pattern()/derive_family()/derive_uuid_le()
// so registry caches derived before reboot match the SMBIOS values Windows sees
// after the UEFI loader patches the table.
std::string DeriveSmbiosPattern(const std::string& seed, const std::string& domain,
                                const std::string& orig) {
    Hash32 cur = Sha256("hwidlab/smbios/v1/" + domain + ":" + seed);
    std::string out = orig;
    size_t idx = 0;
    for (size_t i = 0; i < orig.size(); ++i) {
        const char c = orig[i];
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
            if (idx >= cur.size()) {
                cur = Sha256(std::string(reinterpret_cast<const char*>(cur.data()), cur.size()));
                idx = 0;
            }
            const uint8_t b = cur[idx++];
            if (c >= '0' && c <= '9') out[i] = static_cast<char>('0' + (b % 10));
            else if (c >= 'A' && c <= 'Z') out[i] = static_cast<char>('A' + (b % 26));
            else out[i] = static_cast<char>('a' + (b % 26));
        }
    }
    return out;
}

std::string DeriveSmbiosDate(const std::string& seed, const std::string& domain,
                             const std::string& orig) {
    auto sep = [](char c) { return c == '/' || c == '-'; };
    auto digits = [](const std::string& s, size_t pos, size_t n) {
        for (size_t i = 0; i < n; ++i) {
            if (s[pos + i] < '0' || s[pos + i] > '9') return false;
        }
        return true;
    };
    const size_t n = orig.size();
    Hash32 h = Sha256("hwidlab/smbios/v1/" + domain + ":" + seed);
    std::string out = orig;
    auto put2 = [&](size_t pos, unsigned v) {
        out[pos] = static_cast<char>('0' + (v / 10) % 10);
        out[pos + 1] = static_cast<char>('0' + v % 10);
    };
    auto put4 = [&](size_t pos, unsigned v) {
        out[pos] = static_cast<char>('0' + (v / 1000) % 10);
        out[pos + 1] = static_cast<char>('0' + (v / 100) % 10);
        out[pos + 2] = static_cast<char>('0' + (v / 10) % 10);
        out[pos + 3] = static_cast<char>('0' + v % 10);
    };
    if (n == 10 && sep(orig[2]) && sep(orig[5]) && digits(orig, 0, 2) &&
        digits(orig, 3, 2) && digits(orig, 6, 4)) {
        put2(0, 1 + static_cast<unsigned>(h[0]) % 12);
        put2(3, 1 + static_cast<unsigned>(h[1]) % 28);
        put4(6, 2000 + static_cast<unsigned>(h[2]) % 100);
        return out;
    }
    if (n == 10 && sep(orig[4]) && sep(orig[7]) && digits(orig, 0, 4) &&
        digits(orig, 5, 2) && digits(orig, 8, 2)) {
        put4(0, 2000 + static_cast<unsigned>(h[0]) % 100);
        put2(5, 1 + static_cast<unsigned>(h[1]) % 12);
        put2(8, 1 + static_cast<unsigned>(h[2]) % 28);
        return out;
    }
    if (n == 8 && sep(orig[2]) && sep(orig[5]) && digits(orig, 0, 2) &&
        digits(orig, 3, 2) && digits(orig, 6, 2)) {
        put2(0, 1 + static_cast<unsigned>(h[0]) % 12);
        put2(3, 1 + static_cast<unsigned>(h[1]) % 28);
        put2(6, static_cast<unsigned>(h[2]) % 100);
        return out;
    }
    return DeriveSmbiosPattern(seed, domain, orig);
}

std::string DeriveSmbiosFamily(const std::string& seed, const std::string& domain,
                               const std::string& orig);

std::string DeriveSmbiosField(const std::string& seed, const std::string& base, size_t index,
                              const std::string& orig, bool family = false) {
    if (orig.empty() || IsSmbiosPlaceholder(orig)) return std::string();
    const std::string domain = SmbiosOccurrenceDomain(base, index);
    return family ? DeriveSmbiosFamily(seed, domain, orig)
                  : DeriveSmbiosPattern(seed, domain, orig);
}

std::string DeriveSmbiosDateField(const std::string& seed, const std::string& orig,
                                  size_t index = 0) {
    if (orig.empty() || IsSmbiosPlaceholder(orig)) return std::string();
    return DeriveSmbiosDate(seed, SmbiosOccurrenceDomain("bios-date", index), orig);
}

// v4.5.18 Type 3 Chassis Serial policy: mirror OemCfgUefi.c and derive every
// non-empty original string under the dedicated chassis-serial domain,
// including generic firmware placeholders such as "Chassis Serial Number"
// that Windows exposes as Win32_SystemEnclosure.SerialNumber. Empty/unset
// stays untouched; other SMBIOS fields keep the placeholder-preserving policy.
std::string DeriveSmbiosChassisSerialAt(const std::string& seed, const std::string& orig,
                                         size_t index) {
    if (orig.empty()) return std::string();
    return DeriveSmbiosPattern(seed, SmbiosOccurrenceDomain("chassis-serial", index), orig);
}

std::string DeriveSmbiosChassisSerial(const std::string& seed, const std::string& orig) {
    return DeriveSmbiosChassisSerialAt(seed, orig, 0);
}

std::string DeriveSmbiosFamily(const std::string& seed, const std::string& domain,
                               const std::string& orig) {
    std::string out;
    bool changed = false;
    size_t i = 0;
    while (i < orig.size()) {
        const size_t st = i;
        while (i < orig.size() && orig[i] != ' ') ++i;
        const size_t wl = i - st;
        bool code = false;
        for (size_t k = 0; k < wl; ++k) {
            const char c = orig[st + k];
            if ((c >= '0' && c <= '9') || c == '_' || c == '-') { code = true; break; }
        }
        if (code && wl > 0) {
            out += DeriveSmbiosPattern(seed, domain, orig.substr(st, wl));
            changed = true;
        } else {
            out.append(orig, st, wl);
        }
        if (i < orig.size() && orig[i] == ' ') out.push_back(' ');
        if (i < orig.size()) ++i;
    }
    if (!changed) return DeriveSmbiosPattern(seed, domain, orig);
    return out;
}

Uuid16 SmbiosUuidLeToStd(const uint8_t* raw) {
    Uuid16 v{};
    v[0] = raw[3]; v[1] = raw[2]; v[2] = raw[1]; v[3] = raw[0];
    v[4] = raw[5]; v[5] = raw[4];
    v[6] = raw[7]; v[7] = raw[6];
    for (size_t i = 8; i < 16; ++i) v[i] = raw[i];
    return v;
}

void SmbiosUuidStdToLe(const Uuid16& v, uint8_t* raw) {
    raw[0] = v[3]; raw[1] = v[2]; raw[2] = v[1]; raw[3] = v[0];
    raw[4] = v[5]; raw[5] = v[4];
    raw[6] = v[7]; raw[7] = v[6];
    for (size_t i = 8; i < 16; ++i) raw[i] = v[i];
}

Hash32 DeriveSmbiosHash(const std::string& seed, const std::string& domain) {
    return Sha256("hwidlab/smbios/v1/" + domain + ":" + seed);
}

std::string FormatSmbiosUuidCompact(const Uuid16& v, bool upper) {
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    out.reserve(32);
    for (uint8_t b : v) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

// Mirrors lab/uefi/OemCfgUefi.c derive_uuid_le(): standard 16-byte UUID value
// where the first 10 bytes come from the existing system-uuid hash with RFC
// 4122 v4/variant bits and the last 6 bytes are the canonical netcfg v2
// Ethernet/global MAC derivation from the ORIGINAL UUID's last 6 bytes (raw
// SMBIOS Type 1 bytes 10..15, identical to standard bytes 10..15 after the
// bytes_le field swaps). origStd is the ORIGINAL standard-order UUID value.
Uuid16 DeriveSmbiosUuid(const std::string& seed, const std::string& domain,
                        const Uuid16& origStd) {
    Hash32 h = DeriveSmbiosHash(seed, domain);
    h[6] = static_cast<uint8_t>((h[6] & 0x0F) | 0x40);
    h[8] = static_cast<uint8_t>((h[8] & 0x3F) | 0x80);
    Mac6 origMac{origStd[10], origStd[11], origStd[12],
                 origStd[13], origStd[14], origStd[15]};
    const Mac6 mac = DeriveMacFromOriginal(seed, origMac);
    for (size_t i = 0; i < 6; ++i) h[10 + i] = mac[i];
    Uuid16 out{};
    std::copy(h.begin(), h.begin() + 16, out.begin());
    return out;
}

// ---------------------------------------------------------------------------
// CPU identity profile catalog (V5.0.1 CPU/SPD layer)
//
// Shared by CfgCtl registry/WMI cache planning, live SMBIOS Type 4/7 cache
// rewriting, and mirrored in OemCfgUefi.c and OemCfgFilter.c so the profile,
// CPUID signature, ProcessorId, clocks, cores, caches and microcode agree
// across every view. Selection is deterministic from the master seed + vendor
// class; the original clock suffix (if any) is preserved.
// ---------------------------------------------------------------------------
struct CpuProfile {
    const char* brand;
    const char* vendor;
    const char* manufacturer;
    uint8_t family;
    uint8_t model;
    uint8_t stepping;
    uint32_t signature;
    uint32_t featureEdx;
    uint8_t familyEnum;
    uint16_t family2Enum;
    uint16_t cores;
    uint16_t threads;
    uint16_t baseMhz;
    uint16_t maxMhz;
    uint32_t microcode;
    uint32_t l1Kb;
    uint32_t l2Kb;
    uint32_t l3Kb;
};

const CpuProfile kCpuIntelProfiles[] = {
    {"Intel(R) Core(TM) i7-1165G7", "GenuineIntel", "Intel(R) Corporation",
     6, 140, 1, 0x000806C1u, 0xBFEBFBFFu, 0xC6, 0x0302u, 4, 8, 2800, 4700,
     0x000000B4u, 320, 5120, 12288},
    {"Intel(R) Core(TM) i5-12400", "GenuineIntel", "Intel(R) Corporation",
     6, 151, 2, 0x00090672u, 0xBFEBFBFFu, 0xCD, 0x0301u, 6, 12, 2500, 4400,
     0x00000032u, 480, 7680, 18432},
    {"Intel(R) Core(TM) i9-13900K", "GenuineIntel", "Intel(R) Corporation",
     6, 183, 1, 0x000B0671u, 0xBFEBFBFFu, 0xCF, 0x0303u, 24, 32, 3000, 5800,
     0x00000113u, 1920, 32768, 36864},
    {"Intel(R) Xeon(R) Silver 4314 CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 106, 4, 0x000606A4u, 0xBFEBFBFFu, 0xB3, 0x0000u, 16, 32, 2400, 3400,
     0x0D000375u, 1280, 20480, 24576}
};
const CpuProfile kCpuAmdProfiles[] = {
    {"AMD Ryzen 5 5600X 6-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 33, 0, 0x00A20F10u, 0x178BFBFFu, 0x6B, 0x0000u, 6, 12, 3700, 4600,
     0x0A201025u, 384, 3072, 32768},
    {"AMD Ryzen 7 5800X 8-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 33, 0, 0x00A20F10u, 0x178BFBFFu, 0x6B, 0x0000u, 8, 16, 3800, 4700,
     0x0A201025u, 512, 4096, 32768},
    {"AMD Ryzen 9 7945HX with Radeon Graphics", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 97, 1, 0x00A60F11u, 0x178BFBFFu, 0x6B, 0x0000u, 16, 32, 2500, 5400,
     0x0A201025u, 1024, 16384, 65536},
    {"AMD EPYC 7543 32-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 1, 1, 0x00A00F11u, 0x178BFBFFu, 0x6B, 0x0000u, 32, 64, 2800, 3700,
     0x0A201025u, 2048, 16384, 262144}
};
const CpuProfile kCpuArmProfiles[] = {
    {"Snapdragon(R) X Elite - X1E78100 - Qualcomm(R) Oryon(TM) CPU", "Qualcomm",
     "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 12, 12, 3400, 4200, 0x00000000u, 0, 12288, 0},
    {"Snapdragon(R) 8cx Gen 3 Compute Platform", "Qualcomm",
     "Qualcomm Technologies, Inc.", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 8, 8, 2400, 3000, 0x00000000u, 512, 2048, 0},
    {"Neoverse-N1", "ARM", "Arm Limited", 0xFE, 0, 0, 0x00000000u, 0x00000000u,
     0xFE, 0x0101u, 16, 16, 2000, 2600, 0x00000000u, 1024, 8192, 32768}
};
const CpuProfile kCpuVirtualProfiles[] = {
    {"Intel(R) Xeon(R) Platinum 8375C CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 106, 6, 0x000606A6u, 0xBFEBFBFFu, 0xB3, 0x0000u, 32, 64, 2900, 3500,
     0x0D000375u, 2560, 40960, 55296},
    {"AMD EPYC 7R13 Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 1, 1, 0x00A00F11u, 0x178BFBFFu, 0x6B, 0x0000u, 48, 96, 2650, 3725,
     0x0A201025u, 3072, 24576, 196608},
    {"Intel(R) Xeon(R) Gold 6248R CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 85, 7, 0x00050657u, 0xBFEBFBFFu, 0xB3, 0x0000u, 24, 48, 3000, 4000,
     0x05003604u, 1536, 24576, 36864}
};
const CpuProfile kCpuGenericProfiles[] = {
    {"Intel(R) Core(TM) i5-10400 CPU", "GenuineIntel", "Intel(R) Corporation",
     6, 165, 5, 0x000A0655u, 0xBFEBFBFFu, 0xCD, 0x0301u, 6, 12, 2900, 4300,
     0x000000ECu, 384, 1536, 12288},
    {"AMD Ryzen 5 3600 6-Core Processor", "AuthenticAMD", "Advanced Micro Devices, Inc.",
     25, 113, 0, 0x00A70F10u, 0x178BFBFFu, 0x6B, 0x0000u, 6, 12, 3600, 4200,
     0x08701021u, 384, 3072, 32768}
};

const char* CpuClassForText(const std::string& text) {
    std::string low = text;
    for (char& c : low) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    auto has = [&](const char* n) { return low.find(n) != std::string::npos; };
    if (has("qemu") || has("virtual") || has("kvm") || has("vmware") || has("hyper-v")) return "virtual";
    if (has("amd") || has("ryzen") || has("epyc") || has("athlon") ||
        has("sempron") || has("authenticamd") || has("fx-")) return "amd";
    if (has("intel") || has("xeon") || has("pentium") || has("celeron") ||
        has("genuineintel")) return "intel";
    if (has("arm") || has("qualcomm") || has("snapdragon") || has("oryon") ||
        has("cortex") || has("neoverse") || has("apple") || has("mediatek")) return "arm";
    return "generic";
}

void CpuProfilesForClass(const char* cls, const CpuProfile** items, size_t* count) {
    if (strcmp(cls, "virtual") == 0) {
        *items = kCpuVirtualProfiles;
        *count = sizeof(kCpuVirtualProfiles) / sizeof(kCpuVirtualProfiles[0]);
    } else if (strcmp(cls, "amd") == 0) {
        *items = kCpuAmdProfiles;
        *count = sizeof(kCpuAmdProfiles) / sizeof(kCpuAmdProfiles[0]);
    } else if (strcmp(cls, "intel") == 0) {
        *items = kCpuIntelProfiles;
        *count = sizeof(kCpuIntelProfiles) / sizeof(kCpuIntelProfiles[0]);
    } else if (strcmp(cls, "arm") == 0) {
        *items = kCpuArmProfiles;
        *count = sizeof(kCpuArmProfiles) / sizeof(kCpuArmProfiles[0]);
    } else {
        *items = kCpuGenericProfiles;
        *count = sizeof(kCpuGenericProfiles) / sizeof(kCpuGenericProfiles[0]);
    }
}

std::string CpuClockSuffix(const std::string& orig) {
    const size_t p = orig.rfind(" @ ");
    if (p != std::string::npos && p + 3 < orig.size()) return orig.substr(p);
    return std::string();
}

std::string TrimCpuText(const std::string& raw) {
    std::string s = raw;
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\0')) s.pop_back();
    return s;
}

const CpuProfile* SelectCpuProfile(const std::string& seed, const std::string& version,
                                   const std::string& manufacturer) {
    const std::string cls = CpuClassForText(version + " " + manufacturer);
    const CpuProfile* items = nullptr;
    size_t count = 0;
    CpuProfilesForClass(cls.c_str(), &items, &count);
    if (items == nullptr || count == 0) return nullptr;
    const Hash32 h = Sha256("hwidlab/cpu-profile/v2/" + seed + ":" + cls);
    const size_t start = static_cast<size_t>(h[0]) % count;
    const std::string orig = TrimCpuText(version);
    const std::string suffix = CpuClockSuffix(orig);
    for (size_t attempt = 0; attempt < count; ++attempt) {
        const CpuProfile* cand = &items[(start + attempt) % count];
        if (std::string(cand->brand) + suffix != orig) return cand;
    }
    return &items[start];
}

std::string DerivedCpuNameFrom(const std::string& seed, const std::string& version,
                               const std::string& manufacturer) {
    const std::string orig = TrimCpuText(version);
    if (orig.empty()) return version;
    const CpuProfile* prof = SelectCpuProfile(seed, orig, manufacturer);
    if (prof == nullptr) return version;
    const std::string suffix = CpuClockSuffix(orig);
    return std::string(prof->brand) + suffix;
}

std::string DerivedCpuName(const std::string& seed, const std::string& origRaw) {
    return DerivedCpuNameFrom(seed, origRaw, std::string());
}

std::string DerivedCpuVendor(const std::string& seed, const std::string& orig) {
    const CpuProfile* prof = SelectCpuProfile(seed, orig, std::string());
    return prof ? std::string(prof->vendor) : std::string();
}

std::string DerivedCpuManufacturer(const std::string& seed, const std::string& orig) {
    const CpuProfile* prof = SelectCpuProfile(seed, orig, std::string());
    return prof ? std::string(prof->manufacturer) : std::string();
}

std::string DerivedCpuIdentifier(const std::string& seed, const std::string& orig) {
    const CpuProfile* prof = SelectCpuProfile(seed, orig, std::string());
    if (prof == nullptr) return std::string();
    std::string low = orig;
    for (char& c : low) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    const char* arch = "Intel64";
    if (std::string(prof->vendor) == "AuthenticAMD" || low.find("amd") != std::string::npos) arch = "AMD64";
    else if (std::string(prof->vendor) == "ARM" || std::string(prof->vendor) == "Qualcomm" ||
             low.find("arm") != std::string::npos || low.find("snapdragon") != std::string::npos) arch = "ARM64";
    else if (std::string(prof->vendor) == "GenuineIntel" || low.find("intel") != std::string::npos) arch = "Intel64";
    return std::string(arch) + " Family " + std::to_string(prof->family) +
           " Model " + std::to_string(prof->model) +
           " Stepping " + std::to_string(prof->stepping);
}

std::string FormatCpuHex32(uint32_t v) {
    char buf[12];
    std::snprintf(buf, sizeof(buf), "%08X", static_cast<unsigned>(v));
    return std::string(buf);
}

std::string DerivedCpuProcessorId(const std::string& seed, const std::string& orig) {
    const CpuProfile* prof = SelectCpuProfile(seed, orig, std::string());
    if (prof == nullptr) return std::string();
    return FormatCpuHex32(prof->featureEdx) + FormatCpuHex32(prof->signature);
}

uint32_t DerivedCpuFeatureSet(const std::string& seed, const std::string& orig) {
    const CpuProfile* prof = SelectCpuProfile(seed, orig, std::string());
    return prof ? prof->featureEdx : 0;
}

uint32_t DerivedCpuClockMhz(const std::string& seed, const std::string& orig) {
    const CpuProfile* prof = SelectCpuProfile(seed, orig, std::string());
    return prof ? prof->baseMhz : 0;
}

Bytes DerivedCpuUcode(const std::string& seed, const std::string& origName,
                      const std::wstring& valueName, const Bytes& orig) {
    if (orig.empty() || orig.size() > 32) return orig;
    const CpuProfile* prof = SelectCpuProfile(seed, origName, std::string());
    const Hash32 h = Sha256("hwidlab/cpu-ucode/v2/" + seed + ":" + WideToUtf8(valueName) + ":" +
                            HexEncode(orig));
    uint32_t rev = prof ? prof->microcode : 0u;
    rev ^= static_cast<uint32_t>(h[0]) | (static_cast<uint32_t>(h[1]) << 8) |
           (static_cast<uint32_t>(h[2]) << 16);
    Bytes out(orig.size(), 0);
    const size_t active = std::min<size_t>(orig.size(), 4);
    for (size_t i = 0; i < active; ++i) out[i] = static_cast<uint8_t>((rev >> (8 * i)) & 0xFF);
    for (size_t i = active; i < orig.size(); ++i) {
        out[i] = (orig[i] == 0) ? 0 : h[(i + 1) % h.size()];
    }
    bool any = false;
    for (uint8_t b : out) if (b != 0) any = true;
    if (!any) out[0] = 1;
    if (out == orig) {
        out[0] = static_cast<uint8_t>(out[0] ^ 0x5A);
        if (out[0] == 0) out[0] = 1;
    }
    return out;
}

struct SmbiosStringSpan {
    size_t off = 0;  // absolute offset in the raw SMBIOS blob (incl. 8-byte header)
    size_t len = 0;
};

struct SmbiosTableStruct {
    uint8_t type = 0;
    uint8_t fmtLen = 0;
    size_t fmtOff = 0;  // absolute offset of formatted area in the blob
    std::vector<SmbiosStringSpan> strings;
};

struct SmbiosTablePatchInfo {
    bool changed = false;
    int applied = 0;
    int skipped = 0;
    std::string reason;
};

// Parse RawSMBIOSData (8-byte header + SMBIOS structure table) with the same
// limits/termination rules as OemCfgUefi.c parse_table(): <=192 structures,
// <=24 strings per structure, strings <=255 bytes, Type 127 terminator.
bool ParseSmbiosRawBlob(const Bytes& blob, std::vector<SmbiosTableStruct>& out,
                        size_t& tableLen, std::string& reason, size_t* usedLen = nullptr) {
    out.clear();
    tableLen = 0;
    if (usedLen) *usedLen = 0;
    if (blob.size() < 8) { reason = "smbios_blob_short"; return false; }
    const uint32_t tlen = static_cast<uint32_t>(blob[4]) |
                          (static_cast<uint32_t>(blob[5]) << 8) |
                          (static_cast<uint32_t>(blob[6]) << 16) |
                          (static_cast<uint32_t>(blob[7]) << 24);
    if (tlen < 4 || static_cast<size_t>(tlen) > blob.size() - 8) {
        reason = "smbios_length_invalid";
        return false;
    }
    tableLen = tlen;
    const uint8_t* t = blob.data() + 8;
    const size_t n = tlen;
    size_t p = 0;
    bool sawEnd = false;
    while (p < n) {
        if (n - p < 4) { reason = "smbios_structure_truncated"; return false; }
        const uint8_t type = t[p];
        const uint8_t slen = t[p + 1];
        if (slen < 4 || static_cast<size_t>(slen) > n - p) {
            reason = "smbios_structure_length_invalid";
            return false;
        }
        if (out.size() >= 192) { reason = "smbios_too_many_structures"; return false; }
        const size_t q = p + slen;
        size_t qe = q;
        while (qe + 1 < n && !(t[qe] == 0 && t[qe + 1] == 0)) ++qe;
        if (qe + 1 >= n) { reason = "smbios_string_set_unterminated"; return false; }
        SmbiosTableStruct st;
        st.type = type;
        st.fmtLen = slen;
        st.fmtOff = 8 + p;
        size_t r = q;
        while (r < qe) {
            size_t e = r;
            while (e < qe && t[e] != 0) ++e;
            const size_t sl = e - r;
            if (sl > 255) { reason = "smbios_string_too_long"; return false; }
            if (st.strings.size() >= 24) { reason = "smbios_too_many_strings"; return false; }
            st.strings.push_back(SmbiosStringSpan{8 + r, sl});
            r = e + 1;
        }
        out.push_back(std::move(st));
        p = qe + 2;
        if (type == 127) { sawEnd = true; break; }
    }
    if (!sawEnd) { reason = "smbios_end_structure_missing"; return false; }
    if (usedLen) *usedLen = p;
    return true;
}

bool SmbiosTableGetString(const Bytes& blob, const SmbiosTableStruct& s, uint8_t idx,
                          std::string& out) {
    if (idx == 0 || static_cast<size_t>(idx) > s.strings.size()) return false;
    const SmbiosStringSpan& sp = s.strings[static_cast<size_t>(idx) - 1];
    if (sp.off + sp.len > blob.size()) return false;
    out.assign(reinterpret_cast<const char*>(blob.data() + sp.off), sp.len);
    return true;
}

bool SmbiosTableSetString(Bytes& blob, const SmbiosTableStruct& s, uint8_t idx,
                          const std::string& value) {
    if (idx == 0 || static_cast<size_t>(idx) > s.strings.size()) return false;
    const SmbiosStringSpan& sp = s.strings[static_cast<size_t>(idx) - 1];
    if (value.size() != sp.len || sp.off + sp.len > blob.size()) return false;
    if (!value.empty()) std::memcpy(blob.data() + sp.off, value.data(), value.size());
    return true;
}

bool SmbiosTableGetFieldString(const Bytes& blob, const SmbiosTableStruct& s, size_t off,
                               std::string& out) {
    if (off >= s.fmtLen) return false;
    return SmbiosTableGetString(blob, s, blob[s.fmtOff + off], out);
}

struct SmbiosToken {
    std::string orig;
    std::string repl;
};

void SmbiosRecordToken(std::vector<SmbiosToken>& tokens, const std::string& orig,
                       const std::string& repl) {
    if (orig.size() < 4 || orig.size() != repl.size() || orig == repl) return;
    for (const SmbiosToken& t : tokens) {
        if (t.orig == orig) return;
    }
    if (tokens.size() >= 64) return;
    tokens.push_back(SmbiosToken{orig, repl});
}

// Rewrite the same SMBIOS fields/domains OemCfgUefi.c apply_patches() derives:
// Type 0/1/2/3/4/11/17/22 with identical placeholder policy, indexed domains,
// Type 11 token scrubbing and Type 1 MAC-coherent UUID/serial relation. All
// replacements preserve the original string/field lengths so the table layout,
// header length and total blob size stay byte-valid; malformed/unsupported
// input leaves out == input and returns false (callers must no-op safely).
bool BuildDerivedSmbiosTable(const std::string& seed, const Bytes& input, Bytes& output,
                             SmbiosTablePatchInfo* outInfo = nullptr) {
    SmbiosTablePatchInfo info;
    output = input;
    std::vector<SmbiosTableStruct> structs;
    size_t tableLen = 0, usedLen = 0;
    if (!ParseSmbiosRawBlob(input, structs, tableLen, info.reason, &usedLen)) {
        if (outInfo) *outInfo = info;
        return false;
    }
    Bytes blob = input;
    std::vector<SmbiosToken> tokens;
    struct SbOverride { size_t si; size_t off; std::string value; };
    std::vector<SbOverride> overrides;
    const CpuProfile* cpuProf = nullptr;
    for (const SmbiosTableStruct& s : structs) {
        if (s.type != 4) continue;
        std::string origMfg, origVer;
        if (s.fmtLen > 0x07) SmbiosTableGetFieldString(blob, s, 0x07, origMfg);
        if (s.fmtLen > 0x10) SmbiosTableGetFieldString(blob, s, 0x10, origVer);
        if (!origVer.empty() || !origMfg.empty()) {
            cpuProf = SelectCpuProfile(seed, origVer, origMfg);
        }
        break;
    }
    auto writeLe16 = [&](size_t off, uint16_t v) {
        blob[off] = static_cast<uint8_t>(v & 0xFF);
        blob[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    };
    auto writeLe32 = [&](size_t off, uint32_t v) {
        blob[off] = static_cast<uint8_t>(v & 0xFF);
        blob[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
        blob[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
        blob[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
    };
    auto patternField = [&](const SmbiosTableStruct& s, size_t off, const std::string& domain,
                            bool record) {
        if (off >= s.fmtLen) { info.skipped++; return; }
        std::string orig;
        if (!SmbiosTableGetFieldString(blob, s, off, orig) || IsSmbiosPlaceholder(orig)) {
            info.skipped++;
            return;
        }
        const std::string val = DeriveSmbiosPattern(seed, domain, orig);
        const uint8_t idx = blob[s.fmtOff + off];
        if (val.size() != orig.size() || !SmbiosTableSetString(blob, s, idx, val)) {
            info.skipped++;
            return;
        }
        info.applied++;
        if (record) SmbiosRecordToken(tokens, orig, val);
    };
    auto dateField = [&](const SmbiosTableStruct& s, size_t off, const std::string& domain) {
        if (off >= s.fmtLen) { info.skipped++; return; }
        std::string orig;
        if (!SmbiosTableGetFieldString(blob, s, off, orig) || IsSmbiosPlaceholder(orig)) {
            info.skipped++;
            return;
        }
        const std::string val = DeriveSmbiosDate(seed, domain, orig);
        const uint8_t idx = blob[s.fmtOff + off];
        if (val.size() != orig.size() || !SmbiosTableSetString(blob, s, idx, val)) {
            info.skipped++;
            return;
        }
        info.applied++;
        SmbiosRecordToken(tokens, orig, val);
    };
    auto familyField = [&](const SmbiosTableStruct& s, size_t off, const std::string& domain) {
        if (off >= s.fmtLen) { info.skipped++; return; }
        std::string orig;
        if (!SmbiosTableGetFieldString(blob, s, off, orig) || IsSmbiosPlaceholder(orig)) {
            info.skipped++;
            return;
        }
        const std::string val = DeriveSmbiosFamily(seed, domain, orig);
        const uint8_t idx = blob[s.fmtOff + off];
        if (val.size() != orig.size() || !SmbiosTableSetString(blob, s, idx, val)) {
            info.skipped++;
            return;
        }
        info.applied++;
        SmbiosRecordToken(tokens, orig, val);
    };
    auto indexedPattern = [&](const SmbiosTableStruct& s, size_t off, const std::string& base,
                              size_t idx) {
        patternField(s, off, SmbiosOccurrenceDomain(base, idx), true);
    };
    auto memPattern = [&](const SmbiosTableStruct& s, size_t off, const std::string& base,
                          size_t idx) {
        // OemCfgUefi.c patch_mem_string uses make_domain() (always "
        // base:<n>" including occurrence 0).
        patternField(s, off, base + ":" + std::to_string(idx), true);
    };
    auto memId16 = [&](const SmbiosTableStruct& s, size_t off, const std::string& base,
                       size_t idx) {
        if (off + 2 > s.fmtLen) return;
        const uint16_t orig = static_cast<uint16_t>(blob[s.fmtOff + off]) |
                              (static_cast<uint16_t>(blob[s.fmtOff + off + 1]) << 8);
        if (orig == 0) return;
        const Hash32 h = DeriveSmbiosHash(seed, base + ":" + std::to_string(idx));
        uint16_t val = static_cast<uint16_t>((static_cast<uint16_t>(h[0]) << 8) | h[1]);
        if (val == 0) val = 1;
        blob[s.fmtOff + off] = static_cast<uint8_t>(val & 0xFF);
        blob[s.fmtOff + off + 1] = static_cast<uint8_t>((val >> 8) & 0xFF);
        info.applied++;
    };

    size_t t2Idx = 0, t3Idx = 0, t4Idx = 0, t22Idx = 0, memIdx = 0;
    size_t type2Count = 0, type17Count = 0;
    for (size_t si = 0; si < structs.size(); ++si) {
        const SmbiosTableStruct& s = structs[si];
        if (s.type == 2) type2Count++;
        if (s.type == 17) type17Count++;
        if (s.type == 0) {
            patternField(s, 0x04, "bios-vendor", true);
            patternField(s, 0x05, "bios-version", true);
            dateField(s, 0x08, "bios-date");
        } else if (s.type == 1) {
            patternField(s, 0x04, "system-manufacturer", true);
            patternField(s, 0x05, "system-product", true);
            patternField(s, 0x06, "system-version", true);
            patternField(s, 0x07, "system-serial", true);
            if (s.fmtLen >= 0x18) {
                const uint8_t* oldRaw = blob.data() + s.fmtOff + 0x08;
                const Uuid16 oldStd = SmbiosUuidLeToStd(oldRaw);
                const Uuid16 newStd = DeriveSmbiosUuid(seed, "system-uuid", oldStd);
                uint8_t newRaw[16];
                SmbiosUuidStdToLe(newStd, newRaw);
                std::memcpy(blob.data() + s.fmtOff + 0x08, newRaw, 16);
                info.applied++;
                bool zero = true, ones = true;
                for (size_t k = 0; k < 16; ++k) {
                    const uint8_t b = oldRaw[k];
                    if (b != 0x00) zero = false;
                    if (b != 0xFF) ones = false;
                }
                if (!(zero || ones)) {
                    for (int form = 0; form < 6; ++form) {
                        const bool upper = (form % 2) == 0;
                        const bool braces = (form == 2 || form == 3);
                        const bool hyphens = form < 4;
                        const std::string before = hyphens
                            ? FormatUuid(oldStd, braces, upper, false)
                            : FormatSmbiosUuidCompact(oldStd, upper);
                        const std::string after = hyphens
                            ? FormatUuid(newStd, braces, upper, false)
                            : FormatSmbiosUuidCompact(newStd, upper);
                        SmbiosRecordToken(tokens, before, after);
                    }
                }
            } else {
                info.skipped++;
            }
            patternField(s, 0x19, "system-sku", true);
            familyField(s, 0x1A, "system-family");
        } else if (s.type == 2) {
            const size_t idx = t2Idx++;
            indexedPattern(s, 0x04, "baseboard-manufacturer", idx);
            indexedPattern(s, 0x05, "baseboard-product", idx);
            indexedPattern(s, 0x06, "baseboard-version", idx);
            indexedPattern(s, 0x07, "baseboard-serial", idx);
            indexedPattern(s, 0x08, "baseboard-asset", idx);
        } else if (s.type == 3) {
            const size_t idx = t3Idx++;
            indexedPattern(s, 0x04, "chassis-manufacturer", idx);
            indexedPattern(s, 0x06, "chassis-version", idx);
            if (s.fmtLen > 0x07) {
                std::string orig;
                if (SmbiosTableGetFieldString(blob, s, 0x07, orig) && !orig.empty()) {
                    const std::string domain = SmbiosOccurrenceDomain("chassis-serial", idx);
                    const std::string val = DeriveSmbiosPattern(seed, domain, orig);
                    const uint8_t strIdx = blob[s.fmtOff + 0x07];
                    if (val.size() == orig.size() &&
                        SmbiosTableSetString(blob, s, strIdx, val)) {
                        info.applied++;
                        if (!IsSmbiosPlaceholder(orig)) SmbiosRecordToken(tokens, orig, val);
                    } else {
                        info.skipped++;
                    }
                } else {
                    info.skipped++;
                }
            }
            if (s.fmtLen > 0x08) indexedPattern(s, 0x08, "chassis-asset", idx);
            if (s.fmtLen >= 0x12) {
                bool set = false;
                for (size_t k = 0; k < 4; ++k) {
                    const uint8_t b = blob[s.fmtOff + 0x0E + k];
                    if (b != 0x00 && b != 0xFF) set = true;
                }
                if (set) {
                    const Hash32 h =
                        DeriveSmbiosHash(seed, SmbiosOccurrenceDomain("chassis-oem", idx));
                    std::memcpy(blob.data() + s.fmtOff + 0x0E, h.data(), 4);
                    info.applied++;
                } else {
                    info.skipped++;
                }
            } else {
                info.skipped++;
            }
        } else if (s.type == 4) {
            const size_t idx = t4Idx++;
            std::string origMfg, origVer;
            if (s.fmtLen > 0x07) SmbiosTableGetFieldString(blob, s, 0x07, origMfg);
            if (s.fmtLen > 0x10) SmbiosTableGetFieldString(blob, s, 0x10, origVer);
            indexedPattern(s, 0x07, "processor-manufacturer", idx);
            indexedPattern(s, 0x10, "processor-version", idx);
            indexedPattern(s, 0x20, "processor-serial", idx);
            indexedPattern(s, 0x21, "processor-asset", idx);
            indexedPattern(s, 0x22, "processor-part", idx);
            const CpuProfile* prof = (!origVer.empty() || !origMfg.empty())
                                         ? SelectCpuProfile(seed, origVer, origMfg)
                                         : nullptr;
            if (prof != nullptr) {
                if (s.fmtLen > 0x06) blob[s.fmtOff + 0x06] = prof->familyEnum;
                if (s.fmtLen >= 0x10) {
                    writeLe32(s.fmtOff + 0x08, prof->signature);
                    writeLe32(s.fmtOff + 0x0C, prof->featureEdx);
                    info.applied++;
                }
                if (s.fmtLen >= 0x18) {
                    writeLe16(s.fmtOff + 0x12, 100);
                    writeLe16(s.fmtOff + 0x14, prof->maxMhz);
                    writeLe16(s.fmtOff + 0x16, prof->baseMhz);
                    info.applied++;
                }
                if (s.fmtLen >= 0x26) {
                    blob[s.fmtOff + 0x23] = static_cast<uint8_t>(prof->cores > 255 ? 255 : prof->cores);
                    blob[s.fmtOff + 0x24] = blob[s.fmtOff + 0x23];
                    blob[s.fmtOff + 0x25] = static_cast<uint8_t>(prof->threads > 255 ? 255 : prof->threads);
                    info.applied++;
                }
                if (s.fmtLen >= 0x2A) {
                    writeLe16(s.fmtOff + 0x28, prof->family2Enum);
                    info.applied++;
                }
                if (s.fmtLen >= 0x30) {
                    writeLe16(s.fmtOff + 0x2A, prof->cores);
                    writeLe16(s.fmtOff + 0x2C, prof->cores);
                    writeLe16(s.fmtOff + 0x2E, prof->threads);
                    info.applied++;
                }
                if (s.fmtLen > 0x07) {
                    overrides.push_back(SbOverride{si, 0x07, std::string(prof->manufacturer)});
                    info.applied++;
                }
                if (s.fmtLen > 0x10) {
                    overrides.push_back(SbOverride{si, 0x10, DerivedCpuNameFrom(seed, origVer, origMfg)});
                    info.applied++;
                }
            }
        } else if (s.type == 7) {
            if (cpuProf != nullptr && s.fmtLen >= 0x1B) {
                const uint16_t cfg = static_cast<uint16_t>(blob[s.fmtOff + 0x05]) |
                                     (static_cast<uint16_t>(blob[s.fmtOff + 0x06]) << 8);
                const unsigned level = cfg & 0x7u;
                uint32_t kb = level == 1 ? cpuProf->l1Kb
                                          : (level == 2 ? cpuProf->l2Kb : (level == 3 ? cpuProf->l3Kb : 0));
                if (kb != 0) {
                    uint16_t oldSize = 0;
                    if (kb >= 32768 || kb > 0x7FFF) oldSize = static_cast<uint16_t>(0x8000u | ((kb / 64) & 0x7FFFu));
                    else oldSize = static_cast<uint16_t>(kb);
                    writeLe16(s.fmtOff + 0x07, oldSize);
                    writeLe16(s.fmtOff + 0x09, oldSize);
                    const uint32_t size2 = (kb >= 32768) ? (0x80000000u | (kb / 64)) : kb;
                    writeLe32(s.fmtOff + 0x13, size2);
                    writeLe32(s.fmtOff + 0x17, size2);
                    info.applied++;
                }
            }
        } else if (s.type == 22) {
            const size_t idx = t22Idx++;
            if (s.fmtLen > 0x07) indexedPattern(s, 0x07, "battery-serial", idx);
        } else if (s.type == 17) {
            uint16_t msize = 0;
            if (s.fmtLen >= 0x0E) {
                msize = static_cast<uint16_t>(blob[s.fmtOff + 0x0C]) |
                        (static_cast<uint16_t>(blob[s.fmtOff + 0x0D]) << 8);
            }
            if (msize == 0) {
                info.skipped++;
            } else {
                const size_t idx = memIdx;
                memPattern(s, 0x17, "memory-manufacturer", idx);
                memPattern(s, 0x18, "memory-serial", idx);
                memPattern(s, 0x19, "memory-asset", idx);
                memPattern(s, 0x1A, "memory-part", idx);
                memPattern(s, 0x2B, "memory-firmware", idx);
                memId16(s, 0x2C, "memory-mfg-id", idx);
                memId16(s, 0x2E, "memory-prod-id", idx);
                memId16(s, 0x30, "memory-ctrl-mfg-id", idx);
                memId16(s, 0x32, "memory-ctrl-prod-id", idx);
                memIdx++;
            }
        }
    }
    if (type2Count == 0) info.skipped++;
    if (type17Count == 0) info.skipped++;
    // Type 11 OEM strings: scrub only known original tokens (same-length
    // replacement), preserving unrelated OEM strings.
    for (const SmbiosTableStruct& s : structs) {
        if (s.type != 11) continue;
        for (const SmbiosStringSpan& sp : s.strings) {
            bool changedString = false;
            for (const SmbiosToken& tok : tokens) {
                const size_t ol = tok.orig.size();
                if (ol == 0 || ol > sp.len) continue;
                size_t i = 0;
                while (i + ol <= sp.len) {
                    if (std::memcmp(blob.data() + sp.off + i, tok.orig.data(), ol) == 0) {
                        std::memcpy(blob.data() + sp.off + i, tok.repl.data(), ol);
                        i += ol;
                        changedString = true;
                    } else {
                        ++i;
                    }
                }
            }
            if (changedString) info.applied++;
        }
    }
    if (!overrides.empty()) {
        Bytes rebuilt(8, 0);
        for (size_t k = 0; k < 8; ++k) rebuilt[k] = blob[k];
        Bytes table;
        for (size_t si = 0; si < structs.size(); ++si) {
            const SmbiosTableStruct& s = structs[si];
            std::vector<std::string> strs;
            strs.reserve(s.strings.size() + 2);
            for (const SmbiosStringSpan& sp : s.strings) {
                strs.emplace_back(reinterpret_cast<const char*>(blob.data() + sp.off), sp.len);
            }
            std::vector<uint8_t> fmt(blob.begin() + s.fmtOff, blob.begin() + s.fmtOff + s.fmtLen);
            for (const SbOverride& ov : overrides) {
                if (ov.si != si) continue;
                const uint8_t oldIdx = (ov.off < fmt.size()) ? fmt[ov.off] : 0;
                bool shared = false;
                for (size_t refOff : {static_cast<size_t>(0x04), static_cast<size_t>(0x07),
                                      static_cast<size_t>(0x10), static_cast<size_t>(0x20),
                                      static_cast<size_t>(0x21), static_cast<size_t>(0x22),
                                      static_cast<size_t>(0x32)}) {
                    if (refOff != ov.off && refOff < fmt.size() && fmt[refOff] == oldIdx && oldIdx != 0) {
                        shared = true;
                    }
                }
                if (oldIdx >= 1 && oldIdx <= strs.size() && !shared) {
                    strs[oldIdx - 1] = ov.value;
                } else if (strs.size() < 24) {
                    strs.push_back(ov.value);
                    fmt[ov.off] = static_cast<uint8_t>(strs.size());
                } else if (oldIdx >= 1 && oldIdx <= strs.size()) {
                    strs[oldIdx - 1] = ov.value;
                }
            }
            table.insert(table.end(), fmt.begin(), fmt.end());
            for (const std::string& str : strs) {
                table.insert(table.end(), str.begin(), str.end());
                table.push_back(0);
            }
            if (strs.empty()) table.push_back(0);
            table.push_back(0);
        }
        const uint32_t newLen = static_cast<uint32_t>(table.size());
        rebuilt[4] = static_cast<uint8_t>(newLen & 0xFF);
        rebuilt[5] = static_cast<uint8_t>((newLen >> 8) & 0xFF);
        rebuilt[6] = static_cast<uint8_t>((newLen >> 16) & 0xFF);
        rebuilt[7] = static_cast<uint8_t>((newLen >> 24) & 0xFF);
        rebuilt.insert(rebuilt.end(), table.begin(), table.end());
        output = std::move(rebuilt);
        info.changed = output != input;
        if (outInfo) *outInfo = info;
        return true;
    }
    // Mirror the UEFI serialize_table() output shape: retain only through the
    // Type 127 end structure and update the RawSMBIOSData Length header. This
    // avoids a layout mismatch on tables that carry trailing padding after the
    // end structure (immediate cache vs post-UEFI RSMB).
    Bytes serialized(8 + usedLen, 0);
    if (usedLen > 0 && input.size() >= 8) {
        std::memcpy(serialized.data(), blob.data(), 8);
        serialized[4] = static_cast<uint8_t>(usedLen & 0xFF);
        serialized[5] = static_cast<uint8_t>((usedLen >> 8) & 0xFF);
        serialized[6] = static_cast<uint8_t>((usedLen >> 16) & 0xFF);
        serialized[7] = static_cast<uint8_t>((usedLen >> 24) & 0xFF);
        std::memcpy(serialized.data() + 8, blob.data() + 8, usedLen);
        output = std::move(serialized);
    } else {
        output = std::move(blob);
    }
    info.changed = output != input;
    if (outInfo) *outInfo = info;
    return true;
}

// Parse the SMBIOS identity view from a RawSMBIOSData blob (shared by the live
// RSMB read and derived/journal blob paths for scrub alignment).
SmbiosIdentity ParseSmbiosIdentityBlob(const Bytes& buf) {
    SmbiosIdentity id;
    if (buf.size() < 16) return id;
    uint32_t tlen = static_cast<uint32_t>(buf[4]) | (static_cast<uint32_t>(buf[5]) << 8) |
                    (static_cast<uint32_t>(buf[6]) << 16) | (static_cast<uint32_t>(buf[7]) << 24);
    if (tlen > buf.size() - 8) tlen = static_cast<uint32_t>(buf.size() - 8);
    const uint8_t* p = buf.data() + 8;
    const uint8_t* end = p + tlen;
    while (p + 4 <= end) {
        const uint8_t type = p[0];
        const uint8_t slen = p[1];
        if (slen < 4 || p + slen > end) break;
        const uint8_t* f = p;
        const uint8_t* s = p + slen;
        const uint8_t* e = s;
        while (e + 1 < end && !(e[0] == 0 && e[1] == 0)) ++e;
        if (e + 1 >= end) break;
        const uint8_t* strEnd = e + 1;
        if (type == 0 && !id.hasType0 && slen >= 0x12) {
            id.hasType0 = true;
            id.biosVendor = SmbiosString(s, strEnd, f[4]);
            id.biosVersion = SmbiosString(s, strEnd, f[5]);
            id.biosDate = SmbiosString(s, strEnd, f[8]);
        } else if (type == 1 && !id.hasType1 && slen >= 0x19) {
            id.hasType1 = true;
            id.manufacturer = SmbiosString(s, strEnd, f[4]);
            id.product = SmbiosString(s, strEnd, f[5]);
            id.version = SmbiosString(s, strEnd, f[6]);
            id.serial = SmbiosString(s, strEnd, f[7]);
            // Type 1 layout: UUID 0x08..0x17, wake-up 0x18, SKU 0x19, family 0x1A.
            id.sku = slen > 0x19 ? SmbiosString(s, strEnd, f[0x19]) : std::string();
            id.family = slen > 0x1A ? SmbiosString(s, strEnd, f[0x1A]) : std::string();
            if (slen >= 0x18) {
                const uint8_t* u = f + 8;
                char t[48];
                _snprintf_s(t, sizeof(t), _TRUNCATE,
                            "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                            u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9],
                            u[10], u[11], u[12], u[13], u[14], u[15]);
                id.uuid = t;
                id.uuidStd = SmbiosUuidLeToStd(u);
                id.hasUuidStd = true;
            }
            id.ok = true;
        } else if (type == 2 && !id.hasType2 && slen >= 0x08) {
            id.hasType2 = true;
            id.boardManufacturer = SmbiosString(s, strEnd, f[4]);
            id.boardProduct = SmbiosString(s, strEnd, f[5]);
            id.boardVersion = SmbiosString(s, strEnd, f[6]);
            id.boardSerial = SmbiosString(s, strEnd, f[7]);
            id.boardAsset = slen > 0x08 ? SmbiosString(s, strEnd, f[8]) : std::string();
        } else if (type == 3 && !id.hasType3 && slen >= 0x08) {
            // Type 3 Chassis: 0x05 Type (byte), 0x06 Version, 0x07 Serial,
            // 0x08 Asset Tag Number.
            id.hasType3 = true;
            id.chassisManufacturer = SmbiosString(s, strEnd, f[4]);
            id.chassisVersion = SmbiosString(s, strEnd, f[6]);
            id.chassisSerial = SmbiosString(s, strEnd, f[7]);
            id.chassisAsset = slen > 0x08 ? SmbiosString(s, strEnd, f[8]) : std::string();
        } else if (type == 4 && !id.hasType4 && slen >= 0x08) {
            // Type 4 Processor: 0x06 Family, 0x07 Manufacturer, 0x08..0x0F
            // ProcessorId (EAX/EDX), 0x10 Version, 0x12/0x14/0x16 clocks,
            // 0x23/0x24/0x25 core/thread counts, 0x28 Family2.
            id.hasType4 = true;
            id.processorFamily = f[0x06];
            id.processorManufacturer = SmbiosString(s, strEnd, f[0x07]);
            if (slen >= 0x10) {
                std::memcpy(id.processorId, f + 0x08, 8);
                id.hasProcessorId = true;
            }
            id.processorVersion =
                slen > 0x10 ? SmbiosString(s, strEnd, f[0x10]) : std::string();
            if (slen >= 0x18) {
                id.processorCurrentSpeed = static_cast<uint16_t>(f[0x16]) |
                                           (static_cast<uint16_t>(f[0x17]) << 8);
                id.processorMaxSpeed = static_cast<uint16_t>(f[0x14]) |
                                       (static_cast<uint16_t>(f[0x15]) << 8);
            }
            if (slen >= 0x26) {
                id.processorThreads = f[0x25];
                id.processorCores = f[0x23];
            }
            if (slen >= 0x2A) {
                id.processorFamily2 = static_cast<uint16_t>(f[0x28]) |
                                      (static_cast<uint16_t>(f[0x29]) << 8);
            }
        }
        p = e + 2;
    }
    return id;
}

SmbiosIdentity ReadSmbiosIdentity() {
    DWORD size = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (size < 16) return SmbiosIdentity();
    std::vector<uint8_t> buf(size);
    DWORD n = GetSystemFirmwareTable('RSMB', 0, buf.data(), size);
    if (n < 16 || n > size) return SmbiosIdentity();
    buf.resize(n);
    return ParseSmbiosIdentityBlob(buf);
}

std::string DerivedComputerName(const std::string& seed) {
    // Windows NetBIOS name limit is 15 chars: "DESKTOP-" + 7 Crockford chars.
    std::string token = CrockfordToken(seed, "computer-name");
    return "DESKTOP-" + token.substr(0, 7);
}

std::string DerivedProductId(const std::string& seed, const std::string& orig) {
    // Same shape as a retail ProductId: 00330-80000-00000-AA123 (digits derived).
    Hash32 h = Sha256("hwidlab/hwidctl/v1/product-id:" + seed + ":" + orig);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "00330-%05u-%05u-AA%03u",
                  (static_cast<unsigned>(h[0]) << 8 | h[1]) % 100000,
                  (static_cast<unsigned>(h[2]) << 8 | h[3]) % 100000,
                  (static_cast<unsigned>(h[4]) % 1000));
    return std::string(buf);
}

// ---------------------------------------------------------------------------
// Windows activation / licensing registry copies
// ---------------------------------------------------------------------------
// The legacy DigitalProductId v3 blob (164 bytes, uiSize==164) carries the
// ProductId copy plus legacy hardware-binding fields (HardwareIdStatic/Dynamic
// and static/dynamic BIOS/volume/ RAM/video BIOS checksum fields) and a CRC32.
// The v4 blob (DigitalProductId4, 1272 bytes) carries the AdvancedPid copy
// (offset 8..135 UTF-16), the ActivationId GUID copy (offset 136..263 UTF-16)
// plus CDKeyBytes/CDKey256Hash and a Hash256 over the blob. These are registry
// caches; the default activation plan leaves installed product-key bytes,
// tokens.dat/data.dat and live WMI state untouched so activation/boot are not
// endangered. Explicit opt-ins cover the remaining local surfaces:
//   --product-keys  CDKeyBytes in DPID3/DPID4 + BackupProductKeyDefault key text
//   --spp-tokens    tokens.dat v3 metadata rewrite (same-length replacements,
//                   content/block/global SHA-256 recomputed) + exact journaled
//                   backup/restore of the whole SPP store; data.dat/cache.dat
//                   are backed up/restored byte-for-byte but never rewritten.
//   --spp-identifiers live SPP identifier registry values (default-safe opt-in)
//   --skip-msa      opt out of default-on local MSA/GDID/OneSettings/telemetry
//                   registry cache derivation (HKCU/HKU LID, IdentityCRL
//                   DeviceId/Property copies, OneSettings/DiagTrack caches).
// Online/server-side identities (MSA account PUID/GDID at Microsoft, activation
// servers, license status, device registration) cannot be changed locally.
//
// Content-keyed shared domains keep copies of the same identifier coherent
// across surfaces: DigitalProductId4 ActivationId and SPP ActivationID use the
// same domain, DPID3 hardware IDs and SPP HardwareID/HardwareHash share the
// hardware-id domain, and InstallationID has its own content-keyed domain.
const char* const kActivationGuidDomain = "windows-activation-id";
const char* const kActivationHardwareIdDomain = "activation-hardware-id";
const char* const kActivationInstallationIdDomain = "activation-installation-id";
const char* const kActivationProductKeyDomain = "windows-product-key";
const char* const kMsaGdidDomain = "msa-gdid";
const char* const kTelemetryDeviceIdDomain = "telemetry-device-id";
const wchar_t* const kActivationCurrentVersionKey =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
const wchar_t* const kActivationDefaultProductKeyKey =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\DefaultProductKey";
const wchar_t* const kActivationDefaultProductKey2Key =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\DefaultProductKey2";
const wchar_t* const kActivationWowCurrentVersionKey =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion";
const wchar_t* const kActivationWowDefaultProductKeyKey =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\DefaultProductKey";
const wchar_t* const kActivationWowDefaultProductKey2Key =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\DefaultProductKey2";
const wchar_t* const kActivationIeRegistrationKey =
    L"SOFTWARE\\Microsoft\\Internet Explorer\\Registration";
const wchar_t* const kActivationWowIeRegistrationKey =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Internet Explorer\\Registration";
const wchar_t* const kActivationSppKey =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform";
const wchar_t* const kActivationSppWowKey =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform";
const wchar_t* const kActivationMsLicensingHardwareKey =
    L"SOFTWARE\\Microsoft\\MSLicensing\\HardwareID";
// EAC reads the WAT AdminObject Store MachineId value (HKLM\SOFTWARE\Microsoft\
// Windows NT\CurrentVersion\Windows Activation Technologies\AdminObject\Store).
const wchar_t* const kActivationWatStoreKey =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows Activation Technologies\\AdminObject\\Store";
const wchar_t* const kActivationWatStoreWowKey =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Windows Activation Technologies\\AdminObject\\Store";
const wchar_t* const kActivationMsLicensingWowHardwareKey =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\MSLicensing\\HardwareID";
const wchar_t* const kWindowsUpdateKey =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate";
const wchar_t* const kWindowsUpdateWowKey =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate";
const wchar_t* const kMachineSidSecurityKey = L"SECURITY\\Policy\\PolAcDmS";
const wchar_t* const kMachineSidSamKeyA = L"SAM\\SAM\\Domains\\Account";
const wchar_t* const kMachineSidSamKeyB = L"SAM\\Domains\\Account";
const wchar_t* const kProfileListKey =
    L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList";
const wchar_t* const kSppTokenStoreV3Path =
    L"C:\\Windows\\System32\\spp\\store\\2.0\\tokens.dat";
const wchar_t* const kSppPhysicalStoreV3Path =
    L"C:\\Windows\\System32\\spp\\store\\2.0\\data.dat";
const wchar_t* const kSppCacheStoreV3Path =
    L"C:\\Windows\\System32\\spp\\store\\2.0\\cache\\cache.dat";

bool LooksLikeGuidValueText(const std::string& text) {
    std::string s = text;
    if (s.size() == 38 && s.front() == '{' && s.back() == '}') s = s.substr(1, 36);
    if (s.size() != 36) return false;
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f') ||
                     (s[i] >= 'A' && s[i] <= 'F'))) {
            return false;
        }
    }
    return true;
}

std::string DerivedWatMachineId(const std::string& seed, const std::string& orig) {
    if (!LooksLikeGuidValueText(orig)) {
        return DerivedStoragePattern(seed, "wat-machine-id", orig);
    }
    const bool braces = orig.size() == 38 && orig.front() == '{' && orig.back() == '}';
    std::string core = braces ? orig.substr(1, 36) : orig;
    for (char& c : core) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    const Uuid16 raw = DeriveUuid(seed, "wat-machine-id:" + core);
    bool hasLower = false;
    for (char c : orig) {
        if (c >= 'a' && c <= 'f') { hasLower = true; break; }
    }
    return FormatUuid(raw, braces, !hasLower, true);
}

uint32_t ReadLe32At(const Bytes& data, size_t off) {
    if (off + 4 > data.size()) return 0;
    return static_cast<uint32_t>(data[off]) |
           (static_cast<uint32_t>(data[off + 1]) << 8) |
           (static_cast<uint32_t>(data[off + 2]) << 16) |
           (static_cast<uint32_t>(data[off + 3]) << 24);
}

void WriteLe32At(Bytes& data, size_t off, uint32_t value) {
    if (off + 4 > data.size()) return;
    data[off] = static_cast<uint8_t>(value & 0xFF);
    data[off + 1] = static_cast<uint8_t>((value >> 8) & 0xFF);
    data[off + 2] = static_cast<uint8_t>((value >> 16) & 0xFF);
    data[off + 3] = static_cast<uint8_t>((value >> 24) & 0xFF);
}

uint32_t Crc32Ieee(const uint8_t* data, size_t len) {
    // Windows DigitalProductId v3 stores the raw CRC-32 state (init 0xFFFFFFFF,
    // polynomial 0xEDB88320) without the usual final XOR (verified against a
    // real Windows 11 26300 DigitalProductId blob).
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return crc;
}

// Deterministic format-preserving token: keeps length, digit/letter class,
// hex alphabet when the original is hex, and non-alphanumeric separators.
std::string DeriveFixedAsciiToken(const std::string& seed, const std::string& domain,
                                  const std::string& orig) {
    if (orig.empty()) return orig;
    bool allHex = true;
    for (char c : orig) {
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                         (c >= 'A' && c <= 'F');
        if (!hex) {
            allHex = false;
            break;
        }
    }
    auto build = [&](int attempt) {
        std::string material = "hwidlab/activation/v1/" + domain + ":" + seed + ":" + orig;
        if (attempt > 0) material += ":" + std::to_string(attempt);
        Hash32 h = Sha256(material);
        size_t pos = 0;
        auto nextByte = [&]() -> uint8_t {
            if (pos >= h.size()) {
                h = Sha256(std::string(reinterpret_cast<const char*>(h.data()), h.size()));
                pos = 0;
            }
            return h[pos++];
        };
        std::string out = orig;
        for (size_t i = 0; i < orig.size(); ++i) {
            const char c = orig[i];
            if (c >= '0' && c <= '9') {
                out[i] = "0123456789"[nextByte() % 10];
            } else if (c >= 'A' && c <= 'Z') {
                static const char kUpperHex[] = "ABCDEF";
                static const char kUpper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
                out[i] = allHex ? kUpperHex[nextByte() % 6] : kUpper[nextByte() % 26];
            } else if (c >= 'a' && c <= 'z') {
                static const char kLowerHex[] = "abcdef";
                static const char kLower[] = "abcdefghijklmnopqrstuvwxyz";
                out[i] = allHex ? kLowerHex[nextByte() % 6] : kLower[nextByte() % 26];
            } else {
                out[i] = c;
            }
        }
        return out;
    };
    for (int attempt = 0; attempt < 16; ++attempt) {
        const std::string candidate = build(attempt);
        if (candidate != orig) return candidate;
    }
    std::string out = build(16);
    if (out == orig) {
        for (char& c : out) {
            if (c >= '0' && c <= '9') { c = static_cast<char>('0' + ((c - '0' + 1) % 10)); break; }
            if (c >= 'A' && c <= 'Z') { c = static_cast<char>('A' + ((c - 'A' + 1) % 26)); break; }
            if (c >= 'a' && c <= 'z') { c = static_cast<char>('a' + ((c - 'a' + 1) % 26)); break; }
        }
    }
    return out;
}

// Deterministic GUID text preserving optional braces and letter case. Only a
// valid canonical 8-4-4-4-12 GUID string is transformed; malformed values are
// skipped (never force-corrupted).
bool DeriveActivationGuidText(const std::string& seed, const std::string& domain,
                              const std::string& orig, std::string& out) {
    bool braces = false;
    size_t start = 0;
    if (orig.size() == 38) {
        if (orig.front() != '{' || orig.back() != '}') return false;
        braces = true;
        start = 1;
    } else if (orig.size() != 36) {
        return false;
    }
    const std::string core = orig.substr(start, 36);
    std::wstring coreW;
    coreW.reserve(core.size());
    for (char c : core) coreW.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    Uuid16 parsed{};
    if (!ParseGuidCanonicalW(coreW, parsed)) return false;
    bool hasLower = false;
    for (char c : core) {
        if (c >= 'a' && c <= 'f') {
            hasLower = true;
            break;
        }
    }
    const bool upper = !hasLower;
    std::string lowerCore = core;
    for (char& c : lowerCore) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::string dom = domain + ":" + lowerCore;
        if (attempt > 0) dom += ":" + std::to_string(attempt);
        const std::string text = FormatUuid(DeriveUuid(seed, dom), braces, upper, true);
        if (text != orig) {
            out = text;
            return true;
        }
    }
    return false;
}

uint32_t DeriveActivationU32(const std::string& seed, const std::string& domain, uint32_t orig) {
    if (orig == 0) return 0;
    const Hash32 h =
        Sha256("hwidlab/activation/v1/" + domain + ":" + seed + ":" + std::to_string(orig));
    uint32_t v = ReadLe32At(Bytes(h.begin(), h.end()), 0);
    if (v == orig) v ^= 0x5A5A5A5Au;
    if (v == 0) v = 1;
    return v;
}

void ApplyActivationPrefixKeep(const Bytes& orig, size_t prefixKeep, Bytes& out) {
    if (prefixKeep > 0 && prefixKeep < out.size()) {
        std::copy(orig.begin(), orig.begin() + static_cast<std::ptrdiff_t>(prefixKeep), out.begin());
    }
}

Bytes DerivedActivationBinaryFallback(const Bytes& orig, size_t prefixKeep) {
    if (orig.empty()) return orig;
    Bytes out = orig;
    const size_t flip = (prefixKeep > 0 && prefixKeep < out.size()) ? prefixKeep : 0;
    out[flip] = static_cast<uint8_t>(out[flip] ^ 0x5A);
    return out;
}

Bytes DerivedActivationBinary(const std::string& seed, const std::string& domain,
                              const Bytes& orig, size_t prefixKeep) {
    if (orig.empty()) return orig;
    const std::string origHex = HexEncode(orig);
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::string material = "hwidlab/activation/v1/" + domain + ":" + seed + ":" + origHex;
        if (attempt > 0) material += ":" + std::to_string(attempt);
        Bytes out;
        out.reserve(orig.size() + 32);
        for (uint32_t block = 0; out.size() < orig.size(); ++block) {
            const Hash32 h = Sha256(material + ":" + std::to_string(block));
            out.insert(out.end(), h.begin(), h.end());
        }
        out.resize(orig.size());
        ApplyActivationPrefixKeep(orig, prefixKeep, out);
        if (out != orig) return out;
    }
    return DerivedActivationBinaryFallback(orig, prefixKeep);
}

std::string ReadFixedAsciiField(const Bytes& data, size_t off, size_t width) {
    std::string out;
    for (size_t i = 0; i < width && off + i < data.size(); ++i) {
        const uint8_t b = data[off + i];
        if (b == 0) break;
        out.push_back(static_cast<char>(b));
    }
    return out;
}

// DigitalProductId v3 (164-byte blob): ProductId copy + legacy hardware ID /
// hardware hash fields + CRC32. CDKeyBytes (installed license key) unchanged.
// productIdSource (when non-empty) is the shared CurrentVersion\ProductId
// original so upgraded images whose cached DPID3 ProductId drifted still align
// with the active ProductId. Hardware Id fields use the shared content-keyed
// hardware-id domain so equal originals match SPP hardware identifiers.
bool BuildDerivedDpid3(const std::string& seed, const Bytes& orig, Bytes& out,
                       const std::string& productIdSource = std::string()) {
    if (orig.size() < 164 || ReadLe32At(orig, 0) != 164) return false;
    out = orig;
    const std::string oldPid = ReadFixedAsciiField(orig, 8, 24);
    if (!oldPid.empty()) {
        const std::string& pidSource = productIdSource.empty() ? oldPid : productIdSource;
        const std::string newPid = DerivedProductId(seed, pidSource);
        if (newPid.size() <= 23) {
            std::fill(out.begin() + 8, out.begin() + 32, static_cast<uint8_t>(0));
            std::copy(newPid.begin(), newPid.end(), out.begin() + 8);
        }
    }
    const struct {
        size_t off;
        const char* domain;
    } asciiFields[] = {
        {104, kActivationHardwareIdDomain},
        {132, kActivationHardwareIdDomain}};
    for (const auto& f : asciiFields) {
        const std::string oldTok = ReadFixedAsciiField(orig, f.off, 8);
        if (oldTok.empty()) continue;
        const std::string newTok = DeriveFixedAsciiToken(seed, f.domain, oldTok);
        std::fill(out.begin() + static_cast<std::ptrdiff_t>(f.off),
                  out.begin() + static_cast<std::ptrdiff_t>(f.off + 8),
                  static_cast<uint8_t>(0));
        const size_t n = std::min<size_t>(8, newTok.size());
        std::copy(newTok.begin(), newTok.begin() + static_cast<std::ptrdiff_t>(n),
                  out.begin() + static_cast<std::ptrdiff_t>(f.off));
    }
    const struct {
        size_t off;
        const char* domain;
    } u32Fields[] = {
        {116, "dpid3-bios-checksum-static"},
        {120, "dpid3-volume-serial-static"},
        {124, "dpid3-total-ram-static"},
        {128, "dpid3-video-bios-checksum-static"},
        {144, "dpid3-bios-checksum-dynamic"},
        {148, "dpid3-volume-serial-dynamic"},
        {152, "dpid3-total-ram-dynamic"},
        {156, "dpid3-video-bios-checksum-dynamic"}};
    for (const auto& f : u32Fields) {
        WriteLe32At(out, f.off, DeriveActivationU32(seed, f.domain, ReadLe32At(orig, f.off)));
    }
    WriteLe32At(out, 160, Crc32Ieee(out.data(), 160));
    return true;
}

// Legacy 50-byte DigitalProductId v2 holds only the ProductId UTF-16 string.
bool BuildDerivedDpid2(const std::string& seed, const Bytes& orig, Bytes& out) {
    if (orig.size() != 50 || orig.size() % 2 != 0) return false;
    std::wstring text;
    for (size_t i = 0; i < orig.size(); i += 2) {
        const uint16_t ch = static_cast<uint16_t>(orig[i]) |
                            (static_cast<uint16_t>(orig[i + 1]) << 8);
        if (ch == 0) break;
        if (ch < 0x20 || ch > 0x7E) return false;
        text.push_back(static_cast<wchar_t>(ch));
    }
    if (text.empty()) return false;
    const std::string oldPid = WideToUtf8(text);
    const std::string newPid = DerivedProductId(seed, oldPid);
    if (newPid.size() + 1 > 25) return false;
    out.assign(50, static_cast<uint8_t>(0));
    for (size_t i = 0; i < newPid.size(); ++i) {
        out[i * 2] = static_cast<uint8_t>(newPid[i]);
        out[i * 2 + 1] = 0;
    }
    return true;
}

// DigitalProductId4 v4 (1272-byte blob): derive AdvancedPid (offset 8..135,
// UTF-16) format-preservingly and the ActivationId GUID copy (offset 136..263)
// with the shared activation-id domain, then recompute Hash256 over the blob
// with the hash field zeroed. CDKeyBytes, CDKey256Hash, edition/key metadata
// and the installed product key are left unchanged so Windows
// activation/licensing state stays intact.
bool BuildDerivedDpid4(const std::string& seed, const Bytes& orig, Bytes& out) {
    if (orig.size() < 1272 || ReadLe32At(orig, 0) != 1272) return false;
    auto readUtf16Field = [&](size_t off, size_t width, std::string& outText) {
        std::wstring textW;
        for (size_t i = off; i + 1 < off + width; i += 2) {
            const uint16_t ch = static_cast<uint16_t>(orig[i]) |
                                (static_cast<uint16_t>(orig[i + 1]) << 8);
            if (ch == 0) break;
            if (ch < 0x20 || ch > 0x7E) return false;
            textW.push_back(static_cast<wchar_t>(ch));
        }
        outText = WideToUtf8(textW);
        return true;
    };
    std::string oldAdv;
    if (!readUtf16Field(8, 128, oldAdv)) return false;
    std::string oldAct;
    if (!readUtf16Field(136, 128, oldAct)) return false;
    if (oldAct.empty()) return false;
    std::string newAct;
    if (!DeriveActivationGuidText(seed, kActivationGuidDomain, oldAct, newAct)) return false;
    Bytes encoded;
    for (char c : newAct) {
        encoded.push_back(static_cast<uint8_t>(c));
        encoded.push_back(0);
    }
    encoded.push_back(0);
    encoded.push_back(0);
    if (encoded.size() > 128) return false;
    out = orig;
    if (!oldAdv.empty()) {
        const std::string newAdv = DeriveFixedAsciiToken(seed, "dpid4-advanced-pid", oldAdv);
        if (newAdv.size() != oldAdv.size() || newAdv.size() * 2 > 128) return false;
        for (size_t i = 0; i < newAdv.size(); ++i) {
            out[8 + i * 2] = static_cast<uint8_t>(newAdv[i]);
            out[8 + i * 2 + 1] = 0;
        }
    }
    std::fill(out.begin() + 136, out.begin() + 264, static_cast<uint8_t>(0));
    std::copy(encoded.begin(), encoded.end(), out.begin() + 136);
    for (size_t i = 856; i < 888; ++i) out[i] = static_cast<uint8_t>(0);
    const Hash32 h =
        Sha256(std::string(reinterpret_cast<const char*>(out.data()), static_cast<size_t>(1272)));
    std::copy(h.begin(), h.end(), out.begin() + 856);
    return true;
}

// ---------------------------------------------------------------------------
// Product key bytes (CDKeyBytes) and BackupProductKeyDefault (opt-in layer)
// ---------------------------------------------------------------------------
// DPID3 stores the 16-byte CDKeyBytes at offset 52, DPID4 at offset 808 (15
// little-endian base24 bytes + zero pad). PKEY2009 keys carry one 'N' marker
// whose position is the most significant base24 digit; Windows also sets bit
// 0x08 of byte 14 as the N-key marker. Both are decoded/encoded here so a
// derived key stays a structurally valid 5x5 key and decodes identically from
// DPID3, DPID4 and the SPP BackupProductKeyDefault text value.
const char* const kProductKeyAlphabet = "BCDFGHJKMPQRTVWXY2346789";

bool IsProductKeyAlphabetChar(char c) {
    return c != 0 && std::strchr(kProductKeyAlphabet, c) != nullptr;
}

bool NormalizeProductKeyCompact(const std::string& text, std::string& compact) {
    compact.clear();
    for (char c : text) {
        if (c == '-' || c == ' ') continue;
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        compact.push_back(c);
    }
    if (compact.size() != 25) return false;
    int nCount = 0;
    for (size_t i = 0; i < compact.size(); ++i) {
        const char c = compact[i];
        if (c == 'N') {
            if (i == 24) return false;
            ++nCount;
            if (nCount > 1) return false;
        } else if (!IsProductKeyAlphabetChar(c)) {
            return false;
        }
    }
    return true;
}

std::string FormatProductKeyCompact(const std::string& compact, bool lower = false) {
    std::string out;
    out.reserve(29);
    for (size_t i = 0; i < compact.size(); ++i) {
        if (i == 5 || i == 10 || i == 15 || i == 20) out.push_back('-');
        char c = compact[i];
        if (lower && c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        out.push_back(c);
    }
    return out;
}

// Decode 16-byte CDKeyBytes to a compact 25-char key (no hyphens). Returns
// false for malformed input: non-zero padding, base24 top digit out of range
// for an N-key, or unsupported/zero data.
bool DecodeCdKeyBytes(const Bytes& cd, std::string& compact) {
    compact.clear();
    if (cd.size() < 16 || cd[15] != 0) return false;
    std::array<uint8_t, 15> b{};
    for (size_t i = 0; i < 15; ++i) b[i] = cd[i];
    const bool win8 = (b[14] & 0x08) != 0;
    if (win8) b[14] = static_cast<uint8_t>(b[14] & ~0x08);
    std::string digits(25, kProductKeyAlphabet[0]);
    int top = 0;
    for (int i = 24; i >= 0; --i) {
        uint32_t cur = 0;
        for (int j = 14; j >= 0; --j) {
            cur = (cur << 8) | b[j];
            b[j] = static_cast<uint8_t>(cur / 24);
            cur %= 24;
        }
        top = static_cast<int>(cur);
        digits[static_cast<size_t>(i)] = kProductKeyAlphabet[cur];
    }
    if (!win8) {
        compact = digits;
        return true;
    }
    if (top < 0 || top > 23 || static_cast<size_t>(top) >= digits.size()) return false;
    compact = digits.substr(1, static_cast<size_t>(top)) + "N" +
              digits.substr(static_cast<size_t>(top) + 1);
    return compact.size() == 25;
}

bool EncodeCdKeyBytes(const std::string& keyText, Bytes& cd) {
    std::string compact;
    if (!NormalizeProductKeyCompact(keyText, compact)) return false;
    const size_t nPos = compact.find('N');
    std::vector<int> digits;
    digits.reserve(25);
    if (nPos != std::string::npos) {
        digits.push_back(static_cast<int>(nPos));
        for (char c : compact) {
            if (c == 'N') continue;
            digits.push_back(static_cast<int>(std::strchr(kProductKeyAlphabet, c) -
                                               kProductKeyAlphabet));
        }
    } else {
        for (char c : compact) {
            digits.push_back(static_cast<int>(std::strchr(kProductKeyAlphabet, c) -
                                               kProductKeyAlphabet));
        }
    }
    if (digits.size() != 25) return false;
    std::array<uint8_t, 15> b{};
    for (int d : digits) {
        uint32_t carry = static_cast<uint32_t>(d);
        for (size_t j = 0; j < b.size(); ++j) {
            const uint32_t cur = static_cast<uint32_t>(b[j]) * 24u + carry;
            b[j] = static_cast<uint8_t>(cur & 0xFF);
            carry = cur >> 8;
        }
        if (carry != 0) return false;
    }
    if (nPos != std::string::npos) b[14] = static_cast<uint8_t>(b[14] | 0x08);
    cd.assign(16, 0);
    for (size_t i = 0; i < b.size(); ++i) cd[i] = b[i];
    cd[15] = 0;
    return true;
}

// Content-keyed format-preserving product key derivation. Preserves the N
// marker position for PKEY2009 keys, alphabet class, length and hyphen layout.
std::string DeriveProductKeyCompact(const std::string& seed, const std::string& origCompact) {
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::string material = "hwidlab/activation/v1/" + std::string(kActivationProductKeyDomain) +
                               ":" + seed + ":" + origCompact;
        if (attempt > 0) material += ":" + std::to_string(attempt);
        Hash32 h = Sha256(material);
        size_t pos = 0;
        std::string out = origCompact;
        for (size_t i = 0; i < out.size(); ++i) {
            if (origCompact[i] == 'N') continue;
            if (pos >= h.size()) {
                h = Sha256(std::string(reinterpret_cast<const char*>(h.data()), h.size()));
                pos = 0;
            }
            const size_t idx = static_cast<size_t>(h[pos++]) % 24;
            char c = kProductKeyAlphabet[idx];
            if (c == origCompact[i]) c = kProductKeyAlphabet[(idx + 1) % 24];
            out[i] = c;
        }
        if (out != origCompact) return out;
    }
    std::string out = origCompact;
    for (size_t i = 0; i < out.size(); ++i) {
        if (out[i] == 'N') continue;
        const char* at = std::strchr(kProductKeyAlphabet, out[i]);
        out[i] = kProductKeyAlphabet[((at - kProductKeyAlphabet) + 1) % 24];
        break;
    }
    return out;
}

bool BuildDerivedProductKeyText(const std::string& seed, const std::string& origText,
                                std::string& outText, std::string* outCompact = nullptr) {
    std::string compact;
    if (!NormalizeProductKeyCompact(origText, compact)) return false;
    const std::string derived = DeriveProductKeyCompact(seed, compact);
    if (!NormalizeProductKeyCompact(derived, compact)) return false;
    bool lower = false;
    for (char c : origText) {
        if (c >= 'a' && c <= 'z') {
            lower = true;
            break;
        }
    }
    outText = FormatProductKeyCompact(derived, lower);
    if (outCompact) *outCompact = derived;
    return true;
}

bool BuildDerivedDpid3ProductKey(const std::string& seed, const Bytes& orig, Bytes& out) {
    if (orig.size() < 164 || ReadLe32At(orig, 0) != 164) return false;
    Bytes cd(orig.begin() + 52, orig.begin() + 68);
    std::string key;
    if (!DecodeCdKeyBytes(cd, key)) return false;
    const std::string derived = DeriveProductKeyCompact(seed, key);
    Bytes newCd;
    if (!EncodeCdKeyBytes(derived, newCd)) return false;
    out = orig;
    std::copy(newCd.begin(), newCd.end(), out.begin() + 52);
    WriteLe32At(out, 160, Crc32Ieee(out.data(), 160));
    return true;
}

bool BuildDerivedDpid4ProductKey(const std::string& seed, const Bytes& orig, Bytes& out) {
    if (orig.size() < 1272 || ReadLe32At(orig, 0) != 1272) return false;
    Bytes cd(orig.begin() + 808, orig.begin() + 824);
    std::string key;
    if (!DecodeCdKeyBytes(cd, key)) return false;
    const std::string derived = DeriveProductKeyCompact(seed, key);
    Bytes newCd;
    if (!EncodeCdKeyBytes(derived, newCd)) return false;
    out = orig;
    std::copy(newCd.begin(), newCd.end(), out.begin() + 808);
    const Hash32 cdHash = Sha256(std::string(reinterpret_cast<const char*>(newCd.data()), newCd.size()));
    std::copy(cdHash.begin(), cdHash.end(), out.begin() + 824);
    for (size_t i = 856; i < 888; ++i) out[i] = 0;
    const Hash32 blobHash =
        Sha256(std::string(reinterpret_cast<const char*>(out.data()), static_cast<size_t>(1272)));
    std::copy(blobHash.begin(), blobHash.end(), out.begin() + 856);
    return true;
}

bool BuildDerivedClientHwid(const std::string& seed, const Bytes& orig, Bytes& out) {
    if (orig.empty() || orig.size() > 4096) return false;
    const size_t prefixKeep = orig.size() > 4 ? 4 : 0;
    out = DerivedActivationBinary(seed, "mslicensing-client-hwid", orig, prefixKeep);
    return true;
}

std::wstring ActivationLowerAscii(std::wstring s) {
    for (wchar_t& c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return s;
}

bool IsSppIdentifierValueName(const std::wstring& name) {
    // SPP identifier value names: HardwareHash/HardwareID/ActivationID/
    // InstallationID/ClientMachineID (case-insensitive registry names).
    const std::wstring lower = ActivationLowerAscii(name);
    return lower == L"hardwarehash" || lower == L"hardwareid" ||
           lower == L"activationid" || lower == L"installationid" ||
           lower == L"clientmachineid";
}

// Shared content-keyed domain: copies of the same activation identifier across
// DPID4/SPP surfaces derive to the same spoofed value.
std::string SppActivationDomain(const std::wstring& valueName) {
    const std::wstring lower = ActivationLowerAscii(valueName);
    if (lower == L"activationid") return kActivationGuidDomain;
    if (lower == L"hardwareid" || lower == L"hardwarehash") return kActivationHardwareIdDomain;
    if (lower == L"installationid") return kActivationInstallationIdDomain;
    return "spp-" + WideToUtf8(lower);
}

// Safe write guard for live SPP identifier caches: only rewrite when the
// current value is byte-for-byte the untouched journaled original (or already
// equals the derived value -> no-op). A freshly refreshed SPP value is never
// clobbered.
bool IsSppLiveIdentifierWriteAllowed(DWORD currentType, const Bytes& currentData,
                                     DWORD origType, const Bytes& origData,
                                     DWORD wantType, const Bytes& wantData) {
    if (currentType == wantType && currentData == wantData) return false;
    return currentType == origType && currentData == origData;
}

bool SppLiveIdentifiersOptIn(bool sppIdentifiers, bool skipSpp) {
    return sppIdentifiers && !skipSpp;
}

bool SppTokenRewriteOptIn(bool sppTokens, bool skipSpp) {
    return sppTokens && !skipSpp;
}

bool ProductKeyLayerOptIn(bool productKeys, bool skipSpp) {
    return productKeys && !skipSpp;
}

bool BuildDerivedSppIdentifierValue(const std::string& seed, const std::wstring& valueName,
                                    DWORD origType, const Bytes& origData,
                                    DWORD& outType, Bytes& outData) {
    const std::string domain = SppActivationDomain(valueName);
    if (origType == REG_BINARY) {
        if (origData.empty() || origData.size() > 4096) return false;
        outType = REG_BINARY;
        outData = DerivedActivationBinary(seed, domain, origData, 0);
        return true;
    }
    if (origType == REG_SZ || origType == REG_EXPAND_SZ) {
        const std::wstring text = RegStringFromBytes(origData);
        const std::string origText = WideToUtf8(text);
        if (origText.empty()) return false;
        std::string repl;
        if (!DeriveActivationGuidText(seed, domain, origText, repl)) {
            repl = DeriveFixedAsciiToken(seed, domain, origText);
        }
        outType = origType;
        outData = RegStringBytes(Utf8ToWide(repl));
        return true;
    }
    if (origType == REG_DWORD && origData.size() == 4) {
        const uint32_t oldVal = ReadLe32At(origData, 0);
        const uint32_t newVal = DeriveActivationU32(seed, domain, oldVal);
        outType = REG_DWORD;
        outData.assign(4, static_cast<uint8_t>(0));
        WriteLe32At(outData, 0, newVal);
        return true;
    }
    return false;
}

// CPU registry/WMI plan/scrub helpers continue below (profile model above).
// ---------------------------------------------------------------------------
// SPP token store v3 (tokens.dat) reader/writer + same-length replacements
// ---------------------------------------------------------------------------
// Windows 8+ tokens.dat is a block-structured container (version 3):
//   header: uint32 version + 32-byte SHA-256 of (version || rest after hash)
//   each 0x4020 block: self/next offsets, 103 * 0x9E entry descriptors,
//                      0x66 pad, 32-byte block SHA-256 at +0x4000
//   each populated content: 0x20*0x55, uint32 len, 32-byte SHA-256(data),
//                           data, 0x20*0xAA
// Rewrites are same-length only (format-preserving identifiers), then the
// content, block and global SHA-256 values are recomputed. Malformed or
// unknown containers are refused (no-op) so activation data is never damaged.
constexpr uint32_t kTokenStoreV3Version = 3;
constexpr size_t kTokenStoreV3HeaderSize = 0x24;
constexpr size_t kTokenStoreV3BlockSize = 0x4020;
constexpr size_t kTokenStoreV3EntrySize = 0x9E;
constexpr size_t kTokenStoreV3EntriesPerBlock = 103;  // (0x4000 - 8 - 0x66) / 0x9E
constexpr size_t kTokenStoreV3BlockHashOffset = 0x4000;
constexpr size_t kTokenStoreV3ContentHeader = 0x20;
constexpr size_t kTokenStoreV3DataOffset = 0x20 + 4 + 0x20;

struct TokenStoreV3Entry {
    size_t blockOffset = 0;
    size_t contentOffset = 0;
    size_t dataOffset = 0;
    uint32_t length = 0;
};

bool HashEqualsBytes(const Hash32& h, const Bytes& data, size_t off) {
    if (off + h.size() > data.size()) return false;
    for (size_t i = 0; i < h.size(); ++i) {
        if (data[off + i] != h[i]) return false;
    }
    return true;
}

Hash32 Sha256Bytes(const uint8_t* data, size_t len) {
    return Sha256(std::string(reinterpret_cast<const char*>(data), len));
}

Hash32 TokenStoreV3GlobalHash(const Bytes& file) {
    std::string material;
    material.reserve(file.size());
    material.append(reinterpret_cast<const char*>(file.data()), 4);
    if (file.size() > kTokenStoreV3HeaderSize) {
        material.append(reinterpret_cast<const char*>(file.data() + kTokenStoreV3HeaderSize),
                        file.size() - kTokenStoreV3HeaderSize);
    }
    return Sha256(material);
}

bool ParseTokenStoreV3(const Bytes& file, std::vector<TokenStoreV3Entry>& entries) {
    entries.clear();
    if (file.size() < kTokenStoreV3HeaderSize + kTokenStoreV3BlockSize) return false;
    if (ReadLe32At(file, 0) != kTokenStoreV3Version) return false;
    const Hash32 gh = TokenStoreV3GlobalHash(file);
    if (!HashEqualsBytes(gh, file, 4)) return false;
    std::vector<size_t> seen;
    size_t block = kTokenStoreV3HeaderSize;
    for (int guard = 0; guard < 4096; ++guard) {
        if (block + kTokenStoreV3BlockSize > file.size()) return false;
        if (std::find(seen.begin(), seen.end(), block) != seen.end()) return false;
        seen.push_back(block);
        const Hash32 bh = Sha256Bytes(file.data() + block, kTokenStoreV3BlockHashOffset);
        if (!HashEqualsBytes(bh, file, block + kTokenStoreV3BlockHashOffset)) return false;
        for (size_t i = 0; i < kTokenStoreV3EntriesPerBlock; ++i) {
            const size_t meta = block + 8 + i * kTokenStoreV3EntrySize;
            if (meta + kTokenStoreV3EntrySize > block + kTokenStoreV3BlockHashOffset) return false;
            if (ReadLe32At(file, meta + 4) != 1) continue;
            const uint32_t contentOffset = ReadLe32At(file, meta + 8);
            const uint32_t contentLength = ReadLe32At(file, meta + 12);
            if (contentLength > 64u * 1024u * 1024u) return false;
            const size_t co = static_cast<size_t>(contentOffset);
            if (co + kTokenStoreV3DataOffset + contentLength + 0x20 > file.size()) return false;
            for (size_t k = 0; k < kTokenStoreV3ContentHeader; ++k) {
                if (file[co + k] != 0x55) return false;
            }
            if (ReadLe32At(file, co + 0x20) != contentLength) return false;
            const Hash32 dh = Sha256Bytes(file.data() + co + kTokenStoreV3DataOffset, contentLength);
            if (!HashEqualsBytes(dh, file, co + 0x24)) return false;
            const size_t footer = co + kTokenStoreV3DataOffset + contentLength;
            for (size_t k = 0; k < 0x20; ++k) {
                if (file[footer + k] != 0xAA) return false;
            }
            TokenStoreV3Entry e;
            e.blockOffset = block;
            e.contentOffset = co;
            e.dataOffset = co + kTokenStoreV3DataOffset;
            e.length = contentLength;
            entries.push_back(e);
        }
        const uint32_t next = ReadLe32At(file, block + 4);
        if (next == 0) return true;
        block = static_cast<size_t>(next);
    }
    return false;
}

struct SppTokenReplacement {
    Bytes orig;
    Bytes repl;
};

void AppendTokenTextReplacement(std::vector<SppTokenReplacement>& out, const std::string& orig,
                                const std::string& repl) {
    if (orig.empty() || repl.empty() || orig == repl || orig.size() != repl.size()) return;
    SppTokenReplacement utf8;
    utf8.orig.assign(orig.begin(), orig.end());
    utf8.repl.assign(repl.begin(), repl.end());
    out.push_back(std::move(utf8));
    SppTokenReplacement utf16;
    for (char c : orig) {
        utf16.orig.push_back(static_cast<uint8_t>(c));
        utf16.orig.push_back(0);
    }
    for (char c : repl) {
        utf16.repl.push_back(static_cast<uint8_t>(c));
        utf16.repl.push_back(0);
    }
    out.push_back(std::move(utf16));
}

void AppendTokenBinaryReplacement(std::vector<SppTokenReplacement>& out, const Bytes& orig,
                                  const Bytes& repl) {
    if (orig.empty() || orig.size() != repl.size() || orig == repl) return;
    out.push_back(SppTokenReplacement{orig, repl});
}

int ReplaceSameLengthBytes(Bytes& data, const Bytes& orig, const Bytes& repl) {
    if (orig.empty() || orig.size() != repl.size() || data.size() < orig.size()) return 0;
    int count = 0;
    size_t pos = 0;
    while (pos + orig.size() <= data.size()) {
        if (std::equal(orig.begin(), orig.end(), data.begin() + static_cast<std::ptrdiff_t>(pos))) {
            std::copy(repl.begin(), repl.end(),
                      data.begin() + static_cast<std::ptrdiff_t>(pos));
            ++count;
            pos += orig.size();
        } else {
            ++pos;
        }
    }
    return count;
}

bool RewriteTokenStoreV3(const Bytes& orig, const std::vector<SppTokenReplacement>& reps,
                         Bytes& out, int* changedCount = nullptr) {
    if (changedCount) *changedCount = 0;
    std::vector<TokenStoreV3Entry> entries;
    if (!ParseTokenStoreV3(orig, entries)) return false;
    out = orig;
    int total = 0;
    for (const TokenStoreV3Entry& e : entries) {
        Bytes data(orig.begin() + static_cast<std::ptrdiff_t>(e.dataOffset),
                   orig.begin() + static_cast<std::ptrdiff_t>(e.dataOffset + e.length));
        int count = 0;
        for (const SppTokenReplacement& r : reps) {
            count += ReplaceSameLengthBytes(data, r.orig, r.repl);
        }
        if (count == 0) continue;
        total += count;
        std::copy(data.begin(), data.end(),
                  out.begin() + static_cast<std::ptrdiff_t>(e.dataOffset));
        const Hash32 dh = Sha256Bytes(data.data(), data.size());
        std::copy(dh.begin(), dh.end(),
                  out.begin() + static_cast<std::ptrdiff_t>(e.contentOffset + 0x24));
    }
    if (total == 0) return true;
    std::vector<size_t> blocks;
    for (const TokenStoreV3Entry& e : entries) {
        if (std::find(blocks.begin(), blocks.end(), e.blockOffset) == blocks.end()) {
            blocks.push_back(e.blockOffset);
        }
    }
    for (size_t block : blocks) {
        if (block + kTokenStoreV3BlockSize > out.size()) return false;
        const Hash32 bh = Sha256Bytes(out.data() + block, kTokenStoreV3BlockHashOffset);
        std::copy(bh.begin(), bh.end(),
                  out.begin() + static_cast<std::ptrdiff_t>(block + kTokenStoreV3BlockHashOffset));
    }
    const Hash32 gh = TokenStoreV3GlobalHash(out);
    std::copy(gh.begin(), gh.end(), out.begin() + 4);
    if (changedCount) *changedCount = total;
    return true;
}

// ---------------------------------------------------------------------------
// Local MSA / GDID / telemetry identity helpers
// ---------------------------------------------------------------------------
bool IsHexText(const std::string& s, size_t exactLen = 0) {
    if (s.empty() || (exactLen != 0 && s.size() != exactLen)) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

// Content-keyed shared identity: GUIDs keep braces/case, hex/token strings
// keep length/case/digit class. Same original LID/GDID across the primary
// registry copy, IdentityCRL Token DeviceId and Property value-name/blob maps
// to the same derived value.
std::string DeriveMsaIdentityText(const std::string& seed, const std::string& orig) {
    if (orig.empty()) return orig;
    std::string out;
    if (DeriveActivationGuidText(seed, kMsaGdidDomain, orig, out)) return out;
    return DeriveFixedAsciiToken(seed, kMsaGdidDomain, orig);
}

std::string DeriveTelemetryDeviceIdText(const std::string& seed, const std::string& orig) {
    if (orig.empty()) return orig;
    std::string out;
    if (DeriveActivationGuidText(seed, kTelemetryDeviceIdDomain, orig, out)) return out;
    if (IsHexText(orig) && orig.size() >= 16 && orig.size() <= 64) {
        return DeriveFixedAsciiToken(seed, kTelemetryDeviceIdDomain, orig);
    }
    return DeriveFixedAsciiToken(seed, kTelemetryDeviceIdDomain, orig);
}

std::string DeriveWatMachineIdText(const std::string& seed, const std::string& orig) {
    if (orig.empty()) return orig;
    std::string out;
    if (DeriveActivationGuidText(seed, "wat-admin-machine-id", orig, out)) return out;
    return DeriveFixedAsciiToken(seed, "wat-admin-machine-id", orig);
}

bool ParseSid21Prefix(const std::string& sid, uint32_t& a, uint32_t& b, uint32_t& c,
                      size_t& tailPos) {
    static const char kPrefix[] = "S-1-5-21-";
    const size_t plen = sizeof(kPrefix) - 1;
    if (sid.size() < plen || sid.compare(0, plen, kPrefix) != 0) return false;
    size_t pos = plen;
    uint32_t parts[3] = {0, 0, 0};
    for (int k = 0; k < 3; ++k) {
        const size_t start = pos;
        uint64_t v = 0;
        while (pos < sid.size() && sid[pos] >= '0' && sid[pos] <= '9') {
            v = v * 10 + static_cast<uint64_t>(sid[pos] - '0');
            if (v > 0xFFFFFFFFULL) return false;
            ++pos;
        }
        if (pos == start) return false;
        parts[k] = static_cast<uint32_t>(v);
        if (k < 2) {
            if (pos >= sid.size() || sid[pos] != '-') return false;
            ++pos;
        }
    }
    if (pos < sid.size() && sid[pos] != '-') return false;
    a = parts[0];
    b = parts[1];
    c = parts[2];
    tailPos = pos;
    return true;
}

void DeriveMachineSidComponents(const std::string& seed, uint32_t a, uint32_t b, uint32_t c,
                                uint32_t& na, uint32_t& nb, uint32_t& nc) {
    na = DeriveActivationU32(seed, "machine-sid-1", a);
    nb = DeriveActivationU32(seed, "machine-sid-2", b);
    nc = DeriveActivationU32(seed, "machine-sid-3", c);
}

bool DeriveSid21Text(const std::string& seed, const std::string& orig, std::string& out) {
    uint32_t a = 0, b = 0, c = 0;
    size_t tail = 0;
    if (!ParseSid21Prefix(orig, a, b, c, tail)) return false;
    uint32_t na = 0, nb = 0, nc = 0;
    DeriveMachineSidComponents(seed, a, b, c, na, nb, nc);
    char prefix[96];
    std::snprintf(prefix, sizeof(prefix), "S-1-5-21-%u-%u-%u", na, nb, nc);
    out = std::string(prefix) + orig.substr(tail);
    return out != orig;
}

bool ParseSidBinaryComponents(const Bytes& data, uint32_t& a, uint32_t& b, uint32_t& c) {
    if (data.size() < 24) return false;
    if (data[0] != 1 || data[1] < 4) return false;
    for (size_t i = 2; i < 7; ++i) {
        if (data[i] != 0) return false;
    }
    if (data[7] != 5) return false;
    if (ReadLe32At(data, 8) != 21) return false;
    a = ReadLe32At(data, 12);
    b = ReadLe32At(data, 16);
    c = ReadLe32At(data, 20);
    return true;
}

bool DeriveSidBinary(const std::string& seed, const Bytes& orig, Bytes& out) {
    uint32_t a = 0, b = 0, c = 0;
    if (!ParseSidBinaryComponents(orig, a, b, c)) return false;
    uint32_t na = 0, nb = 0, nc = 0;
    DeriveMachineSidComponents(seed, a, b, c, na, nb, nc);
    out = orig;
    WriteLe32At(out, 12, na);
    WriteLe32At(out, 16, nb);
    WriteLe32At(out, 20, nc);
    return out != orig;
}

bool DeriveSamVLast12(const std::string& seed, const Bytes& orig, Bytes& out) {
    if (orig.size() < 12) return false;
    const size_t off = orig.size() - 12;
    const uint32_t a = ReadLe32At(orig, off);
    const uint32_t b = ReadLe32At(orig, off + 4);
    const uint32_t c = ReadLe32At(orig, off + 8);
    if (a == 0 || b == 0 || c == 0) return false;
    uint32_t na = 0, nb = 0, nc = 0;
    DeriveMachineSidComponents(seed, a, b, c, na, nb, nc);
    out = orig;
    WriteLe32At(out, off, na);
    WriteLe32At(out, off + 4, nb);
    WriteLe32At(out, off + 8, nc);
    return out != orig;
}

// ---------------------------------------------------------------------------
// CPU registry/WMI cosmetic caches
// ---------------------------------------------------------------------------

Bytes DerivedCpuUcode(const std::string& seed, const std::wstring& valueName, const Bytes& orig) {
    if (orig.empty() || orig.size() > 32) return orig;
    Hash32 h = Sha256("hwidlab/cpu-ucode/v1/" + seed + ":" + WideToUtf8(valueName) + ":" +
                      HexEncode(orig));
    Bytes out(orig.size(), 0);
    const size_t active = std::min<size_t>(orig.size(), 4);
    for (size_t i = 0; i < active; ++i) out[i] = h[i];
    for (size_t i = active; i < orig.size(); ++i) {
        out[i] = (orig[i] == 0) ? 0 : h[(i + 1) % h.size()];
    }
    bool any = false;
    for (uint8_t b : out) {
        if (b != 0) any = true;
    }
    if (!any) out[0] = 1;
    if (out == orig) {
        out[0] = static_cast<uint8_t>(out[0] ^ 0x5A);
        if (out[0] == 0) out[0] = 1;
    }
    return out;
}

struct KeyOp {
    std::wstring oldPath;
    std::wstring newPath;
    bool oldExists = false;
    bool remove = false;
    RegTree oldTree;
    RegTree newTree;
};



// Live GPU/monitor kernel map (gpu-live-map.dat): obfuscated originals ->
// derived string/UUID/PCI pairs handed by the BYOVD loader to OemCfgFilter so
// live vendor IOCTL replies, PnP query-ID strings and PCI config reads match
// the journaled registry/WMI identity. The file is removed on rollback/restore.
const wchar_t* const kGpuLiveMapPath = L"C:\\ProgramData\\Microsoft\\Windows\\CacheData\\gpu-live-map.dat";
const size_t kGpuLiveMapMaxString = 127;
const size_t kGpuLiveMapMaxPairs = 192;

struct GpuLiveMapPair {
    uint32_t kind = 1;  // 1=text pair, 2=binary 16-byte UUID, 3=PCI text tuple
    std::string orig;
    std::string derived;
};

struct Plan {
    std::vector<KeyOp> keyOps;
    std::vector<RegChange> regs;
    std::vector<VolumeChange> volumes;
    std::vector<FileChange> files;
    ArpChange arp;
    ArpChange arp6;
    std::wstring arpSkipReason;
    int tpmEkCertEntries = 0;
    bool tpmEkPubPlanned = false;
    int tpmAdminCaches = 0;
    int tpmMeasuredLogs = 0;
    int tpmSkipped = 0;
    std::vector<GpuLiveMapPair> gpuLivePairs;
    unsigned int gpuNvidiaChipId = 0;
};

struct ApplyOptions {
    bool skipRegistry = false;
    bool skipVolume = false;
    bool skipGpu = false;
    bool skipDiskPnp = false;
    bool skipStorageCtrl = false;
    bool skipNicPnp = false;
    bool skipArp = false;
    // Live default-gateway neighbor spoof is opt-in: a permanent static
    // neighbor entry with a derived MAC breaks real connectivity until removed
    // (packets go to a MAC the gateway does not own). Registry gateway-MAC
    // caches (NetworkList signature + DHCP gateway) remain default-on.
    bool arpSpoof = false;
    bool skipNetProf = false;
    bool skipTpm = false;
    bool skipSpp = false;
    bool sppIdentifiers = false;  // explicit opt-in: default-safe skips live SPP values
    bool productKeys = false;     // explicit opt-in: CDKeyBytes/BackupProductKeyDefault derivation
    bool sppTokens = false;       // explicit opt-in: journaled tokens.dat metadata rewrite
    bool skipMsa = false;         // opt out of default-on local MSA/GDID/telemetry caches
    bool machineSid = false;      // explicit opt-in: machine SID + ProfileList SID keys (high risk)
    std::wstring seed;
    bool seedGiven = false;
};

// The journal header records whether the TPM layer was enabled at apply so
// scrub-net can re-scrub repopulated EK caches while honoring --skip-tpm
// (and --skip-registry, which also skips the registry-based TPM plan).
int TpmJournalMarker(const ApplyOptions& options) {
    return (!options.skipRegistry && !options.skipTpm) ? 1 : 0;
}

void AddRegPlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                const std::string& newText) {
    RegValue old = RegQueryValue(subkey, name);
    if (old.exists && old.type != REG_SZ) {
        throw AppError(WideToUtf8(L"unexpected value type " + std::to_wstring(old.type) +
                                  L" at HKLM\\" + subkey + L"\\" + name));
    }
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = std::move(old);
    change.type = REG_SZ;
    change.newData = RegStringBytes(Utf8ToWide(newText));
    plan.regs.push_back(std::move(change));
}

void AddRegBinaryPlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                      const Bytes& newData) {
    RegValue old = RegQueryValue(subkey, name);
    if (old.exists && old.type != REG_BINARY) {
        throw AppError(WideToUtf8(L"unexpected value type " + std::to_wstring(old.type) +
                                  L" at HKLM\\" + subkey + L"\\" + name));
    }
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = std::move(old);
    change.type = REG_BINARY;
    change.newData = newData;
    plan.regs.push_back(std::move(change));
}

void AddRegRawPlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                   DWORD type, const Bytes& newData) {
    RegValue old = RegQueryValue(subkey, name);
    if (old.exists && old.type != type) {
        throw AppError(WideToUtf8(L"unexpected value type " + std::to_wstring(old.type) +
                                  L" at HKLM\\" + subkey + L"\\" + name));
    }
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = std::move(old);
    change.type = type;
    change.newData = newData;
    plan.regs.push_back(std::move(change));
}

// Activation/licensing registry caches: journaled, seed-derived, no-op when
// the values/caches are absent. Leaves SPP token store, live WMI activation
// state, BackupProductKeyDefault and installed CDKeyBytes untouched.
// Live SPP identifier values are default-safe (skipped) and only planned when
// explicit --spp-identifiers opt-in is set (and not --skip-spp).
void AddActivationLicensingPlan(Plan& plan, const std::string& seedUtf8,
                                const std::string& productIdSource,
                                bool includeSppIdentifiers,
                                bool includeProductKeys = false) {
    auto planBlob = [&](const wchar_t* key, const wchar_t* valueName, bool dpid4) {
        RegValue v;
        try {
            v = RegQueryValue(key, valueName);
        } catch (const std::exception&) {
            return;
        }
        if (!v.exists || v.type != REG_BINARY) return;
        if (!RegKeyWritable(key)) return;
        Bytes want;
        bool ok = false;
        if (dpid4) {
            ok = BuildDerivedDpid4(seedUtf8, v.data, want);
            if (ok && includeProductKeys) {
                Bytes pk;
                if (BuildDerivedDpid4ProductKey(seedUtf8, want, pk)) want = std::move(pk);
            }
        } else if (v.data.size() == 50) {
            ok = BuildDerivedDpid2(seedUtf8, v.data, want);
        } else {
            ok = BuildDerivedDpid3(seedUtf8, v.data, want, productIdSource);
            if (ok && includeProductKeys) {
                Bytes pk;
                if (BuildDerivedDpid3ProductKey(seedUtf8, want, pk)) want = std::move(pk);
            }
        }
        if (!ok || want == v.data) return;
        AddRegBinaryPlan(plan, key, valueName, want);
    };
    for (const wchar_t* key : {kActivationCurrentVersionKey, kActivationDefaultProductKeyKey,
                               kActivationDefaultProductKey2Key,
                               kActivationWowCurrentVersionKey,
                               kActivationWowDefaultProductKeyKey,
                               kActivationWowDefaultProductKey2Key}) {
        planBlob(key, L"DigitalProductId", false);
        planBlob(key, L"DigitalProductId4", true);
    }

    if (includeSppIdentifiers) {
        for (const wchar_t* root : {kActivationSppKey, kActivationSppWowKey}) {
            if (!RegKeyWritable(root)) continue;
            std::vector<RegEnumEntry> values;
            try {
                values = RegEnumValues(root);
            } catch (const std::exception&) {
                continue;
            }
            for (const RegEnumEntry& e : values) {
                if (!IsSppIdentifierValueName(e.name)) continue;
                DWORD wantType = REG_NONE;
                Bytes wantData;
                if (!BuildDerivedSppIdentifierValue(seedUtf8, e.name, e.type, e.data, wantType,
                                                    wantData)) {
                    continue;
                }
                if (wantType == e.type && wantData == e.data) continue;
                RegChange change;
                change.subkey = root;
                change.name = e.name;
                change.old.exists = true;
                change.old.type = e.type;
                change.old.data = e.data;
                change.type = wantType;
                change.newData = wantData;
                plan.regs.push_back(std::move(change));
            }
        }
    }

    for (const wchar_t* msKey : {kActivationMsLicensingHardwareKey,
                                 kActivationMsLicensingWowHardwareKey}) {
        RegValue hwid;
        try {
            hwid = RegQueryValue(msKey, L"ClientHWID");
        } catch (const std::exception&) {
            continue;
        }
        if (!hwid.exists || hwid.type != REG_BINARY) continue;
        if (!RegKeyWritable(msKey)) continue;
        Bytes want;
        if (BuildDerivedClientHwid(seedUtf8, hwid.data, want) && want != hwid.data) {
            AddRegBinaryPlan(plan, msKey, L"ClientHWID", want);
        }
    }
}

void AddRegDeletePlan(Plan& plan, const std::wstring& subkey, const std::wstring& name);

void AddRegTextSameTypePlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                            const std::wstring& newText) {
    RegValue old = RegQueryValue(subkey, name);
    if (!old.exists) return;
    if (old.type != REG_SZ && old.type != REG_EXPAND_SZ) return;
    if (RegStringFromBytes(old.data) == newText) return;
    const DWORD oldType = old.type;
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = std::move(old);
    change.type = oldType;
    change.newData = RegStringBytes(newText);
    plan.regs.push_back(std::move(change));
}

void AddRegKeyRemovePlan(Plan& plan, const std::wstring& path) {
    try {
        if (!RegKeyExists(path)) return;
        RegTree tree = ReadRegTree(path);
        KeyOp op;
        op.oldPath = path;
        op.oldExists = true;
        op.remove = true;
        op.oldTree = std::move(tree);
        plan.keyOps.push_back(std::move(op));
    } catch (const std::exception&) {
        // Optional cache key: unwritable/missing is a clean no-op.
    }
}

bool IsTelemetryDeviceValueName(const std::wstring& name) {
    const std::wstring l = ActivationLowerAscii(name);
    return l == L"deviceid" || l == L"machineid" || l == L"devicemachineid" ||
           l == L"temporarydeviceid";
}

bool IsMsaValueName(const std::wstring& name) {
    const std::wstring l = ActivationLowerAscii(name);
    return l == L"puid" || l == L"gdid" || l == L"globaldeviceid" ||
           l == L"lid" || l == L"deviceid";
}

void PlanMsaTokenSubtree(Plan& plan, const std::string& seedUtf8, const std::wstring& root,
                         int depth) {
    if (depth > 2) return;
    std::vector<std::wstring> subs;
    try {
        subs = RegEnumSubkeys(root);
    } catch (const std::exception&) {
        return;
    }
    for (const std::wstring& sub : subs) {
        const std::wstring path = root + L"\\" + sub;
        try {
            RegValue dev = RegQueryValue(path, L"DeviceId");
            if (dev.exists && (dev.type == REG_SZ || dev.type == REG_EXPAND_SZ)) {
                if (RegKeyWritable(path)) {
                    const std::string orig = WideToUtf8(RegStringFromBytes(dev.data));
                    const std::string derived = DeriveMsaIdentityText(seedUtf8, orig);
                    if (!orig.empty() && derived != orig) {
                        AddRegTextSameTypePlan(plan, path, L"DeviceId", Utf8ToWide(derived));
                    }
                }
            }
        } catch (const std::exception&) {
        }
        PlanMsaTokenSubtree(plan, seedUtf8, path, depth + 1);
    }
}

void PlanMsaIdentityRoot(Plan& plan, const std::string& seedUtf8, const std::wstring& identityRoot,
                         std::vector<std::string>& observedGdids) {
    const std::wstring ext = identityRoot + L"\\ExtendedProperties";
    for (const wchar_t* vn : {L"LID", L"PUID", L"GDID", L"DeviceId"}) {
        RegValue v;
        try {
            v = RegQueryValue(ext, vn);
        } catch (const std::exception&) {
            continue;
        }
        if (!v.exists || (v.type != REG_SZ && v.type != REG_EXPAND_SZ)) continue;
        const std::string orig = WideToUtf8(RegStringFromBytes(v.data));
        if (orig.empty()) continue;
        const std::string derived = DeriveMsaIdentityText(seedUtf8, orig);
        if (std::find(observedGdids.begin(), observedGdids.end(), orig) == observedGdids.end()) {
            observedGdids.push_back(orig);
        }
        if (RegKeyWritable(ext) && derived != orig) {
            AddRegTextSameTypePlan(plan, ext, vn, Utf8ToWide(derived));
        }
    }
    auto planNamedMsaValues = [&](const std::wstring& key) {
        std::vector<RegEnumEntry> vals;
        try {
            vals = RegEnumValues(key);
        } catch (const std::exception&) {
            return;
        }
        for (const RegEnumEntry& e : vals) {
            const std::wstring lname = ActivationLowerAscii(e.name);
            if (lname != L"lid" && lname != L"puid" && lname != L"gdid" &&
                lname != L"deviceid" && lname != L"globaldeviceid" &&
                lname != L"userpuid" && lname != L"cid") {
                continue;
            }
            if (e.type != REG_SZ && e.type != REG_EXPAND_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(e.data));
            if (orig.empty()) continue;
            const std::string derived = DeriveMsaIdentityText(seedUtf8, orig);
            if (!derived.empty() && derived != orig && RegKeyWritable(key)) {
                AddRegTextSameTypePlan(plan, key, e.name, Utf8ToWide(derived));
            }
        }
    };
    planNamedMsaValues(identityRoot + L"\\UserExtendedProperties");
    planNamedMsaValues(identityRoot + L"\\Immersive\\production");
    planNamedMsaValues(identityRoot + L"\\DeviceIdentities");
    planNamedMsaValues(identityRoot + L"\\DeviceIdentities\\production");
    const std::wstring tokensRoot = identityRoot + L"\\Immersive\\production\\Token";
    PlanMsaTokenSubtree(plan, seedUtf8, tokensRoot, 0);
    // Collect DeviceId copies for NegativeCache key matching.
    try {
        std::function<void(const std::wstring&, int)> collect = [&](const std::wstring& root,
                                                                     int depth) {
            if (depth > 2) return;
            for (const std::wstring& sub : RegEnumSubkeys(root)) {
                const std::wstring p = root + L"\\" + sub;
                try {
                    RegValue dev = RegQueryValue(p, L"DeviceId");
                    if (dev.exists && (dev.type == REG_SZ || dev.type == REG_EXPAND_SZ)) {
                        const std::string orig = WideToUtf8(RegStringFromBytes(dev.data));
                        if (!orig.empty() &&
                            std::find(observedGdids.begin(), observedGdids.end(), orig) ==
                                observedGdids.end()) {
                            observedGdids.push_back(orig);
                        }
                    }
                } catch (const std::exception&) {
                }
                collect(p, depth + 1);
            }
        };
        collect(tokensRoot, 0);
    } catch (const std::exception&) {
    }
    // Property\<LID> value names + blobs: journaled rename (delete old + set
    // new) and same-length embedded LID replacement preserving value type.
    const std::wstring prop = identityRoot + L"\\Immersive\\production\\Property";
    std::vector<RegEnumEntry> props;
    try {
        props = RegEnumValues(prop);
    } catch (const std::exception&) {
    }
    for (const RegEnumEntry& e : props) {
        const std::string nameText = WideToUtf8(e.name);
        if (!IsHexText(nameText, 16)) continue;
        if (std::find(observedGdids.begin(), observedGdids.end(), nameText) ==
            observedGdids.end()) {
            observedGdids.push_back(nameText);
        }
        const std::string newName = DeriveMsaIdentityText(seedUtf8, nameText);
        if (newName.empty() || newName == nameText) continue;
        RegValue existingNew;
        try {
            existingNew = RegQueryValue(prop, Utf8ToWide(newName));
        } catch (const std::exception&) {
            continue;
        }
        if (existingNew.exists) continue;
        Bytes newData = e.data;
        {
            Bytes o(nameText.begin(), nameText.end());
            Bytes r(newName.begin(), newName.end());
            ReplaceSameLengthBytes(newData, o, r);
            Bytes o16;
            Bytes r16;
            for (char c : nameText) {
                o16.push_back(static_cast<uint8_t>(c));
                o16.push_back(0);
            }
            for (char c : newName) {
                r16.push_back(static_cast<uint8_t>(c));
                r16.push_back(0);
            }
            ReplaceSameLengthBytes(newData, o16, r16);
        }
        if (!RegKeyWritable(prop)) continue;
        AddRegDeletePlan(plan, prop, e.name);
        AddRegRawPlan(plan, prop, Utf8ToWide(newName), e.type, newData);
    }
}

void PlanTelemetrySubtree(Plan& plan, const std::string& seedUtf8, const std::wstring& root,
                          int depth, const std::wstring& skipKey, const std::wstring& skipName) {
    if (depth > 4) return;
    std::wstring keyLower = root;
    for (wchar_t& c : keyLower) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    std::wstring skipLower = skipKey;
    for (wchar_t& c : skipLower) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    std::vector<RegEnumEntry> values;
    try {
        values = RegEnumValues(root);
    } catch (const std::exception&) {
    }
    for (const RegEnumEntry& e : values) {
        const std::wstring lower = ActivationLowerAscii(e.name);
        if (keyLower == skipLower && lower == ActivationLowerAscii(skipName)) continue;
        if (!IsTelemetryDeviceValueName(e.name) && !IsMsaValueName(e.name)) continue;
        if (e.type != REG_SZ && e.type != REG_EXPAND_SZ) continue;
        const std::string orig = WideToUtf8(RegStringFromBytes(e.data));
        if (orig.empty()) continue;
        if (!RegKeyWritable(root)) continue;
        const bool telemetryName = IsTelemetryDeviceValueName(e.name);
        const std::string derived = telemetryName ? DeriveTelemetryDeviceIdText(seedUtf8, orig)
                                                  : DeriveMsaIdentityText(seedUtf8, orig);
        if (!derived.empty() && derived != orig) {
            AddRegTextSameTypePlan(plan, root, e.name, Utf8ToWide(derived));
        }
    }
    std::vector<std::wstring> subs;
    try {
        subs = RegEnumSubkeys(root);
    } catch (const std::exception&) {
    }
    for (const std::wstring& sub : subs) {
        PlanTelemetrySubtree(plan, seedUtf8, root + L"\\" + sub, depth + 1, skipKey, skipName);
    }
}

std::vector<SppTokenReplacement> CollectSppTokenReplacements(const std::string& seedUtf8,
                                                             bool includeProductKeys) {
    std::vector<SppTokenReplacement> reps;
    for (const wchar_t* root : {kActivationSppKey, kActivationSppWowKey}) {
        std::vector<RegEnumEntry> values;
        try {
            values = RegEnumValues(root);
        } catch (const std::exception&) {
            continue;
        }
        for (const RegEnumEntry& e : values) {
            if (IsSppIdentifierValueName(e.name)) {
                DWORD wantType = REG_NONE;
                Bytes want;
                if (!BuildDerivedSppIdentifierValue(seedUtf8, e.name, e.type, e.data, wantType,
                                                    want)) {
                    continue;
                }
                if (e.type == REG_SZ || e.type == REG_EXPAND_SZ) {
                    const std::string origText = WideToUtf8(RegStringFromBytes(e.data));
                    const std::string replText = WideToUtf8(RegStringFromBytes(want));
                    AppendTokenTextReplacement(reps, origText, replText);
                } else if (e.type == REG_BINARY) {
                    AppendTokenBinaryReplacement(reps, e.data, want);
                    const std::string origHex = HexEncode(e.data);
                    const std::string replHex = HexEncode(want);
                    AppendTokenTextReplacement(reps, origHex, replHex);
                    std::string upperOrig = origHex;
                    std::string upperRepl = replHex;
                    for (char& c : upperOrig) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                    for (char& c : upperRepl) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                    AppendTokenTextReplacement(reps, upperOrig, upperRepl);
                    if (!e.data.empty() && e.data.size() == want.size()) {
                        const std::string o64 = JournalBase64(
                            std::string(reinterpret_cast<const char*>(e.data.data()), e.data.size()));
                        const std::string r64 = JournalBase64(
                            std::string(reinterpret_cast<const char*>(want.data()), want.size()));
                        AppendTokenTextReplacement(reps, o64, r64);
                    }
                }
            }
            if (includeProductKeys && (ActivationLowerAscii(e.name) == L"backupproductkeydefault" ||
                                       ActivationLowerAscii(e.name) == L"backupproductkey")) {
                if (e.type != REG_SZ && e.type != REG_EXPAND_SZ) continue;
                const std::string origText = WideToUtf8(RegStringFromBytes(e.data));
                std::string replText;
                if (BuildDerivedProductKeyText(seedUtf8, origText, replText)) {
                    AppendTokenTextReplacement(reps, origText, replText);
                }
            }
        }
    }
    if (includeProductKeys) {
        // Installed key copies in DPID3/DPID4 CDKeyBytes can differ from
        // BackupProductKeyDefault; include them in token replacement too.
        for (const wchar_t* key : {kActivationCurrentVersionKey, kActivationDefaultProductKeyKey,
                                   kActivationDefaultProductKey2Key,
                                   kActivationWowCurrentVersionKey,
                                   kActivationWowDefaultProductKeyKey,
                                   kActivationWowDefaultProductKey2Key}) {
            for (const wchar_t* vn : {L"DigitalProductId", L"DigitalProductId4"}) {
                RegValue v;
                try {
                    v = RegQueryValue(key, vn);
                } catch (const std::exception&) {
                    continue;
                }
                if (!v.exists || v.type != REG_BINARY) continue;
                Bytes cd;
                if (ActivationLowerAscii(vn) == L"digitalproductid4") {
                    if (v.data.size() < 1272) continue;
                    cd.assign(v.data.begin() + 808, v.data.begin() + 824);
                } else {
                    if (v.data.size() < 164) continue;
                    cd.assign(v.data.begin() + 52, v.data.begin() + 68);
                }
                std::string compact;
                if (!DecodeCdKeyBytes(cd, compact)) continue;
                const std::string origFmt = FormatProductKeyCompact(compact);
                const std::string derived = DeriveProductKeyCompact(seedUtf8, compact);
                const std::string replFmt = FormatProductKeyCompact(derived);
                AppendTokenTextReplacement(reps, origFmt, replFmt);
                AppendTokenTextReplacement(reps, compact, derived);
            }
        }
    }
    return reps;
}

void AddSppTokenStorePlan(Plan& plan, const std::string& seedUtf8, bool includeProductKeys) {
    const std::vector<SppTokenReplacement> reps =
        CollectSppTokenReplacements(seedUtf8, includeProductKeys);
    const wchar_t* candidates[] = {
        kSppTokenStoreV3Path,
        kSppPhysicalStoreV3Path,
        kSppCacheStoreV3Path,
        L"C:\\Windows\\System32\\spp\\store\\2.0\\cache.dat",
        L"C:\\Windows\\System32\\spp\\store\\tokens.dat",
        L"C:\\Windows\\System32\\spp\\store\\data.dat",
        L"C:\\Windows\\System32\\spp\\store\\cache.dat",
        L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\Microsoft\\SoftwareProtectionPlatform\\tokens.dat",
        L"C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Roaming\\Microsoft\\SoftwareProtectionPlatform\\cache.dat",
    };
    int backedUp = 0;
    int rewritten = 0;
    for (const wchar_t* path : candidates) {
        Bytes orig;
        if (!ReadFileBytes(path, orig)) continue;
        FileChange change;
        change.path = path;
        change.existed = true;
        change.oldData = orig;
        change.mutate = false;
        change.newData = orig;
        const std::wstring lowerPath = ActivationLowerAscii(path);
        const bool isTokensDat = lowerPath.size() >= 10 &&
                                 lowerPath.compare(lowerPath.size() - 10, 10, L"tokens.dat") == 0;
        if (isTokensDat && !reps.empty()) {
            Bytes out;
            int count = 0;
            if (RewriteTokenStoreV3(orig, reps, out, &count) && count > 0 && out != orig) {
                change.mutate = true;
                change.newData = std::move(out);
                ++rewritten;
                Print(L"activation tokens: " + std::wstring(path) +
                      L" metadata rewritten (replacements=" + std::to_wstring(count) +
                      L"; original journaled; data.dat/cache store untouched)");
            }
        }
        ++backedUp;
        plan.files.push_back(std::move(change));
    }
    if (backedUp > 0) {
        Print(L"activation tokens: journaled store backup files=" + std::to_wstring(backedUp) +
              L" rewritten_tokens=" + std::to_wstring(rewritten) +
              L" (data.dat/cache are backup/restore only; encrypted/integrity-protected)");
    }
}

void AddMachineSidPlan(Plan& plan, const std::string& seedUtf8) {
    uint32_t a = 0, b = 0, c = 0;
    bool have = false;
    RegValue pol;
    try {
        pol = RegQueryValue(kMachineSidSecurityKey, L"");
    } catch (const std::exception&) {
    }
    if (pol.exists && pol.type == REG_BINARY && ParseSidBinaryComponents(pol.data, a, b, c)) {
        have = true;
    }
    const wchar_t* samKeys[] = {kMachineSidSamKeyA, kMachineSidSamKeyB};
    if (!have) {
        for (const wchar_t* samKey : samKeys) {
            RegValue v;
            try {
                v = RegQueryValue(samKey, L"V");
            } catch (const std::exception&) {
                continue;
            }
            if (!v.exists || v.type != REG_BINARY || v.data.size() < 12) continue;
            const size_t off = v.data.size() - 12;
            a = ReadLe32At(v.data, off);
            b = ReadLe32At(v.data, off + 4);
            c = ReadLe32At(v.data, off + 8);
            if (a != 0 && b != 0 && c != 0) {
                have = true;
                break;
            }
        }
    }
    if (!have) {
        Print(L"machine sid: skipped (machine SID not readable from SECURITY/SAM or not SYSTEM)");
        return;
    }
    if (pol.exists && pol.type == REG_BINARY && RegKeyWritable(kMachineSidSecurityKey)) {
        Bytes nd;
        if (DeriveSidBinary(seedUtf8, pol.data, nd)) {
            AddRegRawPlan(plan, kMachineSidSecurityKey, L"", REG_BINARY, nd);
        }
    }
    for (const wchar_t* samKey : samKeys) {
        RegValue v;
        try {
            v = RegQueryValue(samKey, L"V");
        } catch (const std::exception&) {
            continue;
        }
        if (!v.exists || v.type != REG_BINARY || v.data.size() < 12) continue;
        if (!RegKeyWritable(samKey)) continue;
        Bytes nd;
        if (DeriveSamVLast12(seedUtf8, v.data, nd)) {
            AddRegRawPlan(plan, samKey, L"V", REG_BINARY, nd);
        }
    }
    const std::wstring profRoot = kProfileListKey;
    std::vector<std::wstring> subs;
    try {
        subs = RegEnumSubkeys(profRoot);
    } catch (const std::exception&) {
    }
    for (const std::wstring& sub : subs) {
        const std::string sidText = WideToUtf8(sub);
        uint32_t pa = 0, pb = 0, pc = 0;
        size_t tail = 0;
        if (!ParseSid21Prefix(sidText, pa, pb, pc, tail)) continue;
        if (pa != a || pb != b || pc != c) continue;
        std::string newSid;
        if (!DeriveSid21Text(seedUtf8, sidText, newSid) || newSid == sidText) continue;
        const std::wstring oldPath = profRoot + L"\\" + sub;
        const std::wstring newPath = profRoot + L"\\" + Utf8ToWide(newSid);
        if (RegKeyExists(newPath)) continue;
        try {
            RegTree oldTree = ReadRegTree(oldPath);
            RegTree newTree = oldTree;
            bool sidFound = false;
            for (RegTreeValue& v : newTree.values) {
                if (_wcsicmp(v.name.c_str(), L"Sid") == 0 && v.type == REG_BINARY) {
                    Bytes nd;
                    if (DeriveSidBinary(seedUtf8, v.data, nd)) {
                        v.data = std::move(nd);
                        sidFound = true;
                    }
                }
            }
            if (!sidFound) continue;
            KeyOp op;
            op.oldPath = oldPath;
            op.newPath = newPath;
            op.oldExists = true;
            op.oldTree = std::move(oldTree);
            op.newTree = std::move(newTree);
            plan.keyOps.push_back(std::move(op));
        } catch (const std::exception&) {
        }
    }
}

void AddActivationExtendedPlan(Plan& plan, const std::string& seedUtf8,
                               const ApplyOptions& options) {
    const bool includeProductKeys = ProductKeyLayerOptIn(options.productKeys, options.skipSpp);
    if (includeProductKeys) {
        for (const wchar_t* key : {kActivationSppKey, kActivationSppWowKey}) {
            if (!RegKeyWritable(key)) continue;
            for (const wchar_t* vn : {L"BackupProductKeyDefault", L"BackupProductKey"}) {
                RegValue v;
                try {
                    v = RegQueryValue(key, vn);
                } catch (const std::exception&) {
                    continue;
                }
                if (!v.exists || (v.type != REG_SZ && v.type != REG_EXPAND_SZ)) continue;
                const std::string orig = WideToUtf8(RegStringFromBytes(v.data));
                std::string repl;
                if (BuildDerivedProductKeyText(seedUtf8, orig, repl) && repl != orig) {
                    AddRegTextSameTypePlan(plan, key, vn, Utf8ToWide(repl));
                }
            }
        }
    }
    {
        // EAC GetMachineId reads this WAT AdminObject Store UNICODE value and
        // hashes it; it is a local Windows Activation Technologies cache.
        RegValue wat;
        try {
            wat = RegQueryValue(kActivationWatStoreKey, L"MachineId");
        } catch (const std::exception&) {
        }
        if (wat.exists && (wat.type == REG_SZ || wat.type == REG_EXPAND_SZ) &&
            RegKeyWritable(kActivationWatStoreKey)) {
            const std::string orig = WideToUtf8(RegStringFromBytes(wat.data));
            const std::string repl = DeriveWatMachineIdText(seedUtf8, orig);
            if (!orig.empty() && !repl.empty() && repl != orig) {
                AddRegTextSameTypePlan(plan, kActivationWatStoreKey, L"MachineId", Utf8ToWide(repl));
            }
        }
    }
    if (options.machineSid) {
        AddMachineSidPlan(plan, seedUtf8);
    }
    if (!options.skipMsa) {
        std::vector<std::string> observedGdids;
        std::vector<std::wstring> msaRoots;
        msaRoots.push_back(L"HKCU\\Software\\Microsoft\\IdentityCRL");
        msaRoots.push_back(L"HKU\\.DEFAULT\\Software\\Microsoft\\IdentityCRL");
        if (CurrentUserSidString() != L"S-1-5-18") {
            msaRoots.push_back(L"HKU\\S-1-5-18\\Software\\Microsoft\\IdentityCRL");
        }
        for (const std::wstring& root : msaRoots) {
            PlanMsaIdentityRoot(plan, seedUtf8, root, observedGdids);
        }
        // NegativeCache subkeys keyed by the old device PUID/GDID are caches;
        // remove only matching keys with journaled exact tree snapshots.
        const std::wstring negRoot = L"SOFTWARE\\Microsoft\\IdentityCRL\\NegativeCache";
        std::vector<std::wstring> negSubs;
        try {
            negSubs = RegEnumSubkeys(negRoot);
        } catch (const std::exception&) {
        }
        for (const std::wstring& sub : negSubs) {
            const std::string text = WideToUtf8(sub);
            for (const std::string& gdid : observedGdids) {
                if (gdid.empty() || text.size() < gdid.size()) continue;
                bool match = true;
                for (size_t i = 0; i < gdid.size(); ++i) {
                    const char a = text[i];
                    const char b = gdid[i];
                    const char al = (a >= 'A' && a <= 'Z') ? static_cast<char>(a - 'A' + 'a') : a;
                    const char bl = (b >= 'A' && b <= 'Z') ? static_cast<char>(b - 'A' + 'a') : b;
                    if (al != bl) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    AddRegKeyRemovePlan(plan, negRoot + L"\\" + sub);
                    break;
                }
            }
        }
        // Telemetry / OneSettings caches (existing BuildPlan covers SQM
        // MachineId + WSD QueryParameters deviceid; here cover the other
        // OneSettings/DiagTrack/Telemetry copies and MSA PUID/GDID values).
        PlanTelemetrySubtree(
            plan, seedUtf8,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings", 0,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings\\WSD\\SetupPlatform\\QueryParameters",
            L"deviceid");
        for (const wchar_t* root : {
                 L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\DiagTrack",
                 L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Telemetry",
                 L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\Telemetry"}) {
            PlanTelemetrySubtree(plan, seedUtf8, root, 0, L"", L"");
        }
    }
    if (SppTokenRewriteOptIn(options.sppTokens, options.skipSpp)) {
        AddSppTokenStorePlan(plan, seedUtf8, includeProductKeys);
    }
}

void AddRegDeletePlan(Plan& plan, const std::wstring& subkey, const std::wstring& name) {
    RegValue old = RegQueryValue(subkey, name);
    if (!old.exists) return;
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = std::move(old);
    change.remove = true;
    plan.regs.push_back(std::move(change));
}

void AddRegDwordPlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                     DWORD newValue) {
    RegValue old = RegQueryValue(subkey, name);
    if (old.exists && old.type != REG_DWORD) {
        throw AppError(WideToUtf8(L"unexpected value type " + std::to_wstring(old.type) +
                                  L" at HKLM\\" + subkey + L"\\" + name));
    }
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = std::move(old);
    change.type = REG_DWORD;
    change.newData = {static_cast<uint8_t>(newValue & 0xFF), static_cast<uint8_t>((newValue >> 8) & 0xFF),
                      static_cast<uint8_t>((newValue >> 16) & 0xFF), static_cast<uint8_t>((newValue >> 24) & 0xFF)};
    plan.regs.push_back(std::move(change));
}

std::wstring RegValueLogName(const std::wstring& subkey, const std::wstring& name) {
    if (_wcsicmp(subkey.c_str(), kMountedDevicesKey) == 0 && IsMountedVolumeAliasValueName(name)) {
        return L"<volume-guid-alias>";
    }
    if ((_wcsicmp(subkey.c_str(), L"SYSTEM\\CurrentControlSet\\Enum\\STORAGE") == 0 ||
         subkey.find(L"\\Enum\\STORAGE\\") != std::wstring::npos) &&
        _wcsicmp(name.c_str(), L"FriendlyName") == 0) {
        return L"<volume-friendly-name>";
    }
    if (_wcsicmp(name.c_str(), L"ContainerID") == 0) return L"ContainerID";
    return name;
}

bool IsCpuIdentityLogValue(const std::wstring& subkey, const std::wstring& name) {
    const std::wstring cpuPrefix = std::wstring(kCentralProcessorKey) + L"\\";
    if (subkey.compare(0, cpuPrefix.size(), cpuPrefix) == 0) {
        for (const wchar_t* n : {L"ProcessorNameString", L"Identifier", L"VendorIdentifier",
                                 L"ProcessorId", L"FeatureSet", L"~MHz", L"Update Revision",
                                 L"Previous Update Revision"}) {
            if (_wcsicmp(name.c_str(), n) == 0) return true;
        }
    }
    if (_wcsicmp(subkey.c_str(), kSessionManagerEnvKey) == 0 && IsCpuEnvValueName(name)) return true;
    return false;
}

// Sanitize registry paths before printing/logging: never echo raw UUIDs,
// volume GUIDs, device instance paths, serials or model-bearing key names.
std::wstring RegLogSubkey(const std::wstring& subkey) {
    std::wstring s = subkey;
    // Replace braced canonical GUID segments with a placeholder.
    size_t pos = 0;
    while ((pos = s.find(L'{', pos)) != std::wstring::npos) {
        if (pos + 37 < s.size() && s[pos + 37] == L'}') {
            std::wstring core = s.substr(pos + 1, 36);
            Uuid16 parsed{};
            if (ParseGuidCanonicalW(core, parsed)) {
                s.replace(pos, 38, L"{guid}");
                pos += 6;
                continue;
            }
        }
        pos++;
    }
    const std::wstring lower = LowerAscii(s);
    struct RootPrefix { const wchar_t* prefix; };
    static const RootPrefix kRoots[] = {
        {L"system\\currentcontrolset\\enum\\scsi"},
        {L"system\\currentcontrolset\\enum\\storage"},
        {L"system\\currentcontrolset\\enum\\usb"},
        {L"system\\currentcontrolset\\enum\\usbstor"},
        {L"system\\currentcontrolset\\control\\deviceclasses"},
        {L"system\\currentcontrolset\\control\\devicecontainers"},
        {L"system\\currentcontrolset\\control\\class"},
        {L"software\\microsoft\\windows nt\\currentversion\\networkcards"}};
    for (const RootPrefix& r : kRoots) {
        const size_t n = std::wcslen(r.prefix);
        if (lower.size() >= n && lower.compare(0, n, r.prefix) == 0) {
            if (lower.size() == n) return s;
            return s.substr(0, n) + L"\\<redacted>";
        }
    }
    size_t mp = lower.find(L"\\mountpoints2");
    if (mp != std::wstring::npos) {
        mp += std::wcslen(L"\\mountpoints2");
        if (mp < s.size()) return s.substr(0, mp) + L"\\<redacted>";
    }
    return s;
}

void AddStorageControllerIdentifierPlan(Plan& plan, const std::wstring& keyPath,
                                        const std::string& seedUtf8) {
    for (const wchar_t* name : kStorageControllerIdentifierNames) {
        RegValue v = RegQueryValue(keyPath, name);
        if (!v.exists || v.type != REG_SZ) continue;
        const std::string orig = WideToUtf8(RegStringFromBytes(v.data));
        if (orig.empty()) continue;
        const std::string next = DerivedStorageControllerValue(seedUtf8, orig);
        if (next != orig) AddRegPlan(plan, keyPath, name, next);
    }
}

void AddStorageControllerPlan(Plan& plan, const std::string& seedUtf8) {
    const std::wstring pciRoot = L"SYSTEM\\CurrentControlSet\\Enum\\PCI";
    for (const std::wstring& dev : RegEnumSubkeys(pciRoot)) {
        const std::wstring devKey = pciRoot + L"\\" + dev;
        for (const std::wstring& inst : RegEnumSubkeys(devKey)) {
            const std::wstring instKey = devKey + L"\\" + inst;
            RegValue cls = RegQueryValue(instKey, L"ClassGUID");
            if (!cls.exists || cls.type != REG_SZ) continue;
            if (!IsStorageControllerClassGuid(RegStringFromBytes(cls.data))) continue;
            AddStorageControllerIdentifierPlan(plan, instKey, seedUtf8);
            AddStorageControllerIdentifierPlan(plan, instKey + L"\\Device Parameters", seedUtf8);
        }
    }
    for (const std::wstring& classGuid : {kScsiAdapterClassGuid, kHdcClassGuid}) {
        const std::wstring classRoot =
            L"SYSTEM\\CurrentControlSet\\Control\\Class\\" + classGuid;
        for (const std::wstring& sub : RegEnumSubkeys(classRoot)) {
            if (sub.empty() || sub[0] < L'0' || sub[0] > L'9') continue;
            const std::wstring clsKey = classRoot + L"\\" + sub;
            AddStorageControllerIdentifierPlan(plan, clsKey, seedUtf8);
            AddStorageControllerIdentifierPlan(plan, clsKey + L"\\Device Parameters", seedUtf8);
        }
    }
}

// HARDWARE\DeviceMap\Scsi holds per-LUN Identifier/SerialNumber copies that
// EAC scans directly (Scsi Port N\Scsi Bus N\Target Id N\Logical Unit Id N).
const wchar_t* const kDeviceMapScsiRoot = L"HARDWARE\\DeviceMap\\Scsi";

void AddScsiDeviceMapKeyPlan(Plan& plan, const std::wstring& key,
                             const std::string& seedUtf8, int depth) {
    if (depth > 8) return;
    for (const wchar_t* name : {L"Identifier", L"SerialNumber"}) {
        try {
            RegValue v = RegQueryValue(key, name);
            if (!v.exists || v.type != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(v.data));
            if (orig.empty()) continue;
            const std::string domain =
                (_wcsicmp(name, L"Identifier") == 0) ? "devicemap-scsi-identifier"
                                                     : "devicemap-scsi-serial";
            const std::string derived = DerivedStoragePattern(seedUtf8, domain, orig);
            if (derived != orig) AddRegPlan(plan, key, name, derived);
        } catch (const std::exception&) {
        }
    }
    if (depth >= 8) return;
    try {
        for (const std::wstring& sub : RegEnumSubkeys(key)) {
            AddScsiDeviceMapKeyPlan(plan, key + L"\\" + sub, seedUtf8, depth + 1);
        }
    } catch (const std::exception&) {
    }
}

void AddHardwareDeviceMapScsiPlan(Plan& plan, const std::string& seedUtf8) {
    try {
        if (!RegKeyExists(kDeviceMapScsiRoot)) return;
        AddScsiDeviceMapKeyPlan(plan, kDeviceMapScsiRoot, seedUtf8, 0);
    } catch (const std::exception&) {
    }
}

// Best-effort typed value rewrite: only existing values of the expected type
// are planned (missing/oddly typed driver cache values are skipped, never
// forced), and old bytes are journaled for exact restore.

void AddCpuIdentityPlan(Plan& plan, const std::string& seedUtf8) {
    auto planStringValue = [&](const std::wstring& key, const wchar_t* name,
                               const std::string& desired, bool createIfAbsent) {
        RegValue old = RegQueryValue(key, name);
        if (old.exists && old.type != REG_SZ) return;
        if (!old.exists && !createIfAbsent) return;
        if (old.exists && WideToUtf8(RegStringFromBytes(old.data)) == desired) return;
        AddRegPlan(plan, key, name, desired);
    };
    auto planDwordValue = [&](const std::wstring& key, const wchar_t* name, DWORD desired,
                              bool createIfAbsent) {
        RegValue old = RegQueryValue(key, name);
        if (old.exists && old.type != REG_DWORD) return;
        if (!old.exists && !createIfAbsent) return;
        if (old.exists && old.data.size() == 4) {
            DWORD cur = static_cast<DWORD>(old.data[0]) | (static_cast<DWORD>(old.data[1]) << 8) |
                        (static_cast<DWORD>(old.data[2]) << 16) | (static_cast<DWORD>(old.data[3]) << 24);
            if (cur == desired) return;
        }
        AddRegDwordPlan(plan, key, name, desired);
    };

    std::string cpuContext;
    for (const std::wstring& cpuSub : RegEnumSubkeys(kCentralProcessorKey)) {
        const std::wstring cpuKey = std::wstring(kCentralProcessorKey) + L"\\" + cpuSub;
        if (!RegKeyWritable(cpuKey)) continue;
        RegValue nameValue = RegQueryValue(cpuKey, L"ProcessorNameString");
        if (!nameValue.exists || nameValue.type != REG_SZ) continue;
        const std::string origName = WideToUtf8(RegStringFromBytes(nameValue.data));
        if (origName.empty()) continue;
        if (cpuContext.empty()) cpuContext = origName;
        const CpuProfile* prof = SelectCpuProfile(seedUtf8, origName, std::string());
        if (prof == nullptr) continue;

        const std::string newName = DerivedCpuName(seedUtf8, origName);
        if (newName != origName) AddRegPlan(plan, cpuKey, L"ProcessorNameString", newName);
        planStringValue(cpuKey, L"Identifier", DerivedCpuIdentifier(seedUtf8, origName), false);
        planStringValue(cpuKey, L"VendorIdentifier", DerivedCpuVendor(seedUtf8, origName), true);
        planStringValue(cpuKey, L"ProcessorId", DerivedCpuProcessorId(seedUtf8, origName), true);
        planDwordValue(cpuKey, L"FeatureSet", DerivedCpuFeatureSet(seedUtf8, origName), true);
        planDwordValue(cpuKey, L"~MHz", DerivedCpuClockMhz(seedUtf8, origName), true);
        for (const wchar_t* valueName : {L"Update Revision", L"Previous Update Revision"}) {
            RegValue ucode = RegQueryValue(cpuKey, valueName);
            if (!ucode.exists || ucode.type != REG_BINARY || ucode.data.empty() ||
                ucode.data.size() > 32) continue;
            Bytes newUcode = DerivedCpuUcode(seedUtf8, origName, valueName, ucode.data);
            if (newUcode != ucode.data) AddRegBinaryPlan(plan, cpuKey, valueName, newUcode);
        }
    }

    // PROCESSOR_* registry environment copies (visible to newly spawned
    // services/processes after reboot; already-running process environments
    // remain a documented residual until restart/re-login).
    RegValue envName = RegQueryValue(kSessionManagerEnvKey, L"PROCESSOR_IDENTIFIER");
    std::string envOrig;
    if (envName.exists && envName.type == REG_SZ) {
        envOrig = WideToUtf8(RegStringFromBytes(envName.data));
        const size_t comma = envOrig.find(", ");
        if (comma != std::string::npos) envOrig = envOrig.substr(0, comma);
    }
    if (!envOrig.empty() && RegKeyWritable(kSessionManagerEnvKey)) {
        const std::string ctx = cpuContext.empty() ? envOrig : cpuContext;
        const CpuProfile* prof = SelectCpuProfile(seedUtf8, ctx, std::string());
        if (prof != nullptr) {
            const std::string idText = DerivedCpuIdentifier(seedUtf8, ctx);
            const std::string vendor = DerivedCpuVendor(seedUtf8, ctx);
            planStringValue(kSessionManagerEnvKey, L"PROCESSOR_IDENTIFIER",
                            idText + ", " + vendor, false);
            planStringValue(kSessionManagerEnvKey, L"PROCESSOR_LEVEL",
                            std::to_string(prof->family), false);
            char rev[8];
            std::snprintf(rev, sizeof(rev), "%02x%02x", prof->model, prof->stepping);
            planStringValue(kSessionManagerEnvKey, L"PROCESSOR_REVISION", rev, false);
        }
    }
}

std::string FindCpuOrigName(const std::vector<JournalRec>& recs, const std::wstring& key) {
    for (const JournalRec& r : recs) {
        if (r.kind != RecKind::Reg) continue;
        if (_wcsicmp(r.a.c_str(), key.c_str()) != 0) continue;
        if (_wcsicmp(r.b.c_str(), L"ProcessorNameString") != 0) continue;
        if (r.c == L"ABSENT") continue;
        try {
            if (ParseUint64(r.c) != REG_SZ) continue;
        } catch (const std::exception&) { continue; }
        return WideToUtf8(RegStringFromBytes(r.data));
    }
    return std::string();
}

std::string FindAnyCpuOrigName(const std::vector<JournalRec>& recs) {
    const std::wstring cpuPrefix = std::wstring(kCentralProcessorKey) + L"\\";
    for (const JournalRec& r : recs) {
        if (r.kind != RecKind::Reg) continue;
        if (r.a.compare(0, cpuPrefix.size(), cpuPrefix) != 0) continue;
        if (_wcsicmp(r.b.c_str(), L"ProcessorNameString") != 0) continue;
        if (r.c == L"ABSENT") continue;
        try {
            if (ParseUint64(r.c) != REG_SZ) continue;
        } catch (const std::exception&) { continue; }
        const std::string name = WideToUtf8(RegStringFromBytes(r.data));
        if (!name.empty()) return name;
    }
    return std::string();
}

bool IsCpuEnvValueName(const std::wstring& name) {
    return _wcsicmp(name.c_str(), L"PROCESSOR_IDENTIFIER") == 0 ||
           _wcsicmp(name.c_str(), L"PROCESSOR_LEVEL") == 0 ||
           _wcsicmp(name.c_str(), L"PROCESSOR_REVISION") == 0;
}

bool AddRegTypedPlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                     DWORD expectedType, const Bytes& newData) {
    RegValue old = RegQueryValue(subkey, name);
    if (!old.exists || old.type != expectedType) return false;
    if (old.data == newData) return false;
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = std::move(old);
    change.type = expectedType;
    change.newData = newData;
    plan.regs.push_back(std::move(change));
    return true;
}

// Rewrite only the informational PCI identity copies of a display device
// (Enum HardwareID/CompatibleIDs and class MatchingDeviceId) to the selected
// catalog identity. Keeps the instance key path (PNPDeviceID), Driver/Service/
// ClassGUID/Parent values and REG_MULTI_SZ entry order/type untouched so
// PnP/driver binding still works.
GpuPciId ReadGpuOrigPciIdentity(const std::wstring& instKey, const std::wstring& devIdKey) {
    GpuPciId orig = ParseGpuPciIdentity(devIdKey);
    if (!orig.valid) {
        RegValue hw = RegQueryValue(instKey, L"HardwareID");
        if (hw.exists && hw.type == REG_MULTI_SZ) {
            try {
                for (const std::wstring& item : RegMultiStringFromBytes(hw.data)) {
                    orig = ParseGpuPciIdentity(item);
                    if (orig.valid) break;
                }
            } catch (const std::exception&) {
                orig = GpuPciId();
            }
        }
    }
    return orig;
}

bool BuildDerivedPciMulti(const RegValue& original, const GpuDisplaySelection& sel,
                          Bytes& outData) {
    if (!sel.valid || !sel.derived.valid || original.type != REG_MULTI_SZ) return false;
    std::vector<std::wstring> items;
    try {
        items = RegMultiStringFromBytes(original.data);
    } catch (const std::exception&) {
        return false;
    }
    bool changed = false;
    for (std::wstring& item : items) {
        std::wstring repl = RewritePciIdentityText(item, sel.orig, sel.derived);
        if (repl != item) {
            item = std::move(repl);
            changed = true;
        }
    }
    if (!changed) return false;
    outData = RegMultiStringBytes(items);
    return outData != original.data;
}

void AddGpuInstancePciPlan(Plan& plan, const std::wstring& instKey,
                           const GpuDisplaySelection& sel) {
    if (!sel.valid || !sel.derived.valid) return;
    for (const wchar_t* valueName : {L"HardwareID", L"CompatibleIDs"}) {
        RegValue v = RegQueryValue(instKey, valueName);
        if (!v.exists || v.type != REG_MULTI_SZ) continue;
        Bytes newData;
        if (!BuildDerivedPciMulti(v, sel, newData)) continue;
        RegChange change;
        change.subkey = instKey;
        change.name = valueName;
        change.old = std::move(v);
        change.type = REG_MULTI_SZ;
        change.newData = std::move(newData);
        plan.regs.push_back(std::move(change));
    }
}

bool AddRegStringLikePlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                          const std::wstring& newText);

// Plan class-key PCI MatchingDeviceId and display strings from the catalog
// selection matched by original PCI VEN/DEV (so every class key agrees with
// its Enum HardwareID/CompatibleIDs; multiple GPUs keep distinct entries).
void AddGpuClassPlan(Plan& plan, const std::wstring& clsKey, const std::string& seedUtf8,
                     const std::map<std::string, GpuDisplaySelection>& byVenDev,
                     const std::string& fallbackModel) {
    RegValue md = RegQueryValue(clsKey, L"MatchingDeviceId");
    GpuPciId orig;
    if (md.exists && md.type == REG_SZ) orig = ParseGpuPciIdentity(RegStringFromBytes(md.data));
    GpuDisplaySelection sel;
    if (orig.valid) {
        auto it = byVenDev.find(orig.ven + ":" + orig.dev);
        if (it != byVenDev.end() && it->second.entry != nullptr) {
            sel = it->second;
            sel.orig = orig;
            sel.derived = GpuPciIdFromCatalog(*sel.entry, orig);
            sel.valid = sel.derived.valid;
        } else {
            std::wstring descText, mfgText;
            RegValue dv = RegQueryValue(clsKey, L"DriverDesc");
            RegValue pv = RegQueryValue(clsKey, L"ProviderName");
            const std::string origDesc = DecodeRegText(dv, descText) ? WideToUtf8(descText) : std::string();
            const std::string origMfg = DecodeRegText(pv, mfgText) ? WideToUtf8(mfgText) : std::string();
            sel = SelectGpuDisplay(seedUtf8, orig, origMfg, origDesc);
        }
        if (sel.valid && md.exists && md.type == REG_SZ) {
            const std::wstring text = RegStringFromBytes(md.data);
            const std::wstring repl = RewritePciIdentityText(text, sel.orig, sel.derived);
            if (repl != text) AddRegTypedPlan(plan, clsKey, L"MatchingDeviceId", REG_SZ, RegStringBytes(repl));
        }
    }
    const std::string model = sel.valid ? sel.model : fallbackModel;
    if (!model.empty()) {
        for (const wchar_t* vn : {L"DriverDesc", L"HardwareInformation.AdapterString",
                                  L"HardwareInformation.ChipType", L"VideoProcessor"}) {
            RegValue v = RegQueryValue(clsKey, vn);
            std::wstring curText;
            if (!DecodeRegText(v, curText)) continue;
            const std::string cur = WideToUtf8(curText);
            if (!cur.empty() && cur != model)
                AddRegStringLikePlan(plan, clsKey, vn, Utf8ToWide(model));
        }
    }
    if (sel.valid && !sel.vendor.empty()) {
        RegValue v = RegQueryValue(clsKey, L"ProviderName");
        std::wstring curText;
        if (DecodeRegText(v, curText)) {
            const std::string cur = WideToUtf8(curText);
            if (!cur.empty() && cur != sel.vendor)
                AddRegStringLikePlan(plan, clsKey, L"ProviderName", Utf8ToWide(sel.vendor));
        }
    }
}

// Preserve REG_SZ/REG_EXPAND_SZ or binary UTF-16 (REG_BINARY) representation.
bool EncodeStringLikeBytes(const RegValue& original, const std::wstring& newText,
                           DWORD& outType, Bytes& outData) {
    if (original.type == REG_SZ || original.type == REG_EXPAND_SZ) {
        outType = original.type;
        outData = RegStringBytes(newText);
        return true;
    }
    if (original.type == REG_BINARY && BytesLookLikeUtf16String(original.data)) {
        outType = REG_BINARY;
        outData = WStringToBytes(newText);
        const bool hadNul = original.data.size() >= 2 && original.data[original.data.size() - 1] == 0 &&
                            original.data[original.data.size() - 2] == 0;
        if (hadNul) {
            outData.push_back(0);
            outData.push_back(0);
        }
        return true;
    }
    return false;
}

// Plans a string update for an existing value, preserving REG_SZ/REG_EXPAND_SZ
// or binary UTF-16 (REG_BINARY) representation. Missing/unsupported values are
// left alone (used for optional GPU display/VBIOS fields).
bool AddRegStringLikePlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                          const std::wstring& newText) {
    RegValue old = RegQueryValue(subkey, name);
    if (!old.exists) return false;
    DWORD newType = REG_NONE;
    Bytes newData;
    if (!EncodeStringLikeBytes(old, newText, newType, newData)) return false;
    if (newType == old.type && newData == old.data) return false;
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.type = newType;
    change.newData = std::move(newData);
    change.old = std::move(old);
    plan.regs.push_back(std::move(change));
    return true;
}

// Shared apply planning for GPU VBIOS strings/dates (same derivation as
// ScrubGpuRegistry/VBIOS scrub). Journals original type/bytes for exact restore.
bool AddRegGpuVbiosPlan(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                        const std::string& seedUtf8) {
    RegValue old = RegQueryValue(subkey, name);
    if (!old.exists) return false;
    DWORD wantType = REG_NONE;
    Bytes wantData;
    if (!BuildDerivedVbiosData(seedUtf8, name, old, wantType, wantData)) return false;
    if (old.type == wantType && old.data == wantData) return false;
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.type = wantType;
    change.newData = std::move(wantData);
    change.old = std::move(old);
    plan.regs.push_back(std::move(change));
    return true;
}

// GPU UUID cache layer: deterministic seed-derived spoofing of the
// reachable registry/cache copies of GPU UUIDs and vendor device identifiers:
// NVIDIA-style GPU-<uuid> strings (display Enum/class keys and device keys),
// display UUID/GUID values such as UserModeDriverGUID, and the NVIDIA Global
// ClientUUID/PersistenceIdentifier/ChipSetMatchID caches. The live UUID
// returned directly by the graphics kernel driver to vendor/API queries is
// not reachable from user-mode registry edits and stays a documented residual.
bool IsGpuUuidValueName(const std::wstring& name) {
    std::wstring norm;
    norm.reserve(name.size());
    for (wchar_t c : name) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        if (c == L' ' || c == L'_' || c == L'-' || c == L'.') continue;
        norm.push_back(c);
    }
    return norm == L"uuid" || norm == L"gpuuuid" || norm == L"gpuguid" ||
           norm == L"adapteruuid" || norm == L"adapterguid" || norm == L"deviceuuid" ||
           norm == L"deviceguid" || norm == L"usermodedriverguid" ||
           norm == L"clientuuid" || norm == L"persistenceidentifier" ||
           norm == L"chipsetmatchid" || norm == L"hardwareinformationgpuuid" ||
           norm == L"hardwareinformationadapteruuid" || norm == L"hardwareinformationdeviceuuid" ||
           norm == L"uniqueid" || norm == L"amdgpuuniqueid" ||
           norm == L"gpuuniqueid" || norm == L"adapteruniqueid";
}

bool IsGpuAmdUniqueIdValueName(const std::wstring& name) {
    std::wstring norm;
    norm.reserve(name.size());
    for (wchar_t c : name) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        if (c == L' ' || c == L'_' || c == L'-' || c == L'.') continue;
        norm.push_back(c);
    }
    return norm == L"uniqueid" || norm == L"amdgpuuniqueid" ||
           norm == L"gpuuniqueid" || norm == L"adapteruniqueid";
}

bool IsGpuUuidProtectedValueName(const std::wstring& name) {
    return _wcsicmp(name.c_str(), L"ContainerID") == 0 ||
           _wcsicmp(name.c_str(), L"ParentIdPrefix") == 0 ||
           _wcsicmp(name.c_str(), L"ClassGUID") == 0 ||
           _wcsicmp(name.c_str(), L"Driver") == 0 ||
           _wcsicmp(name.c_str(), L"Service") == 0 ||
           _wcsicmp(name.c_str(), L"NetCfgInstanceId") == 0;
}

bool IsHexAsciiChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool IsCanonicalUuidTextAt(const std::string& text, size_t pos) {
    if (pos + 36 > text.size()) return false;
    for (size_t i = 0; i < 36; ++i) {
        const char c = text[pos + i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else if (!IsHexAsciiChar(c)) {
            return false;
        }
    }
    return true;
}

bool IsCanonicalUuidText(const std::string& text) {
    return text.size() == 36 && IsCanonicalUuidTextAt(text, 0);
}

bool ParseCanonicalUuidBytes(const std::string& text, Uuid16& out) {
    if (!IsCanonicalUuidText(text)) return false;
    size_t byteIndex = 0;
    int hi = 0;
    int nibbles = 0;
    for (char c : text) {
        if (c == '-') continue;
        const int v = HexNibble(c);
        if (v < 0) return false;
        if ((nibbles & 1) == 0) {
            hi = v;
        } else {
            if (byteIndex >= out.size()) return false;
            out[byteIndex++] = static_cast<uint8_t>((hi << 4) | v);
        }
        ++nibbles;
    }
    return byteIndex == out.size();
}

std::string FormatCanonicalUuidText(const Uuid16& uuid, bool upper) {
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (size_t i = 0; i < uuid.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out.push_back('-');
        out.push_back(digits[uuid[i] >> 4]);
        out.push_back(digits[uuid[i] & 0x0F]);
    }
    return out;
}

bool UuidTextPrefersUpper(const std::string& text) {
    bool hasUpper = false, hasLower = false;
    for (char c : text) {
        if (c >= 'A' && c <= 'F') hasUpper = true;
        if (c >= 'a' && c <= 'f') hasLower = true;
    }
    return hasUpper && !hasLower;
}

bool AsciiEqualIgnoreCase(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

// Derive a deterministic RFC 4122 v4-shaped UUID from an existing canonical
// UUID text. Callers preserve the surrounding prefix/braces/case style.
std::string DeriveGpuUuidCanonical(const std::string& seed, const std::string& originalUuid,
                                   bool upper) {
    Uuid16 parsed{};
    if (!ParseCanonicalUuidBytes(originalUuid, parsed)) return originalUuid;
    std::string key = originalUuid;
    for (char& c : key) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    for (int attempt = 0; attempt < 32; ++attempt) {
        std::string input = "hwidlab/gpu-uuid/v1/" + seed + ":" + key;
        if (attempt > 0) input += ":" + std::to_string(attempt);
        const Hash32 h = Sha256(input);
        Uuid16 out{};
        for (size_t i = 0; i < out.size(); ++i) out[i] = h[i];
        out[6] = static_cast<uint8_t>((out[6] & 0x0F) | 0x40);
        out[8] = static_cast<uint8_t>((out[8] & 0x3F) | 0x80);
        const std::string formatted = FormatCanonicalUuidText(out, upper);
        if (!AsciiEqualIgnoreCase(formatted, originalUuid)) return formatted;
    }
    return FormatCanonicalUuidText(parsed, upper);
}

uint64_t DeriveNvidiaPdi(const std::string& seed, const std::string& originalUuid,
                         unsigned int attempt = 0) {
    std::string key = originalUuid;
    for (char& c : key) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    std::string input = "hwidlab/nvidia-pdi/v1/" + seed + ":" + key;
    if (attempt > 0) input += ":" + std::to_string(attempt);
    const Hash32 h = Sha256(input);
    uint64_t pdi = 0;
    for (int i = 0; i < 8; ++i) pdi |= static_cast<uint64_t>(h[i]) << (8 * i);
    return pdi;
}

// NVIDIA open-gpu-kernel-modules gpu_uuid.c algorithm: SHA1 over the fixed
// 38-byte message containing chipId (16-bit LE) and PDI (64-bit LE), first 16
// bytes with RFC4122 v5 + variant-1 bits, canonical lowercase 8-4-4-4-12.
std::string DeriveNvidiaGpuUuidCanonical(const std::string& seed, const std::string& originalUuid,
                                         unsigned int chipId, bool upper) {
    Uuid16 parsed{};
    if (!ParseCanonicalUuidBytes(originalUuid, parsed)) return originalUuid;
    unsigned int chip = chipId ? chipId : NvidiaDefaultChipId();
    for (unsigned int attempt = 0; attempt < 32; ++attempt) {
        const uint64_t pdi = DeriveNvidiaPdi(seed, originalUuid, attempt);
        static const uint8_t kHead[16] = {
            0xc8, 0x16, 0xc9, 0xa3, 0x52, 0x24, 0x56, 0xbf,
            0x9d, 0x9a, 0xac, 0x7e, 0xa7, 0x03, 0xfb, 0x5b};
        std::string msg(reinterpret_cast<const char*>(kHead), 16);
        msg += "NVIDIA GPU";
        msg.push_back(static_cast<char>(0x02));
        msg.push_back(static_cast<char>(chip & 0xFF));
        msg.push_back(static_cast<char>((chip >> 8) & 0xFF));
        msg.push_back(static_cast<char>(0x08));
        for (int i = 0; i < 8; ++i) {
            msg.push_back(static_cast<char>((pdi >> (8 * i)) & 0xFF));
        }
        const Hash20 h = Sha1(msg);
        Uuid16 out{};
        for (size_t i = 0; i < 16; ++i) out[i] = h[i];
        out[6] = static_cast<uint8_t>((out[6] & 0x0F) | 0x50);
        out[8] = static_cast<uint8_t>((out[8] & 0x3F) | 0x80);
        const std::string formatted = FormatCanonicalUuidText(out, upper);
        if (!AsciiEqualIgnoreCase(formatted, originalUuid)) return formatted;
    }
    return FormatCanonicalUuidText(parsed, upper);
}

// Rewrite every NVIDIA-style GPU-<canonical UUID> token inside text while
// preserving prefix case, surrounding text and UUID hex case style.
std::string RewriteGpuUuidTokens(const std::string& seed, const std::string& text,
                                 const GpuUuidContext& ctx, bool& changed) {
    changed = false;
    std::string out;
    out.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        const bool prefixOk =
            i + 40 <= text.size() &&
            (text[i] == 'G' || text[i] == 'g') &&
            (text[i + 1] == 'P' || text[i + 1] == 'p') &&
            (text[i + 2] == 'U' || text[i + 2] == 'u') &&
            text[i + 3] == '-' && IsCanonicalUuidTextAt(text, i + 4);
        const bool boundaryOk =
            prefixOk && (i == 0 || !IsAsciiAlnumCh(text[i - 1])) &&
            (i + 40 == text.size() || !IsAsciiAlnumCh(text[i + 40]));
        if (boundaryOk) {
            const std::string inner = text.substr(i + 4, 36);
            const bool upper = UuidTextPrefersUpper(inner);
            const std::string repl = DeriveNvidiaGpuUuidCanonical(
                seed, inner, ctx.nvidiaChipId ? ctx.nvidiaChipId : NvidiaDefaultChipId(), upper);
            if (repl != inner) changed = true;
            out.append(text, i, 4);
            out += repl;
            i += 40;
            continue;
        }
        out.push_back(text[i]);
        ++i;
    }
    return changed ? out : text;
}

// Derive one GPU UUID/cache text value. Explicit GPU-<uuid> tokens rewrite
// regardless of the value name (so vendor caches with arbitrary names are
// covered). Known UUID/GUID cache value names also derive canonical UUIDs
// (preserving braces/case) and numeric vendor identifiers format-preservingly.
// Placeholders/empty/unsupported text stays unchanged.
bool IsSixteenHexText(const std::string& text) {
    if (text.size() != 16) return false;
    for (char c : text) {
        if (!IsHexAsciiChar(c)) return false;
    }
    return true;
}

std::string DeriveGpuIdentifierText(const std::string& seed, const std::wstring& valueName,
                                    const std::string& original,
                                    const GpuUuidContext& ctx = GpuUuidContext()) {
    if (original.empty()) return original;
    if (IsGpuAmdUniqueIdValueName(valueName) && (ctx.isAmd || IsSixteenHexText(original))) {
        if (!IsSixteenHexText(original)) return original;  // AMD unique_id is 16 hex only
        const std::string repl = DeriveGpuFormatPreserving(seed, "gpu-amd-unique-id", original);
        return repl == original ? original : repl;
    }
    bool changed = false;
    const std::string tokenRewritten = RewriteGpuUuidTokens(seed, original, ctx, changed);
    if (changed) return tokenRewritten;
    if (!IsGpuUuidValueName(valueName)) return original;
    std::wstring lowerName;
    lowerName.reserve(valueName.size());
    for (wchar_t c : valueName) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
        lowerName.push_back(c);
    }
    const bool nvidiaCacheName = lowerName == L"clientuuid" || lowerName == L"persistenceidentifier";
    if (IsCanonicalUuidText(original)) {
        const bool upper = UuidTextPrefersUpper(original);
        if (ctx.isNvidia || nvidiaCacheName) {
            return DeriveNvidiaGpuUuidCanonical(
                seed, original, ctx.nvidiaChipId ? ctx.nvidiaChipId : NvidiaDefaultChipId(), upper);
        }
        return DeriveGpuUuidCanonical(seed, original, upper);
    }
    if (original.size() == 38 && original.front() == '{' && original.back() == '}' &&
        IsCanonicalUuidText(original.substr(1, 36))) {
        const std::string inner = original.substr(1, 36);
        const bool upper = UuidTextPrefersUpper(inner);
        if (ctx.isNvidia || nvidiaCacheName) {
            return "{" + DeriveNvidiaGpuUuidCanonical(
                             seed, inner, ctx.nvidiaChipId ? ctx.nvidiaChipId : NvidiaDefaultChipId(), upper) + "}";
        }
        return "{" + DeriveGpuUuidCanonical(seed, inner, upper) + "}";
    }
    const std::string repl = DeriveGpuFormatPreserving(seed, "gpu-uuid", original);
    return repl == original ? original : repl;
}

bool BuildDerivedGpuUuidData(const std::string& seedUtf8, const std::wstring& name,
                             const RegValue& original,
                             const GpuUuidContext& ctx,
                             DWORD& outType, Bytes& outData) {
    if (!original.exists) return false;
    if (original.type == REG_MULTI_SZ) {
        const std::vector<std::wstring> items = ParseMultiSzBytes(original.data);
        if (items.empty()) return false;
        std::vector<std::wstring> derived;
        derived.reserve(items.size());
        bool changed = false;
        for (const std::wstring& item : items) {
            const std::string orig = WideToUtf8(item);
            const std::string repl = DeriveGpuIdentifierText(seedUtf8, name, orig, ctx);
            if (repl != orig) changed = true;
            derived.push_back(Utf8ToWide(repl));
        }
        if (!changed) return false;
        outType = REG_MULTI_SZ;
        outData = MultiSzToBytes(derived);
        return outData != original.data;
    }
    if (original.type == REG_SZ || original.type == REG_EXPAND_SZ || original.type == REG_BINARY) {
        std::wstring text;
        if (!DecodeRegText(original, text) || text.empty()) return false;
        const std::string orig = WideToUtf8(text);
        const std::string repl = DeriveGpuIdentifierText(seedUtf8, name, orig, ctx);
        if (repl == orig) return false;
        if (!EncodeStringLikeBytes(original, Utf8ToWide(repl), outType, outData)) return false;
        return outData != original.data;
    }
    return false;
}

bool AddGpuUuidValuesInKey(Plan& plan, const std::wstring& subkey, const std::string& seedUtf8,
                           const GpuUuidContext& ctx = GpuUuidContext()) {
    if (!RegKeyWritable(subkey)) return false;
    std::vector<RegEnumEntry> entries;
    try {
        entries = RegEnumValues(subkey);
    } catch (const std::exception&) {
        return false;
    }
    bool planned = false;
    for (const RegEnumEntry& e : entries) {
        if (IsGpuUuidProtectedValueName(e.name)) continue;
        if (e.type != REG_SZ && e.type != REG_EXPAND_SZ && e.type != REG_MULTI_SZ &&
            e.type != REG_BINARY) {
            continue;
        }
        RegValue old;
        old.exists = true;
        old.type = e.type;
        old.data = e.data;
        DWORD wantType = REG_NONE;
        Bytes wantData;
        if (!BuildDerivedGpuUuidData(seedUtf8, e.name, old, ctx, wantType, wantData)) continue;
        if (wantType == e.type && wantData == e.data) continue;
        bool duplicate = false;
        for (const RegChange& existing : plan.regs) {
            if (_wcsicmp(existing.subkey.c_str(), subkey.c_str()) == 0 &&
                _wcsicmp(existing.name.c_str(), e.name.c_str()) == 0) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        RegChange change;
        change.subkey = subkey;
        change.name = e.name;
        change.old = old;
        change.type = wantType;
        change.newData = std::move(wantData);
        plan.regs.push_back(std::move(change));
        planned = true;
    }
    return planned;
}

// Board serial and driver version/date copies on GPU keys: journaled exact
// originals and replayed idempotently from the same journal after boot.
bool AddGpuMetadataValuesInKey(Plan& plan, const std::wstring& subkey, const std::string& seedUtf8) {
    if (!RegKeyWritable(subkey)) return false;
    std::vector<RegEnumEntry> entries;
    try {
        entries = RegEnumValues(subkey);
    } catch (const std::exception&) {
        return false;
    }
    bool planned = false;
    for (const RegEnumEntry& e : entries) {
        if (!IsGpuMetadataValueName(e.name)) continue;
        if (e.type != REG_SZ && e.type != REG_EXPAND_SZ && e.type != REG_MULTI_SZ &&
            e.type != REG_BINARY) {
            continue;
        }
        RegValue old;
        old.exists = true;
        old.type = e.type;
        old.data = e.data;
        DWORD wantType = REG_NONE;
        Bytes wantData;
        if (!BuildDerivedGpuMetadataData(seedUtf8, e.name, old, wantType, wantData)) continue;
        if (wantType == e.type && wantData == e.data) continue;
        bool duplicate = false;
        for (const RegChange& existing : plan.regs) {
            if (_wcsicmp(existing.subkey.c_str(), subkey.c_str()) == 0 &&
                _wcsicmp(existing.name.c_str(), e.name.c_str()) == 0) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        RegChange change;
        change.subkey = subkey;
        change.name = e.name;
        change.old = old;
        change.type = wantType;
        change.newData = std::move(wantData);
        plan.regs.push_back(std::move(change));
        planned = true;
    }
    return planned;
}

const wchar_t* const kGpuPnpPropertiesSuffix =
    L"\\Properties\\{a8b865dd-2e3d-4094-ad97-e593a70c75d6}\\";

std::wstring GpuPnpInstanceKey(const std::wstring& propPath) {
    const std::wstring suffix = kGpuPnpPropertiesSuffix;
    const size_t pos = propPath.rfind(suffix);
    if (pos == std::wstring::npos) return std::wstring();
    return propPath.substr(0, pos);
}

// WMI Win32_VideoController DriverVersion/DriverDate come from the PnP device
// property store (REG_NONE blobs under Enum\PCI\...\Properties\{a8b865dd-...}):
// 0003 = UTF-16 DriverVersion, 0002 = 8-byte FILETIME DriverDate. Derive those
// blobs too so WMI agrees with the registry class copies without relying on
// the runtime kernel filter.
bool GpuPnpPropertyKind(const std::wstring& subkey, int* kind) {
    if (kind == nullptr) return false;
    const std::wstring suffix = kGpuPnpPropertiesSuffix;
    const size_t pos = subkey.rfind(suffix);
    if (pos == std::wstring::npos) return false;
    const std::wstring tail = subkey.substr(pos + suffix.size());
    if (_wcsicmp(tail.c_str(), L"0003") == 0) { *kind = 3; return true; }
    if (_wcsicmp(tail.c_str(), L"0002") == 0) { *kind = 2; return true; }
    return false;
}

void AddGpuPnpMetadataValues(Plan& plan, const std::wstring& instKey,
                             const std::string& seedUtf8) {
    for (const wchar_t* leaf : {L"0003", L"0002"}) {
        const std::wstring path = instKey + kGpuPnpPropertiesSuffix + leaf;
        if (!RegKeyExists(path) || !RegKeyWritable(path)) continue;
        RegValue old = RegQueryDefaultValue(path);
        if (!old.exists) continue;
        Bytes want;
        if (_wcsicmp(leaf, L"0003") == 0) {
            const std::wstring orig = RegStringFromBytes(old.data);
            if (orig.empty()) continue;
            const std::string repl = DeriveGpuDriverVersion(seedUtf8, WideToUtf8(orig));
            if (repl.empty() || repl == WideToUtf8(orig)) continue;
            want = RegStringBytes(Utf8ToWide(repl));
        } else {
            uint64_t next = 0;
            bool haveNext = false;
            const std::wstring clsKey = GpuClassKeyForInstance(instKey);
            if (!clsKey.empty()) {
                try {
                    RegValue cd = RegQueryValue(clsKey, kGpuDriverDateValueName);
                    if (cd.exists && cd.type == REG_SZ) {
                        const std::string origDate = WideToUtf8(RegStringFromBytes(cd.data));
                        if (!origDate.empty()) {
                            const std::string derivedDate = DeriveGpuDriverDate(seedUtf8, origDate);
                            haveNext = GpuDateTextToUtcMidnightFileTime(derivedDate, next);
                        }
                    }
                } catch (const std::exception&) {
                    haveNext = false;
                }
            }
            if (!haveNext && old.data.size() == 8) {
                uint64_t orig = 0;
                for (int i = 0; i < 8; ++i) orig |= static_cast<uint64_t>(old.data[static_cast<size_t>(i)]) << (8 * i);
                haveNext = DeriveGpuDriverDateFileTime(seedUtf8, orig, next);
            }
            if (!haveNext) continue;
            want.assign(8, 0);
            for (int i = 0; i < 8; ++i) want[static_cast<size_t>(i)] = static_cast<uint8_t>((next >> (8 * i)) & 0xFF);
        }
        if (want == old.data) continue;
        bool duplicate = false;
        for (const RegChange& existing : plan.regs) {
            if (_wcsicmp(existing.subkey.c_str(), path.c_str()) == 0 && existing.name.empty()) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) continue;
        RegChange change;
        change.subkey = path;
        change.name = L"";
        change.old = old;
        change.type = old.type;
        change.newData = std::move(want);
        plan.regs.push_back(std::move(change));
    }
}

bool WideStartsWithFold(const std::wstring& text, const std::wstring& prefix) {
    return text.size() >= prefix.size() &&
           _wcsnicmp(text.c_str(), prefix.c_str(), prefix.size()) == 0;
}

bool IsGpuUuidScrubKey(const std::wstring& key) {
    const std::wstring classPrefix =
        std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + kDisplayClassGuid + L"\\";
    if (WideStartsWithFold(key, classPrefix)) {
        const std::wstring rest = key.substr(classPrefix.size());
        return !rest.empty() && rest.find(L'\\') == std::wstring::npos;
    }
    const std::wstring enumPrefix = kEnumPciKey + L"\\";
    if (WideStartsWithFold(key, enumPrefix)) return true;
    const std::wstring videoPrefix = L"SYSTEM\\CurrentControlSet\\Control\\Video\\";
    if (WideStartsWithFold(key, videoPrefix)) {
        const std::wstring rest = key.substr(videoPrefix.size());
        const size_t slash = rest.find(L'\\');
        if (slash == std::wstring::npos) return false;
        const std::wstring sub = rest.substr(slash + 1);
        return !sub.empty() && sub[0] >= L'0' && sub[0] <= L'9' &&
               sub.find(L'\\') == std::wstring::npos;
    }
    static const wchar_t* const kNvidiaKeys[] = {
        L"SOFTWARE\\NVIDIA Corporation\\Global",
        L"SOFTWARE\\NVIDIA Corporation\\Global\\CoProcManager",
        L"SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global",
        L"SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global\\CoProcManager",
    };
    for (const wchar_t* nvKey : kNvidiaKeys) {
        if (_wcsicmp(key.c_str(), nvKey) == 0) return true;
    }
    return false;
}

bool RegKeyHasDisplayClassGuid(const std::wstring& key) {
    std::wstring probe = key;
    auto classGuidOf = [&](const std::wstring& k, RegValue& cls) {
        try {
            cls = RegQueryValue(k, L"ClassGUID");
        } catch (const std::exception&) {
            cls = RegValue();
        }
    };
    RegValue cls;
    classGuidOf(probe, cls);
    const std::wstring suffix = L"\\Device Parameters";
    if ((!cls.exists || cls.type != REG_SZ) && key.size() > suffix.size() &&
        _wcsicmp(key.c_str() + key.size() - suffix.size(), suffix.c_str()) == 0) {
        probe = key.substr(0, key.size() - suffix.size());
        classGuidOf(probe, cls);
    }
    return cls.exists && cls.type == REG_SZ &&
           _wcsicmp(RegStringFromBytes(cls.data).c_str(), kDisplayClassGuid.c_str()) == 0;
}

bool DecodeJournalRegText(const JournalRec& rec, RegValue& out, std::wstring& text) {
    uint64_t typeValue = 0;
    try {
        typeValue = ParseUint64(rec.c);
    } catch (const std::exception&) {
        return false;
    }
    if (typeValue > 0xFFFFFFFFULL) return false;
    out.exists = true;
    out.type = static_cast<DWORD>(typeValue);
    out.data = rec.data;
    return DecodeRegText(out, text);
}

bool FindGpuJournalOriginal(const std::vector<JournalRec>& recs, const std::wstring& key,
                            const std::wstring& name, RegValue& out) {
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        if (_wcsicmp(rec.a.c_str(), key.c_str()) != 0) continue;
        if (_wcsicmp(rec.b.c_str(), name.c_str()) != 0) continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        out.exists = true;
        out.type = static_cast<DWORD>(typeValue);
        out.data = rec.data;
        return true;
    }
    return false;
}

bool ParseGpuPciFromRegValue(const RegValue& v, GpuPciId& out) {
    if (!v.exists) return false;
    if (v.type == REG_SZ || v.type == REG_EXPAND_SZ) {
        out = ParseGpuPciIdentity(RegStringFromBytes(v.data));
        return out.valid;
    }
    if (v.type == REG_MULTI_SZ) {
        try {
            for (const std::wstring& item : RegMultiStringFromBytes(v.data)) {
                out = ParseGpuPciIdentity(item);
                if (out.valid) return true;
            }
        } catch (const std::exception&) {
            return false;
        }
    }
    return false;
}

std::string JournalOrCurrentGpuText(const std::vector<JournalRec>& recs,
                                    const std::wstring& key, const wchar_t* name) {
    RegValue v;
    std::wstring text;
    if (FindGpuJournalOriginal(recs, key, name, v) && DecodeRegText(v, text)) {
        return WideToUtf8(text);
    }
    try {
        RegValue cur = RegQueryValue(key, name);
        if (DecodeRegText(cur, text)) return WideToUtf8(text);
    } catch (const std::exception&) {
    }
    return std::string();
}

GpuPciId JournalOrCurrentGpuPci(const std::vector<JournalRec>& recs,
                                const std::wstring& key, const wchar_t* name,
                                const std::wstring& fallbackKey) {
    RegValue v;
    if (FindGpuJournalOriginal(recs, key, name, v)) {
        GpuPciId id;
        if (ParseGpuPciFromRegValue(v, id)) return id;
    }
    // Fallback: original hardware ID stored on the Enum instance.
    if (!fallbackKey.empty() && FindGpuJournalOriginal(recs, fallbackKey, L"HardwareID", v)) {
        GpuPciId id;
        if (ParseGpuPciFromRegValue(v, id)) return id;
    }
    try {
        RegValue cur = RegQueryValue(key, name);
        GpuPciId id;
        if (ParseGpuPciFromRegValue(cur, id)) return id;
    } catch (const std::exception&) {
    }
    return GpuPciId();
}

GpuUuidContext ResolveGpuUuidContextForKey(const std::string& seed,
                                           const std::vector<JournalRec>& recs,
                                           const std::wstring& rawKey,
                                           const GpuUuidContext& canonical) {
    std::wstring key = rawKey;
    const std::wstring suffix = L"\\Device Parameters";
    if (key.size() > suffix.size() &&
        _wcsicmp(key.c_str() + key.size() - suffix.size(), suffix.c_str()) == 0) {
        key = key.substr(0, key.size() - suffix.size());
    }
    const std::wstring enumPrefix = kEnumPciKey + L"\\";
    if (WideStartsWithFold(key, enumPrefix)) {
        const std::wstring rest = key.substr(enumPrefix.size());
        const size_t slash = rest.find(L'\\');
        const std::wstring devName = (slash == std::wstring::npos) ? rest : rest.substr(0, slash);
        GpuPciId orig = ParseGpuPciIdentity(std::wstring(devName.begin(), devName.end()));
        if (!orig.valid) orig = JournalOrCurrentGpuPci(recs, key, L"HardwareID", key);
        if (orig.valid) {
            const std::string desc = JournalOrCurrentGpuText(recs, key, L"DeviceDesc");
            const std::string mfg = JournalOrCurrentGpuText(recs, key, L"Mfg");
            const GpuDisplaySelection sel = SelectGpuDisplay(seed, orig, mfg, desc);
            if (sel.valid) return GpuContextFromSelection(sel);
        }
        return canonical;
    }
    const std::wstring classPrefix =
        std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + kDisplayClassGuid + L"\\";
    if (WideStartsWithFold(key, classPrefix)) {
        GpuPciId orig = JournalOrCurrentGpuPci(recs, key, L"MatchingDeviceId", L"");
        if (orig.valid) {
            const std::string desc = JournalOrCurrentGpuText(recs, key, L"DriverDesc");
            const std::string mfg = JournalOrCurrentGpuText(recs, key, L"ProviderName");
            const GpuDisplaySelection sel = SelectGpuDisplay(seed, orig, mfg, desc);
            if (sel.valid) return GpuContextFromSelection(sel);
        }
    }
    return canonical;
}

GpuUuidContext ResolveCanonicalGpuContext(const std::string& seed,
                                          const std::vector<JournalRec>& recs) {
    GpuUuidContext first;
    bool haveFirst = false;
    const std::wstring enumPrefix = kEnumPciKey + L"\\";
    std::map<std::wstring, bool> seen;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        if (!WideStartsWithFold(rec.a, enumPrefix)) continue;
        std::wstring key = rec.a;
        const std::wstring suffix = L"\\Device Parameters";
        if (key.size() > suffix.size() &&
            _wcsicmp(key.c_str() + key.size() - suffix.size(), suffix.c_str()) == 0) {
            key = key.substr(0, key.size() - suffix.size());
        }
        if (seen.count(key)) continue;
        seen[key] = true;
        const GpuUuidContext ctx = ResolveGpuUuidContextForKey(seed, recs, key, GpuUuidContext());
        if (ctx.nvidiaChipId != 0) {
            if (ctx.isNvidia) return ctx;
            if (!haveFirst) {
                first = ctx;
                haveFirst = true;
            }
        }
    }
    return haveFirst ? first : GpuUuidContext();
}

// Boot scrub for GPU UUID cache values: replay the same derivation from the
// journaled originals so PnP/driver re-enumeration after boot cannot leak an
// original UUID copy. Only journaled target keys are touched; current values
// are rewritten only when they differ. Never creates/deletes values or keys.
int ScrubGpuUuidRegistry(const std::string& seedUtf8, const std::vector<JournalRec>& recs) {
    int updated = 0;
    const std::wstring enumPrefix = kEnumPciKey + L"\\";
    const GpuUuidContext canonicalCtx = ResolveCanonicalGpuContext(seedUtf8, recs);
    std::map<std::wstring, GpuUuidContext> ctxCache;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        if (!IsGpuUuidScrubKey(rec.a)) continue;
        if (WideStartsWithFold(rec.a, enumPrefix) && !RegKeyHasDisplayClassGuid(rec.a)) continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        RegValue orig;
        orig.exists = true;
        orig.type = static_cast<DWORD>(typeValue);
        orig.data = rec.data;
        DWORD wantType = REG_NONE;
        Bytes wantData;
        std::wstring cacheKey = rec.a;
        for (wchar_t& ch : cacheKey) {
            if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
        }
        auto ctxIt = ctxCache.find(cacheKey);
        if (ctxIt == ctxCache.end()) {
            GpuUuidContext c = ResolveGpuUuidContextForKey(seedUtf8, recs, rec.a, canonicalCtx);
            ctxIt = ctxCache.emplace(cacheKey, c).first;
        }
        const GpuUuidContext& recCtx = ctxIt->second;
        try {
            if (!BuildDerivedGpuUuidData(seedUtf8, rec.b, orig, recCtx, wantType, wantData)) continue;
            RegValue current = RegQueryValue(rec.a, rec.b);
            if (!current.exists) continue;
            if (current.type == wantType && current.data == wantData) continue;
            RegSetValueData(rec.a, rec.b, wantType, wantData);
            ++updated;
        } catch (const std::exception&) {
            // Volatile/optional GPU caches: leave untouched if not writable.
        }
    }
    return updated;
}

// Idempotent boot scrub for GPU board serial and driver version/date registry
// copies: replay the same format-preserving derivation from journaled
// originals. Only existing writable values are rewritten; absolute missing or
// protected values stay untouched.
int ScrubGpuMetadataRegistry(const std::string& seedUtf8, const std::vector<JournalRec>& recs) {
    int updated = 0;
    const std::wstring enumPrefix = kEnumPciKey + L"\\";
    std::map<std::wstring, std::string> classDerivedDate;
    for (const JournalRec& jr : recs) {
        if (jr.kind != RecKind::Reg || jr.c == L"ABSENT") continue;
        if (LowerAscii(jr.b) != L"driverdate") continue;
        uint64_t jt = 0;
        try { jt = ParseUint64(jr.c); } catch (const std::exception&) { continue; }
        if (jt != REG_SZ) continue;
        const std::string origDate = WideToUtf8(RegStringFromBytes(jr.data));
        if (origDate.empty()) continue;
        classDerivedDate[LowerAscii(jr.a)] = DeriveGpuDriverDate(seedUtf8, origDate);
    }
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        int pnpKind = 0;
        const bool pnpProp = rec.b.empty() && GpuPnpPropertyKind(rec.a, &pnpKind);
        if (pnpProp) {
            if (!WideStartsWithFold(rec.a, enumPrefix)) continue;
        } else {
            if (!IsGpuUuidScrubKey(rec.a)) continue;
            if (!IsGpuMetadataValueName(rec.b)) continue;
            if (WideStartsWithFold(rec.a, enumPrefix) && !RegKeyHasDisplayClassGuid(rec.a)) continue;
        }
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        RegValue orig;
        orig.exists = true;
        orig.type = static_cast<DWORD>(typeValue);
        orig.data = rec.data;
        DWORD wantType = REG_NONE;
        Bytes wantData;
        try {
            if (pnpProp) {
                wantType = orig.type;
                if (pnpKind == 3) {
                    const std::wstring oldText = RegStringFromBytes(rec.data);
                    if (oldText.empty()) continue;
                    const std::string repl = DeriveGpuDriverVersion(seedUtf8, WideToUtf8(oldText));
                    if (repl.empty() || repl == WideToUtf8(oldText)) continue;
                    wantData = RegStringBytes(Utf8ToWide(repl));
                } else {
                    uint64_t next = 0;
                    bool haveNext = false;
                    const std::wstring instKey = GpuPnpInstanceKey(rec.a);
                    if (!instKey.empty()) {
                        const std::wstring clsKey = GpuClassKeyForInstance(instKey);
                        if (!clsKey.empty()) {
                            auto it = classDerivedDate.find(LowerAscii(clsKey));
                            if (it != classDerivedDate.end()) {
                                haveNext = GpuDateTextToUtcMidnightFileTime(it->second, next);
                            }
                        }
                    }
                    if (!haveNext && rec.data.size() == 8) {
                        uint64_t origFt = 0;
                        for (int i = 0; i < 8; ++i) origFt |= static_cast<uint64_t>(rec.data[static_cast<size_t>(i)]) << (8 * i);
                        haveNext = DeriveGpuDriverDateFileTime(seedUtf8, origFt, next);
                    }
                    if (!haveNext) continue;
                    wantData.assign(8, 0);
                    for (int i = 0; i < 8; ++i) wantData[static_cast<size_t>(i)] = static_cast<uint8_t>((next >> (8 * i)) & 0xFF);
                }
            } else if (!BuildDerivedGpuMetadataData(seedUtf8, rec.b, orig, wantType, wantData)) {
                continue;
            }
            RegValue current = pnpProp ? RegQueryDefaultValue(rec.a) : RegQueryValue(rec.a, rec.b);
            if (!current.exists) continue;
            if (current.type == wantType && current.data == wantData) continue;
            if (!RegKeyWritable(rec.a)) continue;
            RegSetValueData(rec.a, rec.b, wantType, wantData);
            ++updated;
        } catch (const std::exception&) {
            // Volatile/optional GPU values: leave untouched if not writable.
        }
    }
    return updated;
}

bool GpuLiveMapKeyRelevant(const std::wstring& key) {
    const std::wstring classPrefix =
        std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + kDisplayClassGuid + L"\\";
    if (WideStartsWithFold(key, classPrefix)) return true;
    if (WideStartsWithFold(key, kEnumPciKey + L"\\")) return true;
    if (WideStartsWithFold(key, L"SYSTEM\\CurrentControlSet\\Control\\Video\\")) return true;
    static const wchar_t* const kNv[] = {
        L"SOFTWARE\\NVIDIA Corporation\\Global",
        L"SOFTWARE\\NVIDIA Corporation\\Global\\CoProcManager",
        L"SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global",
        L"SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global\\CoProcManager",
    };
    for (const wchar_t* nk : kNv) {
        if (_wcsicmp(key.c_str(), nk) == 0) return true;
    }
    return WideStartsWithFold(key, L"HARDWARE\\DESCRIPTION\\System");
}

bool ParseCanonicalUuidSubstring(const std::string& text, Uuid16& out) {
    for (size_t i = 0; i + 36 <= text.size(); ++i) {
        if (IsCanonicalUuidTextAt(text, i)) {
            return ParseCanonicalUuidBytes(text.substr(i, 36), out);
        }
    }
    return false;
}

void AddGpuLivePair(std::vector<GpuLiveMapPair>& out, uint32_t kind,
                    const std::string& orig, const std::string& derived) {
    if (orig.empty() || derived.empty() || orig == derived) return;
    if (orig.size() > kGpuLiveMapMaxString || derived.size() > kGpuLiveMapMaxString) return;
    for (const GpuLiveMapPair& p : out) {
        if (p.kind == kind && p.orig == orig && p.derived == derived) return;
    }
    if (out.size() >= kGpuLiveMapMaxPairs) return;
    GpuLiveMapPair p;
    p.kind = kind;
    p.orig = orig;
    p.derived = derived;
    out.push_back(std::move(p));
}

void AddGpuLivePairWithUuid(std::vector<GpuLiveMapPair>& out, const std::string& orig,
                            const std::string& derived) {
    const bool pci = orig.find("VEN_") != std::string::npos &&
                     orig.find("DEV_") != std::string::npos &&
                     derived.find("VEN_") != std::string::npos &&
                     derived.find("DEV_") != std::string::npos;
    AddGpuLivePair(out, pci ? 3u : 1u, orig, derived);
    Uuid16 ou{}, du{};
    if (ParseCanonicalUuidSubstring(orig, ou) && ParseCanonicalUuidSubstring(derived, du)) {
        std::string ob(ou.begin(), ou.end());
        std::string db(du.begin(), du.end());
        AddGpuLivePair(out, 2u, ob, db);
    }
}

void CollectGpuLiveMapPairs(Plan& plan) {
    for (const RegChange& change : plan.regs) {
        if (!change.old.exists || change.remove) continue;
        if (!GpuLiveMapKeyRelevant(change.subkey)) continue;
        if (IsGpuUuidProtectedValueName(change.name)) continue;
        const wchar_t* name = change.name.c_str();
        if (!IsGpuUuidValueName(change.name) && !IsGpuMetadataValueName(change.name) &&
            !IsGpuBoardSerialValueName(change.name)) {
            // Display strings / PCI IDs / VBIOS names are also live-visible.
            const bool known = _wcsicmp(name, L"HardwareID") == 0 ||
                               _wcsicmp(name, L"CompatibleIDs") == 0 ||
                               _wcsicmp(name, L"MatchingDeviceId") == 0 ||
                               _wcsicmp(name, L"DeviceDesc") == 0 ||
                               _wcsicmp(name, L"Mfg") == 0 ||
                               _wcsicmp(name, L"FriendlyName") == 0 ||
                               _wcsicmp(name, L"DriverDesc") == 0 ||
                               _wcsicmp(name, L"ProviderName") == 0 ||
                               _wcsicmp(name, L"VideoProcessor") == 0 ||
                               _wcsicmp(name, L"HardwareInformation.AdapterString") == 0 ||
                               _wcsicmp(name, L"HardwareInformation.ChipType") == 0 ||
                               _wcsicmp(name, L"HardwareInformation.BiosString") == 0 ||
                               _wcsicmp(name, L"VideoBiosVersion") == 0 ||
                               _wcsicmp(name, L"VideoBiosDate") == 0;
            if (!known) continue;
        }
        auto addTexts = [&](const std::vector<std::wstring>& olds,
                            const std::vector<std::wstring>& news) {
            const size_t n = (std::min)(olds.size(), news.size());
            for (size_t i = 0; i < n; ++i) {
                AddGpuLivePairWithUuid(plan.gpuLivePairs, WideToUtf8(olds[i]), WideToUtf8(news[i]));
            }
        };
        auto decodeItems = [](DWORD type, const Bytes& data, std::vector<std::wstring>& out) {
            out.clear();
            if (type == REG_MULTI_SZ) {
                out = ParseMultiSzBytes(data);
                return;
            }
            RegValue tmp;
            tmp.exists = true;
            tmp.type = type;
            tmp.data = data;
            std::wstring text;
            if (DecodeRegText(tmp, text) && !text.empty()) out.push_back(text);
        };
        std::vector<std::wstring> olds, news;
        decodeItems(change.old.type, change.old.data, olds);
        decodeItems(change.type, change.newData, news);
        if (!olds.empty() && !news.empty()) addTexts(olds, news);
    }
}

bool IsGpuLiveMaskedValueName(const std::wstring& name) {
    if (IsGpuUuidValueName(name) || IsGpuMetadataValueName(name) ||
        IsGpuBoardSerialValueName(name)) return true;
    static const wchar_t* const kNames[] = {
        L"HardwareID", L"CompatibleIDs", L"MatchingDeviceId", L"DeviceDesc",
        L"Mfg", L"FriendlyName", L"DriverDesc", L"ProviderName", L"VideoProcessor",
        L"HardwareInformation.AdapterString", L"HardwareInformation.ChipType",
        L"HardwareInformation.BiosString", L"VideoBiosVersion", L"VideoBiosDate"};
    for (const wchar_t* n : kNames) {
        if (_wcsicmp(name.c_str(), n) == 0) return true;
    }
    return false;
}

uint32_t GpuLiveMapFnv1a(const uint8_t* data, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 16777619u;
    }
    return h;
}

void GpuLiveMapXor(Bytes& data, const std::string& seed) {
    if (seed.empty()) return;
    for (size_t i = 0; i < data.size(); ++i) {
        const uint8_t key = static_cast<uint8_t>(
            static_cast<uint8_t>(seed[i % seed.size()]) ^
            static_cast<uint8_t>(0x5A + (i * 0x9D)));
        data[i] ^= key;
    }
}

void RemoveGpuLiveMap();

bool WriteGpuLiveMap(const std::wstring& seed, const std::vector<GpuLiveMapPair>& pairs,
                     unsigned int nvidiaChipId) {
    if (pairs.empty()) {
        RemoveGpuLiveMap();
        return true;
    }
    const std::string seedAscii = WideToUtf8(seed);
    Bytes body;
    auto putU32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) body.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    for (const GpuLiveMapPair& p : pairs) {
        putU32(p.kind);
        putU32(static_cast<uint32_t>(p.orig.size()));
        putU32(static_cast<uint32_t>(p.derived.size()));
        Bytes ob(p.orig.begin(), p.orig.end());
        Bytes db(p.derived.begin(), p.derived.end());
        ob.resize(128, 0);
        db.resize(128, 0);
        body.insert(body.end(), ob.begin(), ob.end());
        body.insert(body.end(), db.begin(), db.end());
    }
    const uint32_t crc = GpuLiveMapFnv1a(body.data(), body.size());
    GpuLiveMapXor(body, seedAscii);
    Bytes file;
    const char magic[8] = {'O','C','G','P','L','M','1','\0'};
    file.insert(file.end(), magic, magic + 8);
    auto fileU32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) file.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
    };
    fileU32(1u);
    fileU32(static_cast<uint32_t>(pairs.size()));
    fileU32(crc);
    fileU32(nvidiaChipId);
    file.insert(file.end(), body.begin(), body.end());
    std::wstring tmp = std::wstring(kGpuLiveMapPath) + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, file.data(), static_cast<DWORD>(file.size()), &wrote, nullptr);
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || wrote != static_cast<DWORD>(file.size())) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), kGpuLiveMapPath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

void RemoveGpuLiveMap() {
    DeleteFileW(kGpuLiveMapPath);
    DeleteFileW((std::wstring(kGpuLiveMapPath) + L".tmp").c_str());
}

const wchar_t* const kNetworkListKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList";
const wchar_t* const kTcpipInterfacesKey = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
const wchar_t* const kTcpip6ParametersKey = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters";
const wchar_t* const kTcpip6InterfacesKey = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces";

std::wstring LowerAscii(std::wstring s) {
    for (wchar_t& c : s) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return s;
}

std::string LowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

std::wstring AsciiToWide(const std::string& s) { return std::wstring(s.begin(), s.end()); }

bool TreeValueString(const RegTree& tree, const std::wstring& name, std::wstring& out) {
    const RegTreeValue* v = FindTreeValue(tree, name);
    if (v == nullptr || (v->type != REG_SZ && v->type != REG_EXPAND_SZ)) return false;
    out = RegStringFromBytes(v->data);
    return true;
}

void TreeSetSystemTime(RegTree& tree, const std::wstring& name, const Bytes& bytes) {
    RegTreeValue* v = FindTreeValue(tree, name);
    if (v != nullptr) {
        if (v->type != REG_BINARY || v->data.size() != 16) return;
        v->data = bytes;
        return;
    }
    RegTreeValue nv;
    nv.name = name;
    nv.type = REG_BINARY;
    nv.data = bytes;
    tree.values.push_back(std::move(nv));
}

Bytes SystemTimeToBytes(const SYSTEMTIME& st) {
    const WORD fields[8] = {st.wYear, st.wMonth, st.wDayOfWeek, st.wDay,
                            st.wHour, st.wMinute, st.wSecond, st.wMilliseconds};
    Bytes out(16, 0);
    for (size_t i = 0; i < 8; ++i) {
        out[i * 2] = static_cast<uint8_t>(fields[i] & 0xFF);
        out[i * 2 + 1] = static_cast<uint8_t>((fields[i] >> 8) & 0xFF);
    }
    return out;
}

Bytes MakeSyntheticSystemTime(uint32_t daysSinceEpoch, uint32_t secOfDay, uint16_t millis) {
    const uint64_t secs = 11644473600ULL + static_cast<uint64_t>(daysSinceEpoch) * 86400ULL + secOfDay;
    const uint64_t ticks = secs * 10000000ULL + static_cast<uint64_t>(millis) * 10000ULL;
    FILETIME ft{};
    ft.dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
    ft.dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) throw AppError("FileTimeToSystemTime failed", 1);
    return SystemTimeToBytes(st);
}

void DeriveProfileDates(const std::string& seed, const std::wstring& oldGuidLower, Bytes& created, Bytes& last) {
    const std::string base = "hwidlab/net-profile-date:" + seed + ":" + WideToUtf8(oldGuidLower);
    Hash32 h = Sha256(base);
    uint32_t days = ((static_cast<uint32_t>(h[0]) << 16) | (static_cast<uint32_t>(h[1]) << 8) | h[2]) % 1750;
    days += 18628;  // 2021-01-01 + up to ~4.8 years
    uint32_t sec = ((static_cast<uint32_t>(h[3]) << 16) | (static_cast<uint32_t>(h[4]) << 8) | h[5]) % 86400;
    uint16_t ms = static_cast<uint16_t>(((static_cast<uint16_t>(h[6]) << 8) | h[7]) % 1000);
    uint32_t addDays = 1 + (((static_cast<uint32_t>(h[8]) << 16) | (static_cast<uint32_t>(h[9]) << 8) | h[10]) % 20);
    uint32_t lastSec = ((static_cast<uint32_t>(h[11]) << 16) | (static_cast<uint32_t>(h[12]) << 8) | h[13]) % 86400;
    uint16_t lastMs = static_cast<uint16_t>(((static_cast<uint16_t>(h[14]) << 8) | h[15]) % 1000);
    created = MakeSyntheticSystemTime(days, sec, ms);
    last = MakeSyntheticSystemTime(days + addDays, lastSec, lastMs);
}

std::wstring DeriveNetProfileName(const std::string& seed, const std::wstring& oldGuidLower) {
    Hash32 h = Sha256("hwidlab/net-profile-name:" + seed + ":" + WideToUtf8(oldGuidLower));
    char buf[40];
    std::snprintf(buf, sizeof(buf), "Network-%02X%02X%02X", h[0], h[1], h[2]);
    return AsciiToWide(buf);
}

std::wstring DeriveDnsSuffix(const std::string& seed, const std::wstring& oldSuffixLower) {
    Hash32 h = Sha256("hwidlab/net-dns-suffix:" + seed + ":" + WideToUtf8(oldSuffixLower));
    char buf[48];
    std::snprintf(buf, sizeof(buf), "home-%02x%02x%02x.lan", h[0], h[1], h[2]);
    return AsciiToWide(buf);
}

bool IsDerivedDnsSuffix(const std::wstring& s) {
    if (s.size() != 15) return false;
    if (s.compare(0, 5, L"home-") != 0) return false;
    if (s.compare(11, 4, L".lan") != 0) return false;
    for (size_t i = 5; i < 11; ++i) {
        wchar_t c = s[i];
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
    }
    return true;
}

std::wstring ScrubDnsSuffix(const std::string& seedUtf8, const std::wstring& old) {
    if (old.empty() || IsDerivedDnsSuffix(old)) return old;
    return DeriveDnsSuffix(seedUtf8, LowerAscii(old));
}

std::wstring ScrubDnsSuffixList(const std::string& seedUtf8, const std::wstring& old) {
    if (old.empty()) return old;
    std::wstring out;
    size_t pos = 0;
    while (pos <= old.size()) {
        size_t end = old.find_first_of(L",; ", pos);
        if (end == std::wstring::npos) end = old.size();
        const std::wstring token = old.substr(pos, end - pos);
        if (!token.empty()) out += ScrubDnsSuffix(seedUtf8, token);
        if (end < old.size()) out.push_back(old[end]);
        if (end == old.size()) break;
        pos = end + 1;
    }
    return out;
}

bool IsOneSettingsDeviceIdName(const std::wstring& name) {
    return _wcsicmp(name.c_str(), L"deviceid") == 0 ||
           _wcsicmp(name.c_str(), L"device-id") == 0;
}

const wchar_t* const kOneSettingsRoot =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings";
const wchar_t* const kOneSettingsWowRoot =
    L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\OneSettings";

Mac6 DeriveGatewayMac(const std::string& seed, const Mac6& orig) {
    // Historical/inactive network signature gateway MAC: same OUI-preserving
    // derivation as netcfg/CfgCtl adapter MACs for the same original.
    return DeriveMacFromOriginal(seed, orig);
}

bool SendArpGatewayMac(const RouteInfo& route, Mac6& out) {
    if (!route.found) return false;
    ULONG macBuf[2] = {0, 0};
    ULONG len = 6;
    DWORD rc = SendARP(static_cast<ULONG>(IpToNetwork(route.gateway)), 0, macBuf, &len);
    if (rc == NO_ERROR && len == 6) {
        const uint8_t* bytes = reinterpret_cast<const uint8_t*>(macBuf);
        std::memcpy(out.data(), bytes, 6);
        return true;
    }
    return false;
}

bool ResolveGatewayMac(const RouteInfo& route, Mac6& out) {
    if (!route.found) return false;
    NeighborInfo n = QueryNeighbor(route.ifIndex, route.gateway);
    if (n.found) {
        out = n.mac;
        return true;
    }
    return SendArpGatewayMac(route, out);
}

struct ProfileMapEntry {
    std::wstring oldGuidLower;
    std::wstring newGuid;
    std::wstring newName;
};

void AddNetProfilePlan(Plan& plan, const std::string& seedUtf8, const Mac6& arpSpoofMac) {
    const std::wstring profilesKey = std::wstring(kNetworkListKey) + L"\\Profiles";
    std::vector<ProfileMapEntry> map;
    std::vector<std::wstring> usedNewGuids;
    const std::vector<std::wstring> profileSubkeys = RegEnumSubkeys(profilesKey);
    for (const std::wstring& oldGuid : profileSubkeys) {
        if (oldGuid.size() < 3 || oldGuid.front() != L'{' || oldGuid.back() != L'}') continue;
        const std::wstring oldPath = profilesKey + L"\\" + oldGuid;
        RegTree oldTree = ReadRegTree(oldPath);
        const std::wstring oldLower = LowerAscii(oldGuid);
        std::wstring newGuid;
        for (int attempt = 0; attempt < 16; ++attempt) {
            const std::string domain = "net-profile:" + WideToUtf8(oldLower) +
                                       (attempt == 0 ? std::string() : ":" + std::to_string(attempt));
            newGuid = AsciiToWide(FormatUuid(DeriveUuid(seedUtf8, domain), true, true, true));
            const std::wstring newPath = profilesKey + L"\\" + newGuid;
            bool used = false;
            for (const auto& u : usedNewGuids) if (_wcsicmp(u.c_str(), newGuid.c_str()) == 0) used = true;
            if (!used && !RegKeyExists(newPath)) break;
            newGuid.clear();
        }
        if (newGuid.empty()) throw AppError("could not derive a unique network profile GUID", 1);
        usedNewGuids.push_back(newGuid);
        const std::wstring newPath = profilesKey + L"\\" + newGuid;
        const std::wstring newName = DeriveNetProfileName(seedUtf8, oldLower);
        RegTree newTree = oldTree;
        TreeSetString(newTree, L"ProfileName", newName);
        TreeSetString(newTree, L"Description", newName);
        Bytes created, last;
        DeriveProfileDates(seedUtf8, oldLower, created, last);
        TreeSetSystemTime(newTree, L"DateCreated", created);
        TreeSetSystemTime(newTree, L"DateLastConnected", last);
        KeyOp op;
        op.oldPath = oldPath;
        op.newPath = newPath;
        op.oldExists = true;
        op.oldTree = std::move(oldTree);
        op.newTree = std::move(newTree);
        plan.keyOps.push_back(std::move(op));
        ProfileMapEntry entry;
        entry.oldGuidLower = oldLower;
        entry.newGuid = newGuid;
        entry.newName = newName;
        map.push_back(std::move(entry));
    }

    RouteInfo route;
    bool gatewayResolved = false;
    Mac6 gatewayOrig{};
    try {
        route = FindDefaultRoute();
        if (route.found) gatewayResolved = ResolveGatewayMac(route, gatewayOrig);
    } catch (const std::exception&) {
        gatewayResolved = false;
    }

    for (const wchar_t* kind : {L"Unmanaged", L"Managed"}) {
        const std::wstring sigRoot = std::wstring(kNetworkListKey) + L"\\Signatures\\" + kind;
        for (const std::wstring& sigKey : RegEnumSubkeys(sigRoot)) {
            const std::wstring sigPath = sigRoot + L"\\" + sigKey;
            RegValue pg = RegQueryValue(sigPath, L"ProfileGuid");
            std::wstring pgText = (pg.exists && pg.type == REG_SZ) ? RegStringFromBytes(pg.data) : std::wstring();
            const std::wstring pgLower = LowerAscii(pgText);
            const ProfileMapEntry* entry = nullptr;
            for (const auto& e : map) {
                if (e.oldGuidLower == pgLower) { entry = &e; break; }
            }
            if (entry != nullptr) {
                if (WideToUtf8(pgText) != WideToUtf8(entry->newGuid)) {
                    AddRegPlan(plan, sigPath, L"ProfileGuid", WideToUtf8(entry->newGuid));
                }
                for (const wchar_t* name : {L"Description", L"FirstNetwork"}) {
                    RegValue v = RegQueryValue(sigPath, name);
                    if (v.exists && v.type == REG_SZ) {
                        if (WideToUtf8(RegStringFromBytes(v.data)) != WideToUtf8(entry->newName)) {
                            AddRegPlan(plan, sigPath, name, WideToUtf8(entry->newName));
                        }
                    }
                }
            }
            RegValue gw = RegQueryValue(sigPath, L"DefaultGatewayMac");
            if (gw.exists && gw.type == REG_BINARY && gw.data.size() == 6) {
                Mac6 orig{};
                std::copy(gw.data.begin(), gw.data.end(), orig.begin());
                Mac6 replacement = arpSpoofMac;
                if (!(gatewayResolved && orig == gatewayOrig)) replacement = DeriveGatewayMac(seedUtf8, orig);
                if (replacement != orig) {
                    AddRegBinaryPlan(plan, sigPath, L"DefaultGatewayMac",
                                     Bytes(replacement.begin(), replacement.end()));
                }
            }
            RegValue dns = RegQueryValue(sigPath, L"DnsSuffix");
            if (dns.exists && dns.type == REG_SZ) {
                std::wstring oldSuffix = RegStringFromBytes(dns.data);
                if (!oldSuffix.empty()) {
                    std::wstring newSuffix = DeriveDnsSuffix(seedUtf8, LowerAscii(oldSuffix));
                    if (newSuffix != oldSuffix) AddRegPlan(plan, sigPath, L"DnsSuffix", WideToUtf8(newSuffix));
                }
            }
        }
    }
}

void AddDnsSuffixSettingPlan(Plan& plan, const std::string& seedUtf8,
                             const std::wstring& subkey, const std::wstring& name,
                             bool listMode) {
    RegValue v;
    try { v = RegQueryValue(subkey, name); } catch (const std::exception&) { return; }
    if (!v.exists) return;
    if (v.type == REG_SZ || v.type == REG_EXPAND_SZ) {
        const std::wstring old = RegStringFromBytes(v.data);
        if (old.empty()) return;
        const std::wstring repl = listMode ? ScrubDnsSuffixList(seedUtf8, old)
                                           : ScrubDnsSuffix(seedUtf8, old);
        if (repl != old) {
            if (v.type == REG_SZ) AddRegPlan(plan, subkey, name, WideToUtf8(repl));
            else AddRegRawPlan(plan, subkey, name, REG_EXPAND_SZ, RegStringBytes(repl));
        }
    } else if (v.type == REG_MULTI_SZ) {
        std::vector<std::wstring> items = ParseMultiSzList(v.data);
        if (items.empty()) return;
        bool changed = false;
        for (std::wstring& item : items) {
            const std::wstring repl = ScrubDnsSuffix(seedUtf8, item);
            if (repl != item) { item = repl; changed = true; }
        }
        if (changed) AddRegRawPlan(plan, subkey, name, REG_MULTI_SZ, EncodeMultiSzList(items));
    }
}

void AddStaticDnsSuffixPlan(Plan& plan, const std::string& seedUtf8) {
    const std::wstring tcpipParams = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
    const std::wstring tcpip6Params = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters";
    AddDnsSuffixSettingPlan(plan, seedUtf8, tcpipParams, L"Domain", false);
    AddDnsSuffixSettingPlan(plan, seedUtf8, tcpipParams, L"SearchList", true);
    AddDnsSuffixSettingPlan(plan, seedUtf8, tcpip6Params, L"Domain", false);
    AddDnsSuffixSettingPlan(plan, seedUtf8, tcpip6Params, L"SearchList", true);
    auto doInterfaces = [&](const wchar_t* root) {
        for (const std::wstring& iface : RegEnumSubkeys(root)) {
            const std::wstring path = std::wstring(root) + L"\\" + iface;
            AddDnsSuffixSettingPlan(plan, seedUtf8, path, L"Domain", false);
            AddDnsSuffixSettingPlan(plan, seedUtf8, path, L"SearchList", true);
        }
    };
    doInterfaces(kTcpipInterfacesKey);
    doInterfaces(kTcpip6InterfacesKey);
}

void AddOneSettingsPlan(Plan& plan, const std::string& telemetryValue) {
    const wchar_t* roots[] = {kOneSettingsRoot, kOneSettingsWowRoot};
    for (const wchar_t* root : roots) {
        if (!RegKeyExists(root)) continue;
        std::vector<std::wstring> keys;
        keys.push_back(root);
        CollectRegSubkeysRecursive(root, keys);
        for (const std::wstring& key : keys) {
            std::vector<RegEnumEntry> vals;
            try { vals = RegEnumValues(key); } catch (const std::exception&) { continue; }
            for (const RegEnumEntry& val : vals) {
                if (!IsOneSettingsDeviceIdName(val.name)) continue;
                if (val.type != REG_SZ) continue;
                const std::string cur = WideToUtf8(RegStringFromBytes(val.data));
                if (cur == telemetryValue) continue;
                AddRegPlan(plan, key, val.name, telemetryValue);
            }
        }
    }
}

// MountedDevices is the mount manager's persistent name database. Volume GUID
// aliases (\??\Volume{...}) are persistent names whose data blob is the volume
// unique ID (DMIO:ID: + GPT partition GUID, or 4-byte MBR signature + 8-byte
// partition offset). We only move fixed-volume alias value NAMES to seed-derived
// GUIDs: the data blob is left byte-identical so the boot-time mount manager
// still matches the on-disk ID before the runtime filter loads, and \DosDevices
// drive-letter entries are never touched. Each move is two ordinary reg journal
// records (delete old, add new) so restore reverses them cleanly.
void AddMountedVolumeAliasPlan(Plan& plan, const std::string& seedUtf8,
                               std::map<std::wstring, std::wstring>* guidMap) {
    std::vector<RegEnumEntry> values = RegEnumValues(kMountedDevicesKey);
    if (values.empty()) return;
    std::sort(values.begin(), values.end(), [](const RegEnumEntry& a, const RegEnumEntry& b) {
        return LowerAscii(a.name) < LowerAscii(b.name);
    });
    std::vector<std::wstring> usedLower;
    usedLower.reserve(values.size() * 2);
    for (const RegEnumEntry& v : values) usedLower.push_back(LowerAscii(v.name));

    for (const RegEnumEntry& v : values) {
        if (v.type != REG_BINARY) continue;
        MountedVolumeAlias alias;
        if (!ParseMountedVolumeAliasName(v.name, alias)) continue;
        const bool gpt = MountedVolumeBlobIsGpt(v.data);
        const bool mbr = !gpt && MountedVolumeBlobIsMbr(v.data);
        const bool path = !gpt && !mbr && MountedVolumeBlobIsPath(v.data);
        if (!gpt && !mbr && !path) continue;

        const std::wstring oldLower = LowerAscii(v.name);
        const std::wstring oldGuidLower = LowerAscii(alias.guidText);
        const bool upper = GuidTextHasUpper(alias.guidText);
        std::wstring newName;
        for (int attempt = 0; attempt < 16; ++attempt) {
            Uuid16 derived{};
            if (gpt && attempt == 0) {
                Uuid16 orig{};
                std::memcpy(orig.data(), v.data.data() + 8, 16);
                if (GuidIsZero(orig)) break;
                derived = DeriveFilterDiskPartGuid(seedUtf8, orig);
            } else {
                std::string domain = "volume-guid:" + WideToUtf8(oldGuidLower);
                if (attempt > 0) domain += ":" + std::to_string(attempt);
                derived = DeriveUuidStruct(seedUtf8, domain);
            }
            const std::wstring candidate = alias.prefix +
                FormatGuidStructW(derived, false, upper) + alias.suffix;
            const std::wstring candidateLower = LowerAscii(candidate);
            if (candidateLower == oldLower) {
                newName.clear();
                break;
            }
            bool collision = false;
            for (const std::wstring& used : usedLower) {
                if (used == candidateLower) {
                    collision = true;
                    break;
                }
            }
            if (!collision) {
                newName = candidate;
                break;
            }
        }
        if (newName.empty()) continue;
        if (guidMap != nullptr) {
            MountedVolumeAlias newAlias;
            if (ParseMountedVolumeAliasName(newName, newAlias))
                (*guidMap)[LowerAscii(alias.guidText)] = newAlias.guidText;
        }
        RegValue oldVal = RegQueryValue(kMountedDevicesKey, v.name);
        if (!oldVal.exists || oldVal.type != REG_BINARY) continue;
        if (RegQueryValue(kMountedDevicesKey, newName).exists) continue;
        usedLower.push_back(LowerAscii(newName));

        RegChange del;
        del.subkey = kMountedDevicesKey;
        del.name = v.name;
        del.old = oldVal;
        del.remove = true;
        plan.regs.push_back(std::move(del));

        RegChange add;
        add.subkey = kMountedDevicesKey;
        add.name = newName;
        add.type = REG_BINARY;
        add.newData = oldVal.data;
        plan.regs.push_back(std::move(add));
    }
}


// ---------------------------------------------------------------------------
// Disk/volume registry scrub layers (v5 disk/volume full coverage)
// ---------------------------------------------------------------------------

const wchar_t* const kEnumStorageKey = L"SYSTEM\\CurrentControlSet\\Enum\\STORAGE";
const wchar_t* const kDeviceContainersKey =
    L"SYSTEM\\CurrentControlSet\\Control\\DeviceContainers";
const wchar_t* const kDeviceClassesKey =
    L"SYSTEM\\CurrentControlSet\\Control\\DeviceClasses";
const wchar_t* const kVolumeClassGuid = L"{71a27cdd-812a-11d0-bec7-08002be2092f}";
const wchar_t* const kDiskInterfaceClassGuid = L"{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
const wchar_t* const kVolumeInterfaceClassGuid = L"{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
const wchar_t* const kMountPoints2Suffix =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2";
const wchar_t* const kStorageServiceEnumNames[] = {
    L"disk", L"partmgr", L"EhStorClass", L"volsnap", L"volmgr", L"volmgrx",
    L"storport", L"stornvme", L"storahci", L"USBSTOR", L"UASPStor"};

bool HasPlannedRegValue(const Plan& plan, const std::wstring& subkey, const std::wstring& name) {
    for (const RegChange& c : plan.regs) {
        if (_wcsicmp(c.subkey.c_str(), subkey.c_str()) == 0 &&
            _wcsicmp(c.name.c_str(), name.c_str()) == 0) return true;
    }
    return false;
}

bool AddRegChangeFromOld(Plan& plan, const std::wstring& subkey, const std::wstring& name,
                         const RegValue& old, DWORD type, const Bytes& newData) {
    if (!old.exists || old.type != type || old.data == newData) return false;
    if (HasPlannedRegValue(plan, subkey, name)) return false;
    RegChange change;
    change.subkey = subkey;
    change.name = name;
    change.old = old;
    change.type = type;
    change.newData = newData;
    plan.regs.push_back(std::move(change));
    return true;
}

// Build a disk PnP identity from a device path (SCSI\Disk&Ven_...&Prod_...&Rev_...
// or USBSTOR\Disk&...) when no Enum\SCSI FriendlyName context is available.
bool BuildDiskIdentityFromPathText(const std::string& seed, const std::string& text,
                                   DiskPnpIdentity& idn, std::string& derivedModel) {
    size_t diskPos = FindFoldAscii(text, "Disk&");
    if (diskPos == std::string::npos) return false;
    const std::string body = text.substr(diskPos);
    std::string oldVendor, oldProduct, oldRev;
    if (!ParseDiskScsiIdParts("SCSI\\" + body, oldVendor, oldProduct, oldRev)) return false;
    if (oldProduct.empty()) return false;
    std::string decoded = oldProduct;
    for (char& c : decoded) if (c == '_') c = ' ';
    derivedModel = DiskProductToken(seed, decoded);
    if (derivedModel.empty()) return false;
    idn.modelRaw = derivedModel;
    idn.oldFriendlyRaw = decoded;
    idn.oldProductRaw = oldProduct;
    idn.modelEnc = EncodeDiskHardwareToken(derivedModel);
    idn.vendorEnc = DerivedDiskVendorId(derivedModel);
    idn.vendorPad8 = FitDiskHardwareWidth(idn.vendorEnc, 8);
    idn.oldFriendlyEnc = EncodeDiskHardwareToken(decoded);
    idn.oldProductEnc = EncodeDiskHardwareToken(oldProduct);
    idn.oldVendorPad8 = FitDiskHardwareWidth(EncodeDiskHardwareToken(oldVendor), 8);
    idn.oldRev = oldRev;
    idn.revision = DerivedDiskRevision(seed, oldRev, decoded, "");
    return true;
}

std::string RewriteUsbStoragePath(const std::string& seed, const std::string& token,
                                  const std::map<std::wstring, DiskPnpIdentity>* diskMap) {
    if (!StartsWithFoldAscii(token, "USBSTOR\\")) return token;
    const size_t slash = token.find('\\', 8);
    const std::string devPart = token.substr(8, slash == std::string::npos ? std::string::npos
                                                                            : slash - 8);
    const std::string suffix = slash == std::string::npos ? std::string() : token.substr(slash);
    std::string derivedModel;
    DiskPnpIdentity idn;
    bool haveIdn = false;
    if (diskMap != nullptr) {
        auto it = diskMap->find(LowerAscii(AsciiToWide(devPart)));
        if (it != diskMap->end()) {
            idn = it->second;
            haveIdn = true;
        }
    }
    if (!haveIdn) {
        haveIdn = BuildDiskIdentityFromPathText(seed, "USBSTOR\\" + devPart, idn, derivedModel);
    }
    std::string newDev = haveIdn ? RewriteDiskHardwareId("USBSTOR\\" + devPart, idn)
                                 : "USBSTOR\\" + devPart;
    if (StartsWithFoldAscii(newDev, "USBSTOR\\")) newDev = newDev.substr(8);
    else newDev = devPart;
    std::string newSuffix = suffix;
    if (suffix.size() > 1) {
        const std::string inst = suffix.substr(1);
        const size_t lastAmp = inst.rfind('&');
        std::string serialPart = inst;
        std::string tail;
        if (lastAmp != std::string::npos && lastAmp + 1 < inst.size()) {
            bool digits = true;
            for (size_t i = lastAmp + 1; i < inst.size(); ++i) {
                if (inst[i] < '0' || inst[i] > '9') { digits = false; break; }
            }
            if (digits) {
                serialPart = inst.substr(0, lastAmp);
                tail = inst.substr(lastAmp);
            }
        }
        if (!serialPart.empty() && serialPart.find('&') == std::string::npos) {
            size_t alnum = 0;
            for (char c : serialPart) if (StorageSerialIsAlnum(c)) alnum++;
            if (alnum >= 4) {
                const std::string newSerial = DerivedStorageSerial(seed, serialPart);
                if (newSerial != serialPart) newSuffix = "\\" + newSerial + tail;
            }
        }
    }
    return "USBSTOR\\" + newDev + newSuffix;
}

// Rewrite embedded SCSI/USBSTOR device paths and volume-GUID tokens in a
// string using the disk identity map + volume alias map. Works on UTF-8 text
// (service Enum values, registry string values).
std::string RewriteStorageIdentityString(
    const std::string& seed, const std::string& input,
    const std::map<std::wstring, DiskPnpIdentity>& diskMap,
    const std::map<std::wstring, std::wstring>& volumeMap, bool rewriteVolumes = true) {
    std::wstring text = AsciiToWide(input);
    // Values may contain non-ASCII UTF-8; do volume rewrite in wide space only
    // when the string is pure ASCII (storage paths are ASCII); otherwise fall
    // back to UTF-8 round-trip via WideToUtf8/Utf8ToWide.
    if (!input.empty()) {
        bool ascii = true;
        for (unsigned char c : input) if (c >= 0x80) { ascii = false; break; }
        if (!ascii) {
            try { text = Utf8ToWide(input); } catch (const std::exception&) { text = AsciiToWide(input); }
        }
    }
    if (rewriteVolumes) text = RewriteVolumeGuidsInText(text, seed, volumeMap, true, false);
    std::string work;
    try { work = WideToUtf8(text); } catch (const std::exception&) { work = input; }
    size_t pos = 0;
    while (pos < work.size()) {
        size_t hit = std::string::npos;
        const bool usb = StartsWithFoldAscii(work.substr(pos), "USBSTOR\\");
        if (usb) hit = pos;
        else {
            size_t s1 = FindFoldAscii(work.substr(pos), "USBSTOR\\");
            size_t s2 = FindFoldAscii(work.substr(pos), "SCSI\\");
            size_t rel = (std::min)(s1, s2);
            if (rel != std::string::npos) hit = pos + rel;
        }
        if (hit == std::string::npos) break;
        size_t end = hit;
        while (end < work.size() && work[end] != ' ' && work[end] != '\t' &&
               work[end] != '\r' && work[end] != '\n') end++;
        const std::string token = work.substr(hit, end - hit);
        std::string repl;
        if (StartsWithFoldAscii(token, "USBSTOR\\")) {
            repl = RewriteUsbStoragePath(seed, token, &diskMap);
        } else {
            const size_t slash = token.find('\\', 5);
            const std::string devKey = token.substr(5, slash == std::string::npos
                                                          ? std::string::npos : slash - 5);
            const std::string suffix = slash == std::string::npos ? std::string()
                                                                  : token.substr(slash);
            std::string derivedModel;
            DiskPnpIdentity idn;
            bool haveIdn = false;
            auto it = diskMap.find(LowerAscii(AsciiToWide(devKey)));
            if (it != diskMap.end()) { idn = it->second; haveIdn = true; }
            if (!haveIdn)
                haveIdn = BuildDiskIdentityFromPathText(seed, "SCSI\\" + devKey, idn, derivedModel);
            if (haveIdn) {
                std::string newDev = RewriteDiskHardwareId("SCSI\\" + devKey, idn);
                if (StartsWithFoldAscii(newDev, "SCSI\\")) newDev = newDev.substr(5);
                repl = "SCSI\\" + newDev + suffix;
            } else {
                repl = token;
            }
        }
        if (repl != token) work.replace(hit, end - hit, repl);
        pos = hit + (repl.empty() ? 1 : repl.size());
    }
    return work;
}

bool RewriteRegValueDataForDiskVolume(const std::string& seed, DWORD type, const Bytes& oldData,
                                      const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                                      const std::map<std::wstring, std::wstring>& volumeMap,
                                      bool allowFallbackVolume, bool allBracedGuids,
                                      Bytes& newData) {
    auto rewriteOne = [&](const std::wstring& text, std::wstring& out) {
        std::wstring work = RewriteVolumeGuidsInText(text, seed, volumeMap, allowFallbackVolume,
                                                     allBracedGuids);
        std::string u;
        try { u = WideToUtf8(work); } catch (const std::exception&) { return false; }
        if (u.find("SCSI\\") == std::string::npos && u.find("scsi\\") == std::string::npos &&
            u.find("USBSTOR\\") == std::string::npos && u.find("usbstor\\") == std::string::npos) {
            out = work;
            return out != text;
        }
        const std::string rw = RewriteStorageIdentityString(seed, u, diskMap, volumeMap, false);
        if (rw == u) { out = work; return out != text; }
        try { out = Utf8ToWide(rw); } catch (const std::exception&) { out = work; return false; }
        return out != text;
    };
    if (type == REG_SZ || type == REG_EXPAND_SZ) {
        const std::wstring text = RegStringFromBytes(oldData);
        std::wstring out;
        if (!rewriteOne(text, out)) return false;
        newData = RegStringBytes(out);
        return newData != oldData;
    }
    if (type == REG_MULTI_SZ) {
        std::vector<std::wstring> items;
        try { items = ParseMultiSzList(oldData); } catch (const std::exception&) { return false; }
        bool changed = false;
        for (std::wstring& item : items) {
            std::wstring out;
            if (rewriteOne(item, out)) {
                item = std::move(out);
                changed = true;
            }
        }
        if (!changed) return false;
        newData = EncodeMultiSzList(items);
        return newData != oldData;
    }
    return false;
}

// Recurse into a registry key's string/multi-string values and rewrite embedded
// disk device paths / derived volume GUIDs. Binary values (Properties blobs)
// and protected subkeys are left untouched; each change is journaled as a reg
// record (old bytes + type) for exact restore.
int ScrubStringValuesInKeyTree(Plan& plan, const std::string& seed,
                               const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                               const std::map<std::wstring, std::wstring>& volumeMap,
                               const std::wstring& keyPath, int depth,
                               bool allowFallbackVolume) {
    int changed = 0;
    std::vector<RegEnumEntry> values;
    const bool writable = RegKeyWritable(keyPath);
    try { values = RegEnumValues(keyPath); } catch (const std::exception&) { return 0; }
    for (const RegEnumEntry& e : values) {
        if (!writable) break;
        if (e.type != REG_SZ && e.type != REG_EXPAND_SZ && e.type != REG_MULTI_SZ) continue;
        Bytes newData;
        if (!RewriteRegValueDataForDiskVolume(seed, e.type, e.data, diskMap, volumeMap,
                                              allowFallbackVolume, false, newData)) continue;
        RegValue old;
        old.exists = true;
        old.type = e.type;
        old.data = e.data;
        if (AddRegChangeFromOld(plan, keyPath, e.name, old, e.type, newData)) changed++;
    }
    if (depth <= 0) return changed;
    std::vector<std::wstring> subs;
    try { subs = RegEnumSubkeys(keyPath); } catch (const std::exception&) { return changed; }
    for (const std::wstring& sub : subs) {
        if (_wcsicmp(sub.c_str(), L"Properties") == 0 ||
            _wcsicmp(sub.c_str(), L"Configuration") == 0) continue;
        changed += ScrubStringValuesInKeyTree(plan, seed, diskMap, volumeMap,
                                              keyPath + L"\\" + sub, depth - 1,
                                              allowFallbackVolume);
    }
    return changed;
}

// Services\disk|partmgr|EhStorClass|...\Enum values are persistent PnP device
// instance path lists. The kernel-enumerated Enum instance key path itself is
// not renamed (breaks live binding; recreated at reboot), but these cached
// service Enum path strings are scrubbed with the same derived model/revision
// and USB serial as every other surface. Journaled/restored exactly.
int AddStorageServiceEnumPlan(Plan& plan, const std::string& seed,
                              const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                              const std::map<std::wstring, std::wstring>& volumeMap) {
    int changed = 0;
    for (const wchar_t* svc : kStorageServiceEnumNames) {
        const std::wstring keyPath = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") +
                                     svc + L"\\Enum";
        std::vector<RegEnumEntry> values;
        if (!RegKeyWritable(keyPath)) continue;
        try { values = RegEnumValues(keyPath); } catch (const std::exception&) { continue; }
        for (const RegEnumEntry& e : values) {
            if (e.type != REG_SZ && e.type != REG_EXPAND_SZ) continue;
            if (_wcsicmp(e.name.c_str(), L"Count") == 0 ||
                _wcsicmp(e.name.c_str(), L"NextInstance") == 0) continue;
            const std::wstring oldText = RegStringFromBytes(e.data);
            const std::string oldUtf8 = WideToUtf8(oldText);
            const std::string newUtf8 = RewriteStorageIdentityString(
                seed, oldUtf8, diskMap, volumeMap);
            if (newUtf8 == oldUtf8) continue;
            Bytes newData = RegStringBytes(Utf8ToWide(newUtf8));
            RegValue old;
            old.exists = true;
            old.type = e.type;
            old.data = e.data;
            if (AddRegChangeFromOld(plan, keyPath, e.name, old, e.type, newData)) changed++;
        }
    }
    return changed;
}

// Enum\STORAGE\Volume(+VolumeSnapshot), DeviceClasses disk/volume interface
// keys, volume class keys and volsnap/volmgr service trees contain cached
// volume-GUID / disk-path strings. Interface/PnP key *names* remain
// kernel/bus-enumerated (renaming breaks live interfaces and is recreated on
// reboot); value data copies are scrubbed/journaled here.
int AddStoragePnpKeyScrubPlan(Plan& plan, const std::string& seed,
                              const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                              const std::map<std::wstring, std::wstring>& volumeMap) {
    int changed = 0;
    for (const wchar_t* root : {kEnumStorageKey}) {
        for (const wchar_t* kind : {L"Volume", L"VolumeSnapshot"}) {
            const std::wstring rootPath = std::wstring(root) + L"\\" + kind;
            std::vector<std::wstring> insts;
            try { insts = RegEnumSubkeys(rootPath); } catch (const std::exception&) { continue; }
            for (const std::wstring& inst : insts) {
                changed += ScrubStringValuesInKeyTree(plan, seed, diskMap, volumeMap,
                                                      rootPath + L"\\" + inst, 2, true);
            }
        }
    }
    for (const wchar_t* iface : {kDiskInterfaceClassGuid, kVolumeInterfaceClassGuid}) {
        const std::wstring rootPath = std::wstring(kDeviceClassesKey) + L"\\" + iface;
        std::vector<std::wstring> subs;
        try { subs = RegEnumSubkeys(rootPath); } catch (const std::exception&) { continue; }
        for (const std::wstring& sub : subs) {
            changed += ScrubStringValuesInKeyTree(plan, seed, diskMap, volumeMap,
                                                  rootPath + L"\\" + sub, 2, true);
        }
    }
    {
        const std::wstring classRoot = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") +
                                       kVolumeClassGuid;
        std::vector<std::wstring> subs;
        try { subs = RegEnumSubkeys(classRoot); } catch (const std::exception&) {}
        for (const std::wstring& sub : subs) {
            changed += ScrubStringValuesInKeyTree(plan, seed, diskMap, volumeMap,
                                                  classRoot + L"\\" + sub, 2, true);
        }
    }
    for (const wchar_t* svc : {L"volsnap", L"volmgr", L"volmgrx"}) {
        const std::wstring svcRoot = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + svc;
        changed += ScrubStringValuesInKeyTree(plan, seed, diskMap, volumeMap, svcRoot, 3, true);
    }
    return changed;
}

// ContainerID values (USB/disk/volume/device containers) are derived per
// original GUID and matching Control\DeviceContainers\<GUID> key trees are
// moved to the same derived GUID (journaled keytree move). Values inside the
// container tree are scrubbed for volume GUID/disk-path copies.
int AddContainerIdPlan(Plan& plan, const std::string& seed,
                       const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                       const std::map<std::wstring, std::wstring>& volumeMap) {
    int changed = 0;
    const std::wstring enumRoot = L"SYSTEM\\CurrentControlSet\\Enum";
    std::map<std::wstring, std::wstring> containerMap;  // old core lower -> new core upper/lower
    std::vector<std::wstring> buses;
    try { buses = RegEnumSubkeys(enumRoot); } catch (const std::exception&) { return 0; }
    for (const std::wstring& bus : buses) {
        std::vector<std::wstring> devs;
        try { devs = RegEnumSubkeys(enumRoot + L"\\" + bus); } catch (const std::exception&) { continue; }
        for (const std::wstring& dev : devs) {
            const std::wstring devPath = enumRoot + L"\\" + bus + L"\\" + dev;
            std::vector<std::wstring> insts;
            try { insts = RegEnumSubkeys(devPath); } catch (const std::exception&) { continue; }
            for (const std::wstring& inst : insts) {
                const std::wstring instPath = devPath + L"\\" + inst;
                if (!RegKeyWritable(instPath)) continue;
                RegValue cid;
                try { cid = RegQueryValue(instPath, L"ContainerID"); } catch (const std::exception&) { continue; }
                if (!cid.exists || cid.type != REG_SZ) continue;
                std::wstring text = RegStringFromBytes(cid.data);
                if (text.size() == 38 && text.front() == L'{' && text.back() == L'}')
                    text = text.substr(1, 36);
                Uuid16 orig{};
                if (!ParseGuidCanonicalW(text, orig)) continue;
                const std::wstring lower = LowerAscii(text);
                std::wstring derivedCore;
                auto it = containerMap.find(lower);
                if (it != containerMap.end()) {
                    derivedCore = it->second;
                } else {
                    const Uuid16 derived = DeriveUuidStruct(seed, "container-id:" + WideToUtf8(lower));
                    derivedCore = FormatGuidStructW(derived, false, false);
                    containerMap[lower] = derivedCore;
                }
                std::wstring newText = RegStringFromBytes(cid.data);
                const bool braces = newText.size() == 38;
                const bool upper = GuidTextHasUpper(text);
                Uuid16 derivedStruct{};
                if (!ParseGuidCanonicalW(derivedCore, derivedStruct)) continue;
                newText = FormatGuidStructW(derivedStruct, braces, upper);
                if (newText == RegStringFromBytes(cid.data)) continue;
                AddRegPlan(plan, instPath, L"ContainerID", WideToUtf8(newText));
                changed++;
            }
        }
    }
    // Move matching DeviceContainers keys.
    std::vector<std::wstring> containers;
    try { containers = RegEnumSubkeys(kDeviceContainersKey); } catch (const std::exception&) {}
    for (const std::wstring& name : containers) {
        std::wstring core = name;
        bool braces = false;
        if (core.size() == 38 && core.front() == L'{' && core.back() == L'}') {
            core = core.substr(1, 36);
            braces = true;
        }
        Uuid16 orig{};
        if (!ParseGuidCanonicalW(core, orig)) continue;
        const std::wstring lower = LowerAscii(core);
        auto it = containerMap.find(lower);
        if (it == containerMap.end()) continue;
        Uuid16 derived{};
        if (!ParseGuidCanonicalW(it->second, derived)) continue;
        std::wstring newName = FormatGuidStructW(derived, braces, GuidTextHasUpper(core));
        if (newName == name) continue;
        const std::wstring oldPath = std::wstring(kDeviceContainersKey) + L"\\" + name;
        const std::wstring newPath = std::wstring(kDeviceContainersKey) + L"\\" + newName;
        if (RegKeyExists(newPath)) continue;
        RegTree oldTree;
        try { oldTree = ReadRegTree(oldPath); } catch (const std::exception&) { continue; }
        RegTree newTree = oldTree;
        std::function<void(RegTree&)> scrubTree = [&](RegTree& tree) {
            for (RegTreeValue& v : tree.values) {
                if (v.type != REG_SZ && v.type != REG_EXPAND_SZ && v.type != REG_MULTI_SZ) continue;
                Bytes nd;
                if (RewriteRegValueDataForDiskVolume(seed, v.type, v.data, diskMap, volumeMap,
                                                     true, false, nd)) v.data = std::move(nd);
            }
            for (auto& child : tree.subkeys) scrubTree(child.second);
        };
        scrubTree(newTree);
        KeyOp op;
        op.oldPath = oldPath;
        op.newPath = newPath;
        op.oldExists = true;
        op.oldTree = std::move(oldTree);
        op.newTree = std::move(newTree);
        plan.keyOps.push_back(std::move(op));
        changed++;
    }
    return changed;
}

void RewriteMountPointsTree(RegTree& tree, const std::string& seed,
                            const std::map<std::wstring, std::wstring>& volumeMap) {
    for (RegTreeValue& v : tree.values) {
        if (v.type != REG_SZ && v.type != REG_EXPAND_SZ && v.type != REG_MULTI_SZ) continue;
        Bytes nd;
        static const std::map<std::wstring, DiskPnpIdentity> kNoDisk;
        if (RewriteRegValueDataForDiskVolume(seed, v.type, v.data, kNoDisk, volumeMap,
                                             true, true, nd)) {
            v.data = std::move(nd);
        }
    }
    std::vector<std::pair<std::wstring, RegTree>> rebuilt;
    rebuilt.reserve(tree.subkeys.size());
    for (auto& child : tree.subkeys) {
        std::wstring newName = RewriteVolumeGuidsInText(child.first, seed, volumeMap, true, true);
        if (newName.empty()) newName = child.first;
        bool collision = false;
        for (const auto& existing : rebuilt) {
            if (_wcsicmp(existing.first.c_str(), newName.c_str()) == 0) {
                collision = true;
                break;
            }
        }
        if (collision) newName = child.first;
        RewriteMountPointsTree(child.second, seed, volumeMap);
        rebuilt.emplace_back(std::move(newName), std::move(child.second));
    }
    tree.subkeys = std::move(rebuilt);
}

void PlanMountPoints2Key(Plan& plan, const std::string& seed,
                         const std::map<std::wstring, std::wstring>& volumeMap,
                         const std::wstring& keyPath) {
    std::vector<RegEnumEntry> values;
    const bool writable = RegKeyWritable(keyPath);
    try { values = RegEnumValues(keyPath); } catch (const std::exception&) {}
    for (const RegEnumEntry& e : values) {
        if (!writable) break;
        if (e.type != REG_SZ && e.type != REG_EXPAND_SZ && e.type != REG_MULTI_SZ) continue;
        Bytes nd;
        static const std::map<std::wstring, DiskPnpIdentity> kNoDisk;
        if (!RewriteRegValueDataForDiskVolume(seed, e.type, e.data, kNoDisk, volumeMap,
                                              true, true, nd)) continue;
        RegValue old;
        old.exists = true;
        old.type = e.type;
        old.data = e.data;
        AddRegChangeFromOld(plan, keyPath, e.name, old, e.type, nd);
    }
    std::vector<std::wstring> subs;
    try { subs = RegEnumSubkeys(keyPath); } catch (const std::exception&) { return; }
    for (const std::wstring& sub : subs) {
        const std::wstring oldPath = keyPath + L"\\" + sub;
        const std::wstring newName = RewriteVolumeGuidsInText(sub, seed, volumeMap, true, true);
        if (!newName.empty() && _wcsicmp(newName.c_str(), sub.c_str()) != 0) {
            const std::wstring newPath = keyPath + L"\\" + newName;
            if (RegKeyExists(newPath)) { PlanMountPoints2Key(plan, seed, volumeMap, oldPath); continue; }
            RegTree oldTree;
            try { oldTree = ReadRegTree(oldPath); } catch (const std::exception&) { continue; }
            RegTree newTree = oldTree;
            RewriteMountPointsTree(newTree, seed, volumeMap);
            KeyOp op;
            op.oldPath = oldPath;
            op.newPath = newPath;
            op.oldExists = true;
            op.oldTree = std::move(oldTree);
            op.newTree = std::move(newTree);
            plan.keyOps.push_back(std::move(op));
        } else {
            PlanMountPoints2Key(plan, seed, volumeMap, oldPath);
        }
    }
}

// Per-user Explorer MountPoints2 MRU keys (HKU\<SID>\...\MountPoints2): rename
// volume-GUID key names to the same derived volume GUIDs as MountedDevices and
// scrub GUID strings in values; journaled as keytree moves/reg records. Only
// currently loaded user hives are covered (unloaded users' hives update at
// next logon/apply; documented residual).
int AddMountPoints2Plan(Plan& plan, const std::string& seed,
                        const std::map<std::wstring, std::wstring>& volumeMap) {
    int changed = 0;
    std::vector<std::wstring> hives;
    try { hives = RegEnumSubkeys(L"HKU"); } catch (const std::exception&) { return 0; }
    for (const std::wstring& hive : hives) {
        if (hive.rfind(L"S-1-", 0) != 0 && _wcsicmp(hive.c_str(), L".DEFAULT") != 0) continue;
        const std::wstring root = L"HKU\\" + hive + L"\\" + kMountPoints2Suffix;
        if (!RegKeyExists(root)) continue;
        const size_t before = plan.regs.size() + plan.keyOps.size();
        PlanMountPoints2Key(plan, seed, volumeMap, root);
        changed += static_cast<int>(plan.regs.size() + plan.keyOps.size() - before);
    }
    return changed;
}


// ---------------------------------------------------------------------------
// HARDWARE\DEVICEMAP\Scsi (EAC/HWID scanners read Identifier + SerialNumber)
// ---------------------------------------------------------------------------
// The SCSI port driver exposes a per-port/bus/target/LUN tree at
// HKLM\HARDWARE\DEVICEMAP\Scsi\Scsi Port N\Scsi Bus N\Target Id N\
// Logical Unit Id N with string Identifier/SerialNumber values (plus numeric
// LUN topology). Values are derived with the same model/serial/path rules as
// Enum\SCSI / USBSTOR and journaled; LUN topology key names are preserved
// (hardware mapping/boot stability).
bool IsGenericDeviceMapIdentifier(const std::string& text) {
    static const char* const kGeneric[] = {
        "disk", "cdrom", "cd-rom", "tape", "scanner", "changer", "worm",
        "comm", "unknown", "storage", "directaccess", "sequential",
        "printer", "processor", "communications"};
    for (const char* g : kGeneric) {
        if (EqualsFoldAscii(text, g)) return true;
    }
    return false;
}

std::string DeriveDeviceMapValue(const std::string& seed, const std::wstring& valueName,
                                 const std::string& input,
                                 const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                                 const std::map<std::wstring, std::wstring>& volumeMap) {
    const std::wstring lower = LowerAscii(valueName);
    const bool isSerial = lower == L"serialnumber";
    const bool isIdentifier = lower.find(L"identifier") != std::wstring::npos ||
                              lower == L"vendorid" || lower == L"productid" ||
                              lower == L"model" || lower == L"devicedesc" ||
                              lower == L"friendlyname";
    if (!isSerial && !isIdentifier) {
        // Other string values: scrub embedded storage paths/volume GUIDs only.
        if (ContainsFold(input, "SCSI\\") || ContainsFold(input, "USBSTOR\\") ||
            input.find('{') != std::string::npos) {
            return RewriteStorageIdentityString(seed, input, diskMap, volumeMap);
        }
        return input;
    }
    if (input.empty()) return input;
    size_t a = 0, b = input.size();
    while (a < b && (input[a] == ' ' || input[a] == '\t' || input[a] == '\0')) a++;
    while (b > a && (input[b - 1] == ' ' || input[b - 1] == '\t' || input[b - 1] == '\0')) b--;
    if (a >= b) {
        if (isSerial) return DerivedStorageSerial(seed, "000000000000");
        return input;
    }
    const std::string core = input.substr(a, b - a);
    const std::string prefix = input.substr(0, a);
    const std::string suffix = input.substr(b);
    std::string repl;
    if (ContainsFold(core, "SCSI\\") || ContainsFold(core, "USBSTOR\\")) {
        repl = RewriteStorageIdentityString(seed, core, diskMap, volumeMap);
    } else if (isSerial) {
        repl = DerivedStorageSerial(seed, core);
        bool printable = true, hasAlnum = false, allSame = true, allZero = true;
        for (size_t i = 0; i < repl.size(); ++i) {
            unsigned char c = static_cast<unsigned char>(repl[i]);
            if (c < 0x20 || c > 0x7E) printable = false;
            if (StorageSerialIsAlnum(repl[i])) hasAlnum = true;
            if (i > 0 && repl[i] != repl[0]) allSame = false;
            if (repl[i] != '0' && repl[i] != ' ') allZero = false;
        }
        if (repl == core || !printable || !hasAlnum || allSame || allZero) {
            repl = DerivedStorageSerial(seed, "000000000000");
        }
    } else if (isIdentifier) {
        if (IsGenericDeviceMapIdentifier(core)) return input;
        std::string mapped;
        for (const auto& kv : diskMap) {
            const DiskPnpIdentity& idn = kv.second;
            if (idn.modelRaw.empty()) continue;
            const bool match =
                (!idn.oldFriendlyRaw.empty() && ContainsFold(core, idn.oldFriendlyRaw.c_str())) ||
                (!idn.oldProductRaw.empty() && ContainsFold(core, idn.oldProductRaw.c_str())) ||
                ContainsFold(core, idn.modelRaw.c_str());
            if (match) { mapped = idn.modelRaw; break; }
        }
        repl = !mapped.empty() ? mapped : DiskProductToken(seed, core);
        if (repl.empty()) return input;
    } else {
        return input;
    }
    if (repl == core) return input;
    return prefix + repl + suffix;
}

int ScrubDeviceMapScsiNode(Plan& plan, const std::string& seed,
                           const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                           const std::map<std::wstring, std::wstring>& volumeMap,
                           const std::wstring& keyPath, int depth) {
    int changed = 0;
    const bool writable = RegKeyWritable(keyPath);
    std::vector<RegEnumEntry> values;
    try { values = RegEnumValues(keyPath); } catch (const std::exception&) {}
    for (const RegEnumEntry& e : values) {
        if (!writable) break;
        if (e.type == REG_SZ || e.type == REG_EXPAND_SZ) {
            const std::wstring oldText = RegStringFromBytes(e.data);
            const std::string oldUtf8 = WideToUtf8(oldText);
            const std::string newUtf8 = DeriveDeviceMapValue(seed, e.name, oldUtf8,
                                                             diskMap, volumeMap);
            if (newUtf8 != oldUtf8) {
                Bytes newData = RegStringBytes(Utf8ToWide(newUtf8));
                RegValue old;
                old.exists = true;
                old.type = e.type;
                old.data = e.data;
                if (AddRegChangeFromOld(plan, keyPath, e.name, old, e.type, newData)) changed++;
            }
        } else if (e.type == REG_MULTI_SZ) {
            Bytes newData;
            if (RewriteRegValueDataForDiskVolume(seed, e.type, e.data, diskMap, volumeMap,
                                                 true, false, newData)) {
                RegValue old;
                old.exists = true;
                old.type = e.type;
                old.data = e.data;
                if (AddRegChangeFromOld(plan, keyPath, e.name, old, e.type, newData)) changed++;
            }
        }
    }
    if (depth > 0) {
        std::vector<std::wstring> subs;
        try { subs = RegEnumSubkeys(keyPath); } catch (const std::exception&) {}
        for (const std::wstring& sub : subs) {
            changed += ScrubDeviceMapScsiNode(plan, seed, diskMap, volumeMap,
                                              keyPath + L"\\" + sub, depth - 1);
        }
    }
    return changed;
}

int AddDeviceMapScsiPlan(Plan& plan, const std::string& seed,
                         const std::map<std::wstring, DiskPnpIdentity>& diskMap,
                         const std::map<std::wstring, std::wstring>& volumeMap) {
    if (!RegKeyExists(kDeviceMapScsiKey)) return 0;
    return ScrubDeviceMapScsiNode(plan, seed, diskMap, volumeMap, kDeviceMapScsiKey, 6);
}

// ---------------------------------------------------------------------------
// nicpnp: network adapter class/Enum registry scrubbing (user-mode, journaled)
// ---------------------------------------------------------------------------
// Network adapters keep their hardware-enumerated PnP instance path
// (PNPDeviceID = Enum\PCI\VEN_...\... or Enum\USB\VID_...\...). Renaming those
// keys breaks driver binding and Windows recreates them at next boot. This
// layer therefore derives the safe registry copies inside the network class
// keys ({4D36E972-...}\####) and matching network PnP device instances:
//   class: DriverDesc, ProviderName, ComponentId, MatchingDeviceId
//   Enum:  DeviceDesc, FriendlyName, Mfg, HardwareID, CompatibleIDs
//   legacy NetworkCards Description
// Key names, NetCfgInstanceId/Linkage/Service/Driver and hardware-enumerated
// Enum paths stay untouched; Control\Network Connection PnpInstanceID and
// network Enum ContainerID safe copies are derived+journaled (v5, including
// the matching Control\DeviceContainers key move when safe).

bool RegTreeDeletable(const std::wstring& subkey);

bool IsCrockfordChar(char c) {
    static const char kAlphabet[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    return std::strchr(kAlphabet, c) != nullptr;
}

bool IsDerivedNicName(const std::string& text) {
    static const char* const kPrefixes[] = {
        "Wireless Network Adapter ", "Ethernet Adapter ",
        "Bluetooth Network Adapter ", "Network Adapter "};
    for (const char* prefix : kPrefixes) {
        const size_t n = std::strlen(prefix);
        if (text.size() != n + 6 || text.compare(0, n, prefix) != 0) continue;
        bool ok = true;
        for (size_t i = n; i < text.size(); ++i) {
            if (!IsCrockfordChar(text[i])) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

std::string DerivedNicName(const std::string& seed, const std::string& orig) {
    if (orig.empty() || IsDerivedNicName(orig)) return orig;
    const char* kind = "Network Adapter";
    if (ContainsFold(orig, "wi-fi") || ContainsFold(orig, "wifi") ||
        ContainsFold(orig, "wireless") || ContainsFold(orig, "802.11") ||
        ContainsFold(orig, "wlan")) {
        kind = "Wireless Network Adapter";
    } else if (ContainsFold(orig, "bluetooth")) {
        kind = "Bluetooth Network Adapter";
    } else if (ContainsFold(orig, "ethernet") || ContainsFold(orig, "gbe") ||
               ContainsFold(orig, "802.3") || ContainsFold(orig, "nic")) {
        kind = "Ethernet Adapter";
    }
    const std::string token = CrockfordToken(seed, "nic-name:" + orig);
    return std::string(kind) + " " + token.substr(0, 6);
}

bool IsDerivedNicVendor(const std::string& text) {
    static const char kPrefix[] = "Network Components ";
    const size_t n = sizeof(kPrefix) - 1;
    if (text.size() != n + 4 || text.compare(0, n, kPrefix) != 0) return false;
    for (size_t i = n; i < text.size(); ++i) {
        if (!IsCrockfordChar(text[i])) return false;
    }
    return true;
}

std::string DerivedNicVendor(const std::string& seed, const std::string& orig) {
    if (orig.empty() || IsDerivedNicVendor(orig)) return orig;
    const std::string token = CrockfordToken(seed, "nic-vendor:" + orig);
    return std::string("Network Components ") + token.substr(0, 4);
}

bool IsHexChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

char LowerAsciiChar(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool PrefixAtFold(const std::string& text, size_t pos, const char* prefix, size_t& len) {
    len = std::strlen(prefix);
    if (pos + len > text.size()) return false;
    for (size_t i = 0; i < len; ++i) {
        if (LowerAsciiChar(text[pos + i]) != LowerAsciiChar(prefix[i])) return false;
    }
    return true;
}

std::string DeriveHexValue(const std::string& seed, const std::string& kind,
                           const std::string& origLower) {
    const size_t nbytes = origLower.size() / 2;
    for (int attempt = 0; attempt < 32; ++attempt) {
        std::string domain = "nicpnp/" + kind + ":" + origLower;
        if (attempt > 0) domain += ":" + std::to_string(attempt);
        Bytes raw = Derive(seed, domain, nbytes);
        const std::string hex = HexEncode(raw);
        bool allZero = true, allF = true;
        for (char c : hex) {
            if (c != '0') allZero = false;
            if (c != 'f') allF = false;
        }
        if (!allZero && !allF && hex != origLower) return hex;
    }
    return HexEncode(Derive(seed, "nicpnp/fallback:" + kind + ":" + origLower, nbytes));
}

std::string HexWithCase(const std::string& lowerHex, bool upper) {
    if (!upper) return lowerHex;
    std::string out = lowerHex;
    for (char& c : out) {
        if (c >= 'a' && c <= 'f') c = static_cast<char>(c - 'a' + 'A');
    }
    return out;
}

bool PrefixCaseUpper(const std::string& text, size_t pos, const char* prefix) {
    for (size_t i = 0; prefix[i] != '\0'; ++i) {
        const char c = text[pos + i];
        if (c >= 'A' && c <= 'Z') return true;
        if (c >= 'a' && c <= 'z') return false;
    }
    return true;
}

void ReplaceIdToken(const std::string& seed, const char* kind, const std::string& tokenHex,
                    bool upper, std::string& out) {
    std::string lower;
    lower.reserve(tokenHex.size());
    for (char c : tokenHex) lower.push_back(LowerAsciiChar(c));
    out += HexWithCase(DeriveHexValue(seed, kind, lower), upper);
}

std::string DerivePnpHardwareId(const std::string& seed, const std::string& orig) {
    static const struct { const char* prefix; const char* kind; size_t hexLen; } kFixed[] = {
        {"VEN_", "ven", 4}, {"VID_", "vid", 4},
        {"DEV_", "dev", 4}, {"PID_", "pid", 4},
        {"SUBSYS_", "subsys", 8}};
    std::string out;
    out.reserve(orig.size());
    size_t i = 0;
    while (i < orig.size()) {
        const bool boundary = (i == 0 || orig[i - 1] == '\\' || orig[i - 1] == '&' || orig[i - 1] == '/');
        bool matched = false;
        if (boundary) {
            for (const auto& spec : kFixed) {
                size_t plen = 0;
                if (!PrefixAtFold(orig, i, spec.prefix, plen)) continue;
                const size_t hstart = i + plen;
                if (hstart + spec.hexLen > orig.size()) continue;
                bool ok = true;
                for (size_t k = 0; k < spec.hexLen; ++k) {
                    if (!IsHexChar(orig[hstart + k])) { ok = false; break; }
                }
                if (!ok) continue;
                if (hstart + spec.hexLen < orig.size() && IsHexChar(orig[hstart + spec.hexLen])) continue;
                out.append(orig, i, plen);
                ReplaceIdToken(seed, spec.kind, orig.substr(hstart, spec.hexLen),
                               PrefixCaseUpper(orig, i, spec.prefix), out);
                i = hstart + spec.hexLen;
                matched = true;
                break;
            }
            if (!matched) {
                size_t plen = 0;
                if (PrefixAtFold(orig, i, "REV_", plen)) {
                    const size_t hstart = i + plen;
                    size_t run = 0;
                    while (hstart + run < orig.size() && IsHexChar(orig[hstart + run]) && run < 8) ++run;
                    if (run >= 2 && (run % 2) == 0 &&
                        (hstart + run == orig.size() || !IsHexChar(orig[hstart + run]))) {
                        out.append(orig, i, plen);
                        ReplaceIdToken(seed, "rev", orig.substr(hstart, run),
                                       PrefixCaseUpper(orig, i, "REV_"), out);
                        i = hstart + run;
                        matched = true;
                    }
                }
            }
        }
        if (!matched) out.push_back(orig[i++]);
    }
    return out;
}

// NetGuid v1 (v5): live/registry network interface + PnP container GUID caches.
// Preimage matches OemCfgNet.h OemCfgNetDeriveGuid and netcfg.ps1
// Get-DerivedNetGuid: "hwidlab/net-guid/v1/<domain>:<origLower>:<seed>".
std::string DeriveNetGuidText(const std::string& seedUtf8, const std::string& domain,
                              const std::string& origText) {
    std::string orig;
    for (char c : origText) {
        if (c == '{' || c == '}' || c == ' ') continue;
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
        orig.push_back(c);
    }
    if (orig.empty()) return origText;
    const Uuid16 raw = DeriveUuid(seedUtf8, "net-guid/v1/" + domain + ":" + orig);
    return FormatUuid(raw, true, true, true);
}

bool IsDerivedNetGuidText(const std::string& text, const std::string& seedUtf8,
                          const std::string& domain) {
    (void)seedUtf8;
    (void)domain;
    if (text.size() != 38 || text.front() != '{' || text.back() != '}') return false;
    return true;
}

bool ParseMultiSz(const Bytes& data, std::vector<std::wstring>& items) {
    items.clear();
    if (data.size() % sizeof(wchar_t) != 0) return false;
    const std::wstring text = BytesToWString(data);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find(L'\0', pos);
        if (end == std::wstring::npos) end = text.size();
        if (end > pos) items.push_back(text.substr(pos, end - pos));
        pos = end + 1;
    }
    return !items.empty();
}

Bytes BuildMultiSz(const std::vector<std::wstring>& items) {
    Bytes out;
    for (const std::wstring& item : items) {
        Bytes b = WStringToBytes(item);
        out.insert(out.end(), b.begin(), b.end());
        out.push_back(0);
        out.push_back(0);
    }
    out.push_back(0);
    out.push_back(0);
    return out;
}

bool TransformNicMultiSz(const std::string& seed, const Bytes& oldData, Bytes& newData) {
    std::vector<std::wstring> items;
    if (!ParseMultiSz(oldData, items)) return false;
    bool changed = false;
    for (std::wstring& item : items) {
        const std::string orig = WideToUtf8(item);
        const std::string derived = DerivePnpHardwareId(seed, orig);
        if (derived != orig) {
            item = Utf8ToWide(derived);
            changed = true;
        }
    }
    if (!changed) return false;
    newData = BuildMultiSz(items);
    return true;
}

struct NicClassEntry {
    std::wstring sub;
    std::wstring path;
    std::wstring origDesc;
    std::wstring origVendor;
    std::string newDesc;
    std::string newVendor;
    bool selected = false;
};

struct NicEnumEntry {
    std::wstring path;
    int classIndex = -1;
};

bool IsNumericSubkey(const std::wstring& s) {
    if (s.empty() || s.size() > 8) return false;
    for (wchar_t c : s) {
        if (c < L'0' || c > L'9') return false;
    }
    return true;
}

bool StartsWithFoldW(const std::wstring& text, const std::wstring& prefix) {
    if (text.size() < prefix.size()) return false;
    return _wcsnicmp(text.c_str(), prefix.c_str(), prefix.size()) == 0;
}

bool LooksLikeHardwareId(const std::string& text) {
    return ContainsFold(text, "pci\\") || ContainsFold(text, "usb\\") ||
           ContainsFold(text, "bth") || ContainsFold(text, "acpi\\");
}

void AddNicPnpPlan(Plan& plan, const std::string& seedUtf8) {
    std::vector<NicClassEntry> classes;
    for (const std::wstring& sub : RegEnumSubkeys(kNetClassRoot)) {
        if (!IsNumericSubkey(sub)) continue;
        NicClassEntry e;
        e.sub = sub;
        e.path = kNetClassRoot + L"\\" + sub;
        RegValue desc = RegQueryValue(e.path, L"DriverDesc");
        if (desc.exists && desc.type == REG_SZ) e.origDesc = RegStringFromBytes(desc.data);
        RegValue vendor = RegQueryValue(e.path, L"ProviderName");
        if (vendor.exists && vendor.type == REG_SZ) e.origVendor = RegStringFromBytes(vendor.data);
        for (const wchar_t* vn : {L"ComponentId", L"MatchingDeviceId"}) {
            RegValue v = RegQueryValue(e.path, vn);
            if (v.exists && v.type == REG_SZ && LooksLikeHardwareId(WideToUtf8(RegStringFromBytes(v.data)))) {
                e.selected = true;
            }
        }
        // Also cover installed network class keys without a hardware-ID token
        // (Bluetooth PAN / virtual / WAN miniports): their DriverDesc and
        // ProviderName are still safe descriptive copies.
        RegValue ncid = RegQueryValue(e.path, L"NetCfgInstanceId");
        if (ncid.exists && ncid.type == REG_SZ) e.selected = true;
        classes.push_back(std::move(e));
    }

    std::vector<NicEnumEntry> enums;
    const std::wstring enumRoot = L"SYSTEM\\CurrentControlSet\\Enum";
    const wchar_t* const kBuses[] = {L"PCI", L"USB", L"BTH", L"BTHENUM", L"BTHLE", L"ACPI"};
    const std::wstring netPrefix = kNetClassGuid + L"\\";
    for (const wchar_t* bus : kBuses) {
        const std::wstring busRoot = enumRoot + L"\\" + bus;
        for (const std::wstring& dev : RegEnumSubkeys(busRoot)) {
            const std::wstring devKey = busRoot + L"\\" + dev;
            for (const std::wstring& inst : RegEnumSubkeys(devKey)) {
                const std::wstring instKey = devKey + L"\\" + inst;
                RegValue cls = RegQueryValue(instKey, L"ClassGUID");
                if (!cls.exists || cls.type != REG_SZ) continue;
                if (_wcsicmp(RegStringFromBytes(cls.data).c_str(), kNetClassGuid.c_str()) != 0) continue;
                NicEnumEntry ee;
                ee.path = instKey;
                RegValue drv = RegQueryValue(instKey, L"Driver");
                if (drv.exists && drv.type == REG_SZ) {
                    const std::wstring drvText = RegStringFromBytes(drv.data);
                    if (StartsWithFoldW(drvText, netPrefix)) {
                        const std::wstring sub = drvText.substr(netPrefix.size());
                        if (sub.find(L'\\') == std::wstring::npos && IsNumericSubkey(sub)) {
                            for (size_t ci = 0; ci < classes.size(); ++ci) {
                                if (_wcsicmp(classes[ci].sub.c_str(), sub.c_str()) == 0) {
                                    ee.classIndex = static_cast<int>(ci);
                                    classes[ci].selected = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                enums.push_back(std::move(ee));
            }
        }
    }

    for (NicClassEntry& e : classes) {
        if (!e.selected) continue;
        if (!e.origDesc.empty()) {
            e.newDesc = DerivedNicName(seedUtf8, WideToUtf8(e.origDesc));
            if (e.newDesc != WideToUtf8(e.origDesc)) {
                AddRegPlan(plan, e.path, L"DriverDesc", e.newDesc);
            }
        }
        if (!e.origVendor.empty()) {
            e.newVendor = DerivedNicVendor(seedUtf8, WideToUtf8(e.origVendor));
            if (e.newVendor != WideToUtf8(e.origVendor)) {
                AddRegPlan(plan, e.path, L"ProviderName", e.newVendor);
            }
        }
        for (const wchar_t* vn : {L"ComponentId", L"MatchingDeviceId"}) {
            RegValue v = RegQueryValue(e.path, vn);
            if (!v.exists || v.type != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(v.data));
            if (orig.empty()) continue;
            const std::string derived = DerivePnpHardwareId(seedUtf8, orig);
            if (derived != orig) AddRegPlan(plan, e.path, vn, derived);
        }
    }

    for (const NicEnumEntry& ee : enums) {
        const NicClassEntry* ce = nullptr;
        if (ee.classIndex >= 0) ce = &classes[static_cast<size_t>(ee.classIndex)];
        RegValue desc = RegQueryValue(ee.path, L"DeviceDesc");
        if (desc.exists && desc.type == REG_SZ) {
            const std::string orig = WideToUtf8(RegStringFromBytes(desc.data));
            if (!orig.empty()) {
                const std::string derived = (ce != nullptr && !ce->newDesc.empty())
                                                ? ce->newDesc
                                                : DerivedNicName(seedUtf8, orig);
                if (derived != orig) AddRegPlan(plan, ee.path, L"DeviceDesc", derived);
            }
        }
        RegValue fn = RegQueryValue(ee.path, L"FriendlyName");
        if (fn.exists && fn.type == REG_SZ) {
            const std::string orig = WideToUtf8(RegStringFromBytes(fn.data));
            if (!orig.empty()) {
                const std::string derived = (ce != nullptr && !ce->newDesc.empty())
                                                ? ce->newDesc
                                                : DerivedNicName(seedUtf8, orig);
                if (derived != orig) AddRegPlan(plan, ee.path, L"FriendlyName", derived);
            }
        }
        RegValue mfg = RegQueryValue(ee.path, L"Mfg");
        if (mfg.exists && mfg.type == REG_SZ) {
            const std::string orig = WideToUtf8(RegStringFromBytes(mfg.data));
            if (!orig.empty()) {
                const std::string derived = (ce != nullptr && !ce->newVendor.empty())
                                                ? ce->newVendor
                                                : DerivedNicVendor(seedUtf8, orig);
                if (derived != orig) AddRegPlan(plan, ee.path, L"Mfg", derived);
            }
        }
        for (const wchar_t* vn : {L"HardwareID", L"CompatibleIDs"}) {
            RegValue v = RegQueryValue(ee.path, vn);
            if (!v.exists) continue;
            if (v.type == REG_MULTI_SZ) {
                Bytes nv;
                if (TransformNicMultiSz(seedUtf8, v.data, nv) && nv != v.data) {
                    AddRegRawPlan(plan, ee.path, vn, REG_MULTI_SZ, nv);
                }
            } else if (v.type == REG_SZ) {
                const std::string orig = WideToUtf8(RegStringFromBytes(v.data));
                if (orig.empty()) continue;
                const std::string derived = DerivePnpHardwareId(seedUtf8, orig);
                if (derived != orig) AddRegPlan(plan, ee.path, vn, derived);
            }
        }
    }

    for (const std::wstring& sub : RegEnumSubkeys(kNetCardsRoot)) {
        const std::wstring path = kNetCardsRoot + L"\\" + sub;
        RegValue desc = RegQueryValue(path, L"Description");
        if (!desc.exists || desc.type != REG_SZ) continue;
        const std::string orig = WideToUtf8(RegStringFromBytes(desc.data));
        if (orig.empty()) continue;
        const std::string derived = DerivedNicName(seedUtf8, orig);
        if (derived != orig) AddRegPlan(plan, path, L"Description", derived);
    }

    // v5: reachable safe PnP identity copies for network interfaces.
    //  * Control\Network\{netclass}\{interfaceGuid}\Connection\PnpInstanceID:
    //    rewrite VEN_/DEV_/SUBSYS_/REV_ (and USB VID_/PID_) tokens with the
    //    same deterministic token derivation as Enum HardwareID copies.
    //  * Enum net instance ContainerID: derive a stable v4 GUID and move the
    //    matching Control\DeviceContainers\{GUID} key tree when present/readable
    //    and target-free (journaled keytree move + value record; restore puts
    //    both back). Unreadable/protected or target-existing containers skip
    //    the value rewrite to avoid a split value/key identity.
    // Interface Guid / NetCfgInstanceId binding keys, Enum instance key paths,
    // PNPDeviceID/PnpInstanceID key names and PCI/USB config space stay as
    // documented kernel/bus residual (renaming breaks driver binding).
    {
        const std::wstring netConnRoot =
            L"SYSTEM\\CurrentControlSet\\Control\\Network\\" + kNetClassGuid;
        for (const std::wstring& gsub : RegEnumSubkeys(netConnRoot)) {
            if (gsub.size() < 3 || gsub.front() != L'{' || gsub.back() != L'}') continue;
            const std::wstring conn = netConnRoot + L"\\" + gsub + L"\\Connection";
            RegValue pnp = RegQueryValue(conn, L"PnpInstanceID");
            if (pnp.exists && pnp.type == REG_SZ) {
                const std::string orig = WideToUtf8(RegStringFromBytes(pnp.data));
                if (!orig.empty()) {
                    const std::string derived = DerivePnpHardwareId(seedUtf8, orig);
                    if (derived != orig) AddRegPlan(plan, conn, L"PnpInstanceID", derived);
                }
            }
        }
        const std::wstring containersRoot =
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceContainers";
        std::vector<std::wstring> plannedContainerMoves;
        for (const NicEnumEntry& ee : enums) {
            RegValue cid = RegQueryValue(ee.path, L"ContainerID");
            if (!cid.exists || cid.type != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(cid.data));
            if (orig.size() != 38 || orig.front() != '{' || orig.back() != '}') continue;
            const std::string derived = DeriveNetGuidText(seedUtf8, "container-id", orig);
            if (derived == orig) continue;
            const std::wstring origKey = containersRoot + L"\\" + AsciiToWide(orig);
            const std::wstring newKey = containersRoot + L"\\" + AsciiToWide(derived);
            bool canMove = true;
            bool alreadyPlanned = false;
            for (const auto& pc : plannedContainerMoves) {
                if (_wcsicmp(pc.c_str(), origKey.c_str()) == 0) { alreadyPlanned = true; break; }
            }
            if (RegKeyExists(origKey)) {
                if (alreadyPlanned) {
                    canMove = true;
                } else if (RegKeyExists(newKey) || !RegTreeDeletable(origKey)) {
                    canMove = false;
                } else {
                    try {
                        RegTree tree = ReadRegTree(origKey);
                        KeyOp op;
                        op.oldPath = origKey;
                        op.newPath = newKey;
                        op.oldExists = true;
                        op.oldTree = tree;
                        op.newTree = tree;
                        plan.keyOps.push_back(std::move(op));
                        plannedContainerMoves.push_back(origKey);
                    } catch (const std::exception&) {
                        canMove = false;
                    }
                }
            }
            if (canMove) AddRegPlan(plan, ee.path, L"ContainerID", derived);
        }
    }
}

bool IsNicPnpSubkey(const std::wstring& subkey) {
    if (StartsWithFoldW(subkey, kNetClassRoot + L"\\") || StartsWithFoldW(subkey, kNetCardsRoot + L"\\")) {
        return true;
    }
    const std::wstring netConnPrefix =
        L"SYSTEM\\CurrentControlSet\\Control\\Network\\" + kNetClassGuid + L"\\";
    if (StartsWithFoldW(subkey, netConnPrefix)) {
        return true;
    }
    const std::wstring enumPrefix = L"SYSTEM\\CurrentControlSet\\Enum\\";
    if (StartsWithFoldW(subkey, enumPrefix)) {
        RegValue cls = RegQueryValue(subkey, L"ClassGUID");
        if (cls.exists && cls.type == REG_SZ &&
            _wcsicmp(RegStringFromBytes(cls.data).c_str(), kNetClassGuid.c_str()) == 0) {
            return true;
        }
    }
    return false;
}

bool FindLinkedNicClassPath(const std::wstring& instKey, std::wstring& classPath) {
    RegValue drv = RegQueryValue(instKey, L"Driver");
    if (!drv.exists || drv.type != REG_SZ) return false;
    const std::wstring drvText = RegStringFromBytes(drv.data);
    const std::wstring prefix = kNetClassGuid + L"\\";
    if (!StartsWithFoldW(drvText, prefix)) return false;
    const std::wstring sub = drvText.substr(prefix.size());
    if (sub.empty() || sub.find(L'\\') != std::wstring::npos || !IsNumericSubkey(sub)) return false;
    classPath = kNetClassRoot + L"\\" + sub;
    return true;
}

// Idempotent boot-time repair: if PnP rewrites a network Enum value back to the
// original after restart, rewrite it from the journal's recorded original.
void ScrubNicPnpFromJournal(const std::string& seedUtf8, const JournalFile& journal, int& updated) {
    for (const JournalRec& rec : journal.recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        if (!IsNicPnpSubkey(rec.a)) continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        const DWORD type = static_cast<DWORD>(typeValue);
        Bytes desired;
        bool haveDesired = false;
        const bool isName = (rec.b == L"DriverDesc" || rec.b == L"DeviceDesc" ||
                             rec.b == L"FriendlyName" || rec.b == L"Description");
        const bool isVendor = (rec.b == L"ProviderName" || rec.b == L"Mfg");
        if (isName || isVendor) {
            if (type != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (orig.empty()) continue;
            std::string derived;
            if (isName) {
                derived = DerivedNicName(seedUtf8, orig);
                if (rec.b == L"DeviceDesc" || rec.b == L"FriendlyName") {
                    std::wstring classPath;
                    if (FindLinkedNicClassPath(rec.a, classPath)) {
                        RegValue cd = RegQueryValue(classPath, L"DriverDesc");
                        if (cd.exists && cd.type == REG_SZ) {
                            const std::string cur = WideToUtf8(RegStringFromBytes(cd.data));
                            if (!cur.empty()) {
                                derived = IsDerivedNicName(cur) ? cur : DerivedNicName(seedUtf8, cur);
                            }
                        }
                    }
                }
            } else {
                derived = DerivedNicVendor(seedUtf8, orig);
                if (rec.b == L"Mfg") {
                    std::wstring classPath;
                    if (FindLinkedNicClassPath(rec.a, classPath)) {
                        RegValue cv = RegQueryValue(classPath, L"ProviderName");
                        if (cv.exists && cv.type == REG_SZ) {
                            const std::string cur = WideToUtf8(RegStringFromBytes(cv.data));
                            if (!cur.empty()) {
                                derived = IsDerivedNicVendor(cur) ? cur : DerivedNicVendor(seedUtf8, cur);
                            }
                        }
                    }
                }
            }
            if (!derived.empty() && derived != orig) {
                desired = RegStringBytes(Utf8ToWide(derived));
                haveDesired = true;
            }
        } else if (rec.b == L"ComponentId" || rec.b == L"MatchingDeviceId") {
            if (type != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (orig.empty()) continue;
            const std::string derived = DerivePnpHardwareId(seedUtf8, orig);
            if (derived != orig) {
                desired = RegStringBytes(Utf8ToWide(derived));
                haveDesired = true;
            }
        } else if (rec.b == L"HardwareID" || rec.b == L"CompatibleIDs") {
            if (type == REG_MULTI_SZ) {
                haveDesired = TransformNicMultiSz(seedUtf8, rec.data, desired);
            } else if (type == REG_SZ) {
                const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
                if (!orig.empty()) {
                    const std::string derived = DerivePnpHardwareId(seedUtf8, orig);
                    if (derived != orig) {
                        desired = RegStringBytes(Utf8ToWide(derived));
                        haveDesired = true;
                    }
                }
            }
        } else if (rec.b == L"PnpInstanceID") {
            if (type != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (orig.empty()) continue;
            const std::string derived = DerivePnpHardwareId(seedUtf8, orig);
            if (derived != orig) {
                desired = RegStringBytes(Utf8ToWide(derived));
                haveDesired = true;
            }
        } else if (rec.b == L"ContainerID") {
            if (type != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (orig.size() != 38 || orig.front() != '{' || orig.back() != '}') continue;
            const std::string derived = DeriveNetGuidText(seedUtf8, "container-id", orig);
            if (derived != orig) {
                desired = RegStringBytes(Utf8ToWide(derived));
                haveDesired = true;
            }
        }
        if (!haveDesired) continue;
        RegValue cur = RegQueryValue(rec.a, rec.b);
        if (cur.exists && cur.type == type && cur.data == desired) continue;
        const bool untouched = !cur.exists || (cur.type == type && cur.data == rec.data);
        if (!untouched) continue;
        RegSetValueData(rec.a, rec.b, type, desired);
        updated++;
    }
}

const wchar_t* const kTpmWmiKey = L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI";
const wchar_t* const kTpmEndorsementKey =
    L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI\\Endorsement";
const wchar_t* const kTpmAdminKey = L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI\\Admin";
const wchar_t* const kTpmCertStores[] = {L"EKCertStore", L"EKCertStoreECC"};
const wchar_t* const kTpmIntermediateCertStore = L"IntermediateCACertStore";
const wchar_t* const kTpmMeasuredBootLogDir = L"C:\\Windows\\Logs\\MeasuredBoot";
// Documented Windows TPM WMI caches (public key/cert/quote caches only).
// OwnerAuth/auth values and Windows Hello NGC credential containers are
// deliberately absent: removing them is destructive (BitLocker/Hello/boot).
const wchar_t* const kTpmIdentityValueNames[] = {L"EKPub"};
const wchar_t* const kTpmAdminCacheValueNames[] = {L"SRKPub", L"WindowsAIKPub",
                                                   L"PlatformQuoteKeys"};
const wchar_t* const kTpmAdminCacheTreeNames[] = {L"SRKPub", L"WindowsAIKPub",
                                                  L"PlatformQuoteKeys"};

bool IsTpmSensitivePath(const std::wstring& path) {
    const std::wstring prefix = kTpmWmiKey;
    if (path.size() < prefix.size() ||
        _wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) != 0) {
        return false;
    }
    return path.size() == prefix.size() || path[prefix.size()] == L'\\';
}

bool IsTpmSensitiveFilePath(const std::wstring& path) {
    const std::wstring prefix = std::wstring(kTpmMeasuredBootLogDir) + L"\\";
    if (path.size() <= prefix.size() || _wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) != 0) {
        return false;
    }
    const std::wstring leaf = path.substr(prefix.size());
    if (leaf == L"." || leaf == L"..") return false;
    return leaf.find_first_of(L"\\/") == std::wstring::npos;
}

bool IsTpmIdentityCacheValueName(const std::wstring& name) {
    for (const wchar_t* known : kTpmIdentityValueNames) {
        if (_wcsicmp(name.c_str(), known) == 0) return true;
    }
    return false;
}

bool IsTpmAdminCacheValueName(const std::wstring& name) {
    for (const wchar_t* known : kTpmAdminCacheValueNames) {
        if (_wcsicmp(name.c_str(), known) == 0) return true;
    }
    return false;
}

bool IsTpmAdminCacheTreeName(const std::wstring& name) {
    for (const wchar_t* known : kTpmAdminCacheTreeNames) {
        if (_wcsicmp(name.c_str(), known) == 0) return true;
    }
    return false;
}

std::wstring TpmCertCachePath(const wchar_t* store) {
    return std::wstring(kTpmEndorsementKey) + L"\\" + store + L"\\Certificates";
}

std::wstring TpmAdminCertCachePath(const wchar_t* store) {
    return std::wstring(kTpmAdminKey) + L"\\" + store + L"\\Certificates";
}

bool JournalTpmLayerActive(const JournalFile& journal) {
    if (journal.tpmLayerKnown) return journal.tpmLayerActive;
    // Legacy journals (pre-4.5.19) have no TPM marker: infer from Endorsement
    // cache records only, so a legacy --skip-tpm journal with no TPM records
    // stays untouched by scrub-net.
    for (const JournalRec& rec : journal.recs) {
        if ((rec.kind == RecKind::Reg || rec.kind == RecKind::KeyTree) &&
            IsTpmSensitivePath(rec.a)) {
            return true;
        }
        if (rec.kind == RecKind::File && IsTpmSensitiveFilePath(rec.a)) {
            return true;
        }
    }
    return false;
}

bool RegTreeDeletable(const std::wstring& subkey) {
    HKEY key = nullptr;
    LONG rc = OpenHklm(&key, subkey, KEY_READ | DELETE);
    if (rc != ERROR_SUCCESS) return false;
    RegCloseKey(key);
    return true;
}

// TPM EK/TPM2 identity is hardware-backed: user-mode cannot derive or alter the
// EK key pair, TPM NV EK certificates, AIK/SRK or owner/endorsement auth without
// dangerous TPM command tampering (which this tool never does). The safe
// mitigation in this architecture is to scrub Windows registry/measured-boot
// caches journaled for restore: Endorsement EK leaf certs + EKPub, Admin
// SRKPub/WindowsAIKPub/PlatformQuoteKeys + IntermediateCACertStore certs, and
// C:\Windows\Logs\MeasuredBoot\*.log files. The same plan is a clean no-op
// when TPM is absent/disabled or keys are missing, and still removes stale
// caches/logs when the TPM device/service is absent. OwnerAuth/auth values,
// Windows Hello NGC containers, BitLocker keys and root CA stores are left
// untouched. The OS TPM service may repopulate caches from hardware after
// boot; scrub-net re-scrubs them idempotently.
bool AddTpmKeyTreeDeletePlan(Plan& plan, const std::wstring& path) {
    try {
        if (!RegKeyExists(path)) return false;
        if (!RegTreeDeletable(path)) {
            plan.tpmSkipped++;
            return false;
        }
        RegTree tree = ReadRegTree(path);
        KeyOp op;
        op.oldPath = path;
        op.newPath = path;
        op.oldExists = true;
        op.remove = true;
        op.oldTree = std::move(tree);
        plan.keyOps.push_back(std::move(op));
        return true;
    } catch (const std::exception&) {
        plan.tpmSkipped++;
        return false;
    }
}

void AddTpmMeasuredBootLogPlan(Plan& plan) {
    WIN32_FIND_DATAW fd{};
    const std::wstring dir = kTpmMeasuredBootLogDir;
    const std::wstring pattern = dir + L"\\*.log";
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::wstring path = dir + L"\\" + fd.cFileName;
        Bytes data;
        try {
            if (!ReadFileBytes(path, data, 8u * 1024u * 1024u)) {
                plan.tpmSkipped++;
                continue;
            }
        } catch (const std::exception&) {
            plan.tpmSkipped++;
            continue;
        }
        FileChange fc;
        fc.path = path;
        fc.oldExists = true;
        fc.oldData = std::move(data);
        fc.remove = true;
        plan.files.push_back(std::move(fc));
        plan.tpmMeasuredLogs++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void AddTpmPlan(Plan& plan) {
    bool endorsementExists = false;
    try {
        endorsementExists = RegKeyExists(kTpmEndorsementKey);
    } catch (const std::exception&) {
        plan.tpmSkipped++;
    }
    if (endorsementExists) {
        // Remove cached EK public key value(s) when the key is writable.
        for (const wchar_t* valueName : kTpmIdentityValueNames) {
            try {
                RegValue v = RegQueryValue(kTpmEndorsementKey, valueName);
                if (!v.exists) continue;
                if (RegKeyWritable(kTpmEndorsementKey)) {
                    AddRegDeletePlan(plan, kTpmEndorsementKey, valueName);
                    if (_wcsicmp(valueName, L"EKPub") == 0) plan.tpmEkPubPlanned = true;
                } else {
                    plan.tpmSkipped++;
                }
            } catch (const std::exception&) {
                plan.tpmSkipped++;
            }
        }
        // Remove cached leaf EK certificate entries (subkey names are
        // hardware-bound thumbprints; whole subkeys are journaled/restored).
        for (const wchar_t* store : kTpmCertStores) {
            const std::wstring certs = TpmCertCachePath(store);
            std::vector<std::wstring> entries;
            try {
                entries = RegEnumSubkeys(certs);
            } catch (const std::exception&) {
                plan.tpmSkipped++;
                continue;
            }
            for (const std::wstring& thumb : entries) {
                const std::wstring path = certs + L"\\" + thumb;
                try {
                    if (!RegTreeDeletable(path)) {
                        plan.tpmSkipped++;
                        continue;
                    }
                    RegTree tree = ReadRegTree(path);
                    KeyOp op;
                    op.oldPath = path;
                    op.newPath = path;
                    op.oldExists = true;
                    op.remove = true;
                    op.oldTree = std::move(tree);
                    plan.keyOps.push_back(std::move(op));
                    plan.tpmEkCertEntries++;
                } catch (const std::exception&) {
                    plan.tpmSkipped++;
                }
            }
        }
    }
    bool adminExists = false;
    try {
        adminExists = RegKeyExists(kTpmAdminKey);
    } catch (const std::exception&) {
        plan.tpmSkipped++;
    }
    if (adminExists) {
        // Admin caches: SRKPub/WindowsAIKPub/PlatformQuoteKeys may appear as
        // values or subkeys across Windows builds; cover both journaledly.
        for (const wchar_t* valueName : kTpmAdminCacheValueNames) {
            try {
                RegValue v = RegQueryValue(kTpmAdminKey, valueName);
                if (!v.exists) continue;
                if (RegKeyWritable(kTpmAdminKey)) {
                    AddRegDeletePlan(plan, kTpmAdminKey, valueName);
                    plan.tpmAdminCaches++;
                } else {
                    plan.tpmSkipped++;
                }
            } catch (const std::exception&) {
                plan.tpmSkipped++;
            }
        }
        for (const wchar_t* treeName : kTpmAdminCacheTreeNames) {
            const std::wstring path = std::wstring(kTpmAdminKey) + L"\\" + treeName;
            if (AddTpmKeyTreeDeletePlan(plan, path)) plan.tpmAdminCaches++;
        }
        const std::wstring certs = TpmAdminCertCachePath(kTpmIntermediateCertStore);
        std::vector<std::wstring> entries;
        try {
            entries = RegEnumSubkeys(certs);
        } catch (const std::exception&) {
            plan.tpmSkipped++;
            entries.clear();
        }
        for (const std::wstring& thumb : entries) {
            const std::wstring path = certs + L"\\" + thumb;
            if (AddTpmKeyTreeDeletePlan(plan, path)) plan.tpmAdminCaches++;
        }
    }
    AddTpmMeasuredBootLogPlan(plan);
}

struct TpmScrubResult {
    int certEntriesRemoved = 0;
    int identityValuesRemoved = 0;
    int adminValuesRemoved = 0;
    int adminTreesRemoved = 0;
    int measuredLogsRemoved = 0;
    int skipped = 0;
    int failed = 0;
};

int ScrubTpmMeasuredBootLogs(int* skipped, int* failed) {
    int removed = 0;
    WIN32_FIND_DATAW fd{};
    const std::wstring dir = kTpmMeasuredBootLogDir;
    const std::wstring pattern = dir + L"\\*.log";
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::wstring path = dir + L"\\" + fd.cFileName;
        if (!DeleteFileW(path.c_str())) {
            DWORD err = GetLastError();
            if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) (*failed)++;
            continue;
        }
        removed++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    (void)skipped;
    return removed;
}

void ScrubTpmValuesIfPresent(const std::wstring& key, const wchar_t* const* names, size_t count,
                             int* removed, int* skipped, int* failed) {
    try {
        if (!RegKeyExists(key)) return;
    } catch (const std::exception&) {
        (*skipped)++;
        return;
    }
    for (size_t i = 0; i < count; ++i) {
        try {
            RegValue v = RegQueryValue(key, names[i]);
            if (!v.exists) continue;
            if (!RegKeyWritable(key)) {
                (*skipped)++;
                continue;
            }
            if (RegDeleteValueIfExists(key, names[i])) (*removed)++;
        } catch (const std::exception&) {
            (*failed)++;
        }
    }
}

void ScrubTpmChildTreesIfPresent(const std::wstring& parent, int* removed, int* skipped, int* failed) {
    std::vector<std::wstring> entries;
    try {
        entries = RegEnumSubkeys(parent);
    } catch (const std::exception&) {
        (*skipped)++;
        return;
    }
    for (const std::wstring& child : entries) {
        const std::wstring path = parent + L"\\" + child;
        try {
            if (!RegTreeDeletable(path)) {
                (*skipped)++;
                continue;
            }
            DeleteRegKeyTree(path);
            (*removed)++;
        } catch (const std::exception&) {
            (*failed)++;
        }
    }
}

void ScrubTpmExactTreeIfPresent(const std::wstring& path, int* removed, int* skipped, int* failed) {
    try {
        if (!RegKeyExists(path)) return;
        if (!RegTreeDeletable(path)) {
            (*skipped)++;
            return;
        }
        DeleteRegKeyTree(path);
        (*removed)++;
    } catch (const std::exception&) {
        (*failed)++;
    }
}

// Boot-time re-scrub of Windows TPM registry/measured-boot caches (called by
// scrub-net when the journal says the TPM layer was active). Idempotent, never
// issues TPM/TBS commands, and cleanly reports zeros when TPM is disabled or
// missing. Journaled originals remain untouched so `restore` still brings the
// apply-time values back.
TpmScrubResult ScrubTpmCaches() {
    TpmScrubResult result;
    ScrubTpmValuesIfPresent(kTpmEndorsementKey, kTpmIdentityValueNames,
                            sizeof(kTpmIdentityValueNames) / sizeof(kTpmIdentityValueNames[0]),
                            &result.identityValuesRemoved, &result.skipped, &result.failed);
    for (const wchar_t* store : kTpmCertStores) {
        ScrubTpmChildTreesIfPresent(TpmCertCachePath(store), &result.certEntriesRemoved,
                                    &result.skipped, &result.failed);
    }
    ScrubTpmValuesIfPresent(kTpmAdminKey, kTpmAdminCacheValueNames,
                            sizeof(kTpmAdminCacheValueNames) / sizeof(kTpmAdminCacheValueNames[0]),
                            &result.adminValuesRemoved, &result.skipped, &result.failed);
    for (const wchar_t* treeName : kTpmAdminCacheTreeNames) {
        ScrubTpmExactTreeIfPresent(std::wstring(kTpmAdminKey) + L"\\" + treeName,
                                   &result.adminTreesRemoved, &result.skipped, &result.failed);
    }
    ScrubTpmChildTreesIfPresent(TpmAdminCertCachePath(kTpmIntermediateCertStore),
                                &result.adminTreesRemoved, &result.skipped, &result.failed);
    result.measuredLogsRemoved = ScrubTpmMeasuredBootLogs(&result.skipped, &result.failed);
    return result;
}

// Journaled derivation/scrub of cached OEM IDs and firmware UUID copies that
// Windows keeps outside the live SMBIOS/WMI views. Only existing REG_SZ values
// that exactly match the current firmware string are rewritten, with the same
// pattern/UUID derivation the UEFI loader will apply to the SMBIOS table.
// Volatile kernel cache keys we do not understand (HKLM\HARDWARE\ACPI, Enum\ACPI)
// are deliberately left alone; see docs/v2-roadmap.md residual.
void AddSmbiosOemCachePlan(Plan& plan, const std::string& seedUtf8,
                           const SmbiosIdentity& id) {
    if (!id.hasType0 && !id.hasType1 && !id.hasType2 && !id.hasType3) return;

    auto deriveField = [&](const std::string& orig, const std::string& domain, bool family) {
        return DeriveSmbiosField(seedUtf8, domain, 0, orig, family);
    };
    const std::string sysMfg = deriveField(id.manufacturer, "system-manufacturer", false);
    const std::string sysProduct = deriveField(id.product, "system-product", false);
    const std::string sysVersion = deriveField(id.version, "system-version", false);
    const std::string sysSerial = deriveField(id.serial, "system-serial", false);
    const std::string sysSku = deriveField(id.sku, "system-sku", false);
    const std::string sysFamily = deriveField(id.family, "system-family", true);
    const std::string biosVendor = deriveField(id.biosVendor, "bios-vendor", false);
    const std::string biosVersion = deriveField(id.biosVersion, "bios-version", false);
    const std::string biosDate = DeriveSmbiosDateField(seedUtf8, id.biosDate, 0);
    const std::string boardMfg = deriveField(id.boardManufacturer, "baseboard-manufacturer", false);
    const std::string boardProduct = deriveField(id.boardProduct, "baseboard-product", false);
    const std::string boardVersion = deriveField(id.boardVersion, "baseboard-version", false);
    const std::string boardSerial = deriveField(id.boardSerial, "baseboard-serial", false);
    const std::string boardAsset = deriveField(id.boardAsset, "baseboard-asset", false);
    const std::string chassisMfg =
        deriveField(id.chassisManufacturer, "chassis-manufacturer", false);
    const std::string chassisVersion = deriveField(id.chassisVersion, "chassis-version", false);
    const std::string chassisSerial = DeriveSmbiosChassisSerialAt(seedUtf8, id.chassisSerial, 0);
    const std::string chassisAsset = deriveField(id.chassisAsset, "chassis-asset", false);
    const Uuid16 sysUuid = DeriveSmbiosUuid(seedUtf8, "system-uuid", id.uuidStd);

    auto planCopy = [&](const std::wstring& key, const std::wstring& name,
                        const std::string& orig, const std::string& derived,
                        bool allowPlaceholderOrig = false) {
        if (orig.empty() || derived.empty() || orig == derived) return;
        if (!allowPlaceholderOrig && IsSmbiosPlaceholder(orig)) return;
        RegValue v;
        try { v = RegQueryValue(key, name); } catch (const std::exception&) { return; }
        if (!v.exists || v.type != REG_SZ) return;
        if (WideToUtf8(RegStringFromBytes(v.data)) != orig) return;
        if (!RegKeyWritable(key)) return;
        AddRegPlan(plan, key, name, derived);
    };
    auto planUuid = [&](const std::wstring& key, const std::wstring& name,
                        const std::string& origUuid) {
        if (origUuid.empty()) return;
        RegValue v;
        try { v = RegQueryValue(key, name); } catch (const std::exception&) { return; }
        if (!v.exists || v.type != REG_SZ) return;
        const std::wstring cur = RegStringFromBytes(v.data);
        std::wstring trimmed = cur;
        if (!trimmed.empty() && trimmed.front() == L'{' && trimmed.back() == L'}')
            trimmed = trimmed.substr(1, trimmed.size() - 2);
        const std::wstring origW = AsciiToWide(origUuid);
        if (_wcsicmp(trimmed.c_str(), origW.c_str()) != 0) return;
        if (!RegKeyWritable(key)) return;
        const bool braces = !cur.empty() && cur.front() == L'{' && cur.back() == L'}';
        bool hasLower = false;
        for (wchar_t c : cur) {
            if (c >= L'a' && c <= L'f') { hasLower = true; break; }
        }
        const std::string derived = FormatUuid(sysUuid, braces, !hasLower, false);
        if (WideToUtf8(cur) != derived) AddRegPlan(plan, key, name, derived);
    };

    const std::wstring si = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
    planCopy(si, L"SystemManufacturer", id.manufacturer, sysMfg);
    planCopy(si, L"SystemProductName", id.product, sysProduct);
    planCopy(si, L"SystemVersion", id.version, sysVersion);
    planCopy(si, L"SystemSerialNumber", id.serial, sysSerial);
    planCopy(si, L"SerialNumber", id.serial, sysSerial);
    planCopy(si, L"SystemSKU", id.sku, sysSku);
    planCopy(si, L"SystemFamily", id.family, sysFamily);
    planCopy(si, L"BIOSVendor", id.biosVendor, biosVendor);
    planCopy(si, L"BIOSVersion", id.biosVersion, biosVersion);
    planCopy(si, L"BIOSReleaseDate", id.biosDate, biosDate);
    planCopy(si, L"BaseBoardManufacturer", id.boardManufacturer, boardMfg);
    planCopy(si, L"BaseBoardProduct", id.boardProduct, boardProduct);
    planCopy(si, L"BaseBoardVersion", id.boardVersion, boardVersion);
    planCopy(si, L"BaseBoardSerialNumber", id.boardSerial, boardSerial);
    planCopy(si, L"BaseBoardAssetTag", id.boardAsset, boardAsset);
    planCopy(si, L"ChassisManufacturer", id.chassisManufacturer, chassisMfg);
    planCopy(si, L"ChassisVersion", id.chassisVersion, chassisVersion);
    planCopy(si, L"ChassisSerialNumber", id.chassisSerial, chassisSerial, true);
    planCopy(si, L"ChassisAssetTag", id.chassisAsset, chassisAsset);
    planUuid(si, L"SystemUUID", id.uuid);
    planUuid(si, L"UUID", id.uuid);

    const std::wstring hc = L"SYSTEM\\HardwareConfig\\Current";
    planCopy(hc, L"SystemManufacturer", id.manufacturer, sysMfg);
    planCopy(hc, L"SystemProductName", id.product, sysProduct);
    planCopy(hc, L"SystemVersion", id.version, sysVersion);
    planCopy(hc, L"SystemSerialNumber", id.serial, sysSerial);
    planCopy(hc, L"SystemSKU", id.sku, sysSku);
    planCopy(hc, L"SystemFamily", id.family, sysFamily);
    planCopy(hc, L"BIOSVendor", id.biosVendor, biosVendor);
    planCopy(hc, L"BIOSVersion", id.biosVersion, biosVersion);
    planCopy(hc, L"BIOSReleaseDate", id.biosDate, biosDate);
    planCopy(hc, L"BaseBoardManufacturer", id.boardManufacturer, boardMfg);
    planCopy(hc, L"BaseBoardProduct", id.boardProduct, boardProduct);
    planCopy(hc, L"BaseBoardVersion", id.boardVersion, boardVersion);
    planCopy(hc, L"BaseBoardSerialNumber", id.boardSerial, boardSerial);
    planCopy(hc, L"BaseBoardAssetTag", id.boardAsset, boardAsset);
    planCopy(hc, L"ChassisManufacturer", id.chassisManufacturer, chassisMfg);
    planCopy(hc, L"ChassisVersion", id.chassisVersion, chassisVersion);
    planCopy(hc, L"ChassisSerialNumber", id.chassisSerial, chassisSerial, true);
    planCopy(hc, L"ChassisAssetTag", id.chassisAsset, chassisAsset);
    planUuid(hc, L"SystemUUID", id.uuid);

    const std::wstring hb = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    planCopy(hb, L"SystemManufacturer", id.manufacturer, sysMfg);
    planCopy(hb, L"SystemProductName", id.product, sysProduct);
    planCopy(hb, L"SystemVersion", id.version, sysVersion);
    planCopy(hb, L"SystemSerialNumber", id.serial, sysSerial);
    planCopy(hb, L"SystemSKU", id.sku, sysSku);
    planCopy(hb, L"SystemFamily", id.family, sysFamily);
    planCopy(hb, L"BIOSVendor", id.biosVendor, biosVendor);
    planCopy(hb, L"BIOSVersion", id.biosVersion, biosVersion);
    planCopy(hb, L"BIOSReleaseDate", id.biosDate, biosDate);
    planCopy(hb, L"BaseBoardManufacturer", id.boardManufacturer, boardMfg);
    planCopy(hb, L"BaseBoardProduct", id.boardProduct, boardProduct);
    planCopy(hb, L"BaseBoardVersion", id.boardVersion, boardVersion);
    planCopy(hb, L"BaseBoardSerialNumber", id.boardSerial, boardSerial);
    planCopy(hb, L"BaseBoardAssetTag", id.boardAsset, boardAsset);
    planCopy(hb, L"ChassisManufacturer", id.chassisManufacturer, chassisMfg);
    planCopy(hb, L"ChassisVersion", id.chassisVersion, chassisVersion);
    planCopy(hb, L"ChassisSerialNumber", id.chassisSerial, chassisSerial, true);
    planCopy(hb, L"ChassisAssetTag", id.chassisAsset, chassisAsset);
    planUuid(hb, L"SystemUUID", id.uuid);

    // CHID cache values are computed from SMBIOS; drop them journaled so they
    // are regenerated from the patched table after reboot.
    if (RegKeyWritable(si)) {
        AddRegDeletePlan(plan, si, L"ComputerHardwareIds");
        AddRegDeletePlan(plan, si, L"ComputerHardwareId");
    }
    // Secure Boot servicing cache retains the old SKU/family in DeviceAttributes.
    const std::wstring sbKey =
        L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\Servicing\\DeviceAttributes";
    if (RegKeyWritable(sbKey)) {
        AddRegDeletePlan(plan, sbKey, L"OEMModelSKU");
        AddRegDeletePlan(plan, sbKey, L"OEMModelSystemFamily");
    }
}

// Read the live raw SMBIOS table blob (RawSMBIOSData: 8-byte header + table).
bool ReadLiveSmbiosRaw(Bytes& out, std::string& reason) {
    DWORD need = GetSystemFirmwareTable('RSMB', 0, nullptr, 0);
    if (need < 8) { reason = "raw_unavailable"; return false; }
    out.assign(need, 0);
    const DWORD got = GetSystemFirmwareTable('RSMB', 0, out.data(), need);
    if (got < 8 || got > need) {
        out.clear();
        reason = "raw_read_failed";
        return false;
    }
    out.resize(got);
    return true;
}

// Choose which blob to derive from. Inspect both RSMB and the mssmbios cache:
// if both exist and differ, skip safely (never overwrite an unrelated refresh);
// if the cache is absent/non-binary while raw is present, skip (nothing to
// journal/rewrite); if raw is unavailable, fall back to the cache blob.
bool ChooseSmbiosCacheSource(bool haveRaw, const Bytes& raw, bool cachePresent,
                             bool cacheBinary, const Bytes& cache, Bytes& source,
                             std::string& reason) {
    source.clear();
    // Prefer the mssmbios registry cache as the single validated source: it is
    // the blob we rewrite/journal, and after a restore-without-reboot it still
    // holds the original identity while live RSMB may hold the previous seed's
    // UEFI-derived table. Raw/cache dynamic differences must not split-brain
    // the identity used for live cache and OEM/registry caches.
    if (cachePresent && cacheBinary && !cache.empty()) {
        source = cache;
        reason = haveRaw ? "cache_source" : "cache_source_no_raw";
        return true;
    }
    if (haveRaw && !raw.empty()) {
        source = raw;
        reason = cachePresent ? "cache_type_unsupported" : "cache_absent";
        return true;
    }
    reason = cachePresent ? "cache_type_unsupported" : "cache_absent";
    return false;
}

struct SmbiosPlanSource {
    bool ok = false;
    bool cacheUsable = false;
    Bytes blob;
    SmbiosIdentity identity;
    std::string reason;
};

SmbiosPlanSource ReadSmbiosPlanSource() {
    SmbiosPlanSource res;
    Bytes raw;
    std::string rawReason;
    const bool haveRaw = ReadLiveSmbiosRaw(raw, rawReason);
    bool cachePresent = false, cacheBinary = false;
    Bytes cache;
    try {
        RegValue cur = RegQueryValue(kMssmbiosDataKey, kMssmbiosDataValue);
        if (cur.exists) {
            cachePresent = true;
            cacheBinary = cur.type == REG_BINARY;
            if (cacheBinary) cache = std::move(cur.data);
        }
    } catch (const std::exception&) {
        cachePresent = false;
        cacheBinary = false;
        cache.clear();
    }
    Bytes source;
    if (!ChooseSmbiosCacheSource(haveRaw, raw, cachePresent, cacheBinary, cache, source,
                                 res.reason)) {
        return res;
    }
    res.blob = source;
    res.identity = ParseSmbiosIdentityBlob(res.blob);
    res.ok = true;
    res.cacheUsable = cachePresent && cacheBinary && !cache.empty() &&
                      RegKeyWritable(kMssmbiosDataKey);
    return res;
}

enum class SmbiosCacheScrubAction { AlreadyDerived, WriteDerived, SkipUnrelated };

SmbiosCacheScrubAction DecideSmbiosCacheScrub(const Bytes& original, const Bytes& derived,
                                              const Bytes& current) {
    if (current == derived) return SmbiosCacheScrubAction::AlreadyDerived;
    if (current == original) return SmbiosCacheScrubAction::WriteDerived;
    return SmbiosCacheScrubAction::SkipUnrelated;
}

// Immediate SMBIOS cache patch: Windows exposes SMBIOS through mssmbios\Data\
// SMBiosData (and GetSystemFirmwareTable RSMB). Rewrite the same fields the
// UEFI loader patches so WMI/RSMB reflect the derived values without waiting
// for reboot; journal the exact original blob (AddRegBinaryPlan) so restore
// writes it back byte-for-byte. Malformed/unsupported/mismatched tables are a
// safe no-op with a short diagnostic (no raw identifiers printed).
void AddSmbiosLiveCachePlan(Plan& plan, const std::string& seedUtf8, const Bytes& source) {
    if (!RegKeyWritable(kMssmbiosDataKey)) {
        Print(L"smbios cache: skipped (cache not writable)");
        return;
    }
    RegValue cur;
    try {
        cur = RegQueryValue(kMssmbiosDataKey, kMssmbiosDataValue);
    } catch (const std::exception&) {
        Print(L"smbios cache: skipped (cache read error)");
        return;
    }
    if (!cur.exists || cur.type != REG_BINARY || cur.data.empty()) {
        Print(L"smbios cache: skipped (cache absent or not binary)");
        return;
    }
    Bytes derived;
    SmbiosTablePatchInfo info;
    if (!BuildDerivedSmbiosTable(seedUtf8, source, derived, &info)) {
        Print(L"smbios cache: skipped (unsupported table: " + Utf8ToWide(info.reason) + L")");
        return;
    }
    if (!info.changed || derived == cur.data) {
        Print(L"smbios cache: unchanged (applied=" + std::to_wstring(info.applied) +
              L" skipped=" + std::to_wstring(info.skipped) +
              L"; firmware raw table still original until UEFI reboot)");
        return;
    }
    AddRegBinaryPlan(plan, kMssmbiosDataKey, kMssmbiosDataValue, derived);
    Print(L"smbios cache: live SMBiosData rewritten (applied=" +
          std::to_wstring(info.applied) + L" skipped=" + std::to_wstring(info.skipped) +
          L"; original blob journaled; firmware raw table still original until UEFI reboot)");
}

Plan BuildPlan(const ApplyOptions& options, const std::wstring& seed) {
    Plan plan;
    const std::string seedUtf8 = WideToUtf8(seed);
    const Mac6 arpSpoofMac = DeriveMac(seedUtf8);

    if (!options.skipRegistry && !options.skipNetProf) {
        AddNetProfilePlan(plan, seedUtf8, arpSpoofMac);
    }
    if (!options.skipRegistry && !options.skipTpm) {
        AddTpmPlan(plan);
    }

    if (!options.skipRegistry) {
        AddRegPlan(plan, kMachineGuidKey, kMachineGuidName,
                   FormatUuid(DeriveUuid(seedUtf8, "machine-guid"), false, false, true));
        bool anyProfile = false;
        for (const std::wstring& sub : RegEnumSubkeys(kHwProfilesKey)) {
            const std::wstring full = std::wstring(kHwProfilesKey) + L"\\" + sub;
            RegValue probe = RegQueryValue(full, kHwProfileGuidName);
            if (!probe.exists) continue;
            AddRegPlan(plan, full, kHwProfileGuidName,
                       FormatUuid(DeriveUuid(seedUtf8, "hwprofile:" + WideToUtf8(sub)), true, false, true));
            anyProfile = true;
        }
        if (!anyProfile) {
            throw AppError("no HwProfileGuid value found under HKLM\\" +
                           WideToUtf8(kHwProfilesKey) + " (registry layer cannot be planned)");
        }
        const std::string newTelemetry =
            FormatUuid(DeriveUuid(seedUtf8, "telemetry-machine-id"), true, true, true);
        RegValue sqm = RegQueryValue(kSqmKey, kSqmMachineIdName);
        if (sqm.exists) {
            AddRegPlan(plan, kSqmKey, kSqmMachineIdName, newTelemetry);
        }
        // Windows install-time network/update identifiers (B6/B12): DHCPv6 DUID
        // and the Windows Update client id. Per-interface DUID copies are also
        // scrubbed if present (Windows normally keeps only the global value).
        // Persistent static DNS domain/search-list values are journaled here;
        // DHCP/DHCPv6 volatile caches are scrubbed idempotently by scrub-net.
        {
            RegValue duid = RegQueryValue(kTcpip6ParametersKey, L"Dhcpv6DUID");
            if (duid.exists && duid.type == REG_BINARY && duid.data.size() >= 10 && duid.data.size() <= 64) {
                Bytes nd = DeriveDhcpv6Duid(seedUtf8, duid.data.size());
                if (nd != duid.data) AddRegBinaryPlan(plan, kTcpip6ParametersKey, L"Dhcpv6DUID", nd);
            }
            for (const std::wstring& iface : RegEnumSubkeys(kTcpip6InterfacesKey)) {
                const std::wstring path = std::wstring(kTcpip6InterfacesKey) + L"\\" + iface;
                RegValue idu = RegQueryValue(path, L"Dhcpv6DUID");
                if (idu.exists && idu.type == REG_BINARY && idu.data.size() >= 10 && idu.data.size() <= 64) {
                    Bytes nd = DeriveDhcpv6Duid(seedUtf8, idu.data.size());
                    if (nd != idu.data) AddRegBinaryPlan(plan, path, L"Dhcpv6DUID", nd);
                }
            }
            AddStaticDnsSuffixPlan(plan, seedUtf8);
        }
        // NIC class keys keep the original hardware MAC in
        // Ndi\Params\NetworkAddress\default unless netcfg re-syncs it (or an
        // older build left a stale original/previous-seed value there). Keep it
        // aligned with the active spoofed NetworkAddress value (journaled).
        for (const std::wstring& sub : RegEnumSubkeys(kNetClassRoot)) {
            if (!IsNumericSubkey(sub)) continue; // skip Configuration/Properties (ACL-protected)
            const std::wstring clsKey = std::wstring(kNetClassRoot) + L"\\" + sub;
            RegValue na = RegQueryValue(clsKey, L"NetworkAddress");
            if (!na.exists || na.type != REG_SZ) continue;
            const std::wstring spoof = RegStringFromBytes(na.data);
            if (spoof.empty()) continue;
            const std::wstring paramKey = clsKey + L"\\Ndi\\Params\\NetworkAddress";
            RegValue def = RegQueryValue(paramKey, L"default");
            if (def.exists && def.type == REG_SZ) {
                if (_wcsicmp(RegStringFromBytes(def.data).c_str(), spoof.c_str()) != 0) {
                    AddRegPlan(plan, paramKey, L"default", WideToUtf8(spoof));
                }
            }
        }
        {
            for (const wchar_t* wu : {kWindowsUpdateKey, kWindowsUpdateWowKey}) {
                RegValue sus = RegQueryValue(wu, L"SusClientId");
                if (sus.exists && sus.type == REG_SZ) {
                    const std::string newSus =
                        FormatUuid(DeriveUuid(seedUtf8, "wu-susclientid"), false, false, true);
                    if (WideToUtf8(RegStringFromBytes(sus.data)) != newSus) {
                        AddRegTextSameTypePlan(plan, wu, L"SusClientId", Utf8ToWide(newSus));
                    }
                }
                // SusClientIdValidation is a 348-byte validation blob bound to
                // the old SusClientId; delete it (journaled) so Windows
                // reissues it after SusClientId rotates.
                AddRegDeletePlan(plan, wu, L"SusClientIdValidation");
                for (const wchar_t* vn : {L"ClientId", L"ClientID", L"WUClientId", L"PingID"}) {
                    RegValue v;
                    try {
                        v = RegQueryValue(wu, vn);
                    } catch (const std::exception&) {
                        continue;
                    }
                    if (!v.exists || (v.type != REG_SZ && v.type != REG_EXPAND_SZ)) continue;
                    if (!RegKeyWritable(wu)) continue;
                    const std::string orig = WideToUtf8(RegStringFromBytes(v.data));
                    if (orig.empty()) continue;
                    const std::wstring lname = ActivationLowerAscii(vn);
                    std::string repl;
                    std::string unused;
                    if (!DeriveActivationGuidText(seedUtf8, "wu-" + WideToUtf8(lname), orig, repl)) {
                        repl = DeriveFixedAsciiToken(seedUtf8, "wu-" + WideToUtf8(lname), orig);
                    }
                    if (repl != orig) AddRegTextSameTypePlan(plan, wu, vn, Utf8ToWide(repl));
                }
                RegValue ads = RegQueryValue(wu, L"AccountDomainSid");
                if (ads.exists && (ads.type == REG_SZ || ads.type == REG_EXPAND_SZ) &&
                    RegKeyWritable(wu)) {
                    const std::string orig = WideToUtf8(RegStringFromBytes(ads.data));
                    std::string repl;
                    if (DeriveSid21Text(seedUtf8, orig, repl)) {
                        AddRegTextSameTypePlan(plan, wu, L"AccountDomainSid", Utf8ToWide(repl));
                    }
                }
            }
        }
        {
            // Per-user Advertising ID (32-char hex string).
            const std::wstring adv = L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo";
            RegValue advId = RegQueryValue(adv, L"Id");
            if (advId.exists && advId.type == REG_SZ) {
                const std::string orig = WideToUtf8(RegStringFromBytes(advId.data));
                if (!orig.empty()) {
                    Hash32 h = Sha256("hwidlab/adv-id/v1/" + seedUtf8 + ":" + orig);
                    Bytes raw(h.begin(), h.begin() + 16);
                    const std::string newId = HexEncode(raw);
                    if (newId != orig) AddRegPlan(plan, adv, L"Id", newId);
                }
            }
        }
        // OneSettings cached telemetry device id (all reachable subkeys/copies
        // including WOW6432Node) keeps a copy of the old id; scrub-net also
        // repairs keys created after apply (write-ahead journaled).
        AddOneSettingsPlan(plan, newTelemetry);
        // Windows ProductId + InstallDate (what Win32_OperatingSystem reports).
        // ProductId is also copied to DefaultProductKey2 and IE Registration.
        const std::wstring cvKey = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
        std::string activationProductIdSource;
        RegValue pid = RegQueryValue(cvKey, L"ProductId");
        if (pid.exists && pid.type == REG_SZ) {
            activationProductIdSource = WideToUtf8(RegStringFromBytes(pid.data));
            const std::string newPid = DerivedProductId(seedUtf8, activationProductIdSource);
            AddRegPlan(plan, cvKey, L"ProductId", newPid);
            for (const wchar_t* copyKey : {
                     kActivationDefaultProductKeyKey, kActivationDefaultProductKey2Key,
                     kActivationWowCurrentVersionKey, kActivationWowDefaultProductKeyKey,
                     kActivationWowDefaultProductKey2Key, kActivationIeRegistrationKey,
                     kActivationWowIeRegistrationKey}) {
                RegValue cp;
                try {
                    cp = RegQueryValue(copyKey, L"ProductId");
                } catch (const std::exception&) {
                    continue;
                }
                if (!cp.exists || cp.type != REG_SZ) continue;
                if (!RegKeyWritable(copyKey)) continue;
                if (WideToUtf8(RegStringFromBytes(cp.data)) != newPid) {
                    AddRegPlan(plan, copyKey, L"ProductId", newPid);
                }
            }
        }
        RegValue inst = RegQueryValue(cvKey, L"InstallDate");
        if (inst.exists && inst.type == REG_DWORD && inst.data.size() == 4) {
            uint32_t oldEpoch = static_cast<uint32_t>(inst.data[0]) | (static_cast<uint32_t>(inst.data[1]) << 8) |
                                (static_cast<uint32_t>(inst.data[2]) << 16) | (static_cast<uint32_t>(inst.data[3]) << 24);
            Hash32 h = Sha256("hwidlab/hwidctl/v1/install-date:" + seedUtf8);
            uint32_t spanDays = 100 + ((static_cast<uint32_t>(h[0]) << 8 | h[1]) % 500); // 100..599 days earlier
            uint32_t delta = spanDays * 86400u;
            uint32_t newEpoch = (oldEpoch > delta) ? (oldEpoch - delta) : oldEpoch;
            AddRegDwordPlan(plan, cvKey, L"InstallDate", newEpoch);
        }
        // Windows activation/licensing registry caches: DigitalProductId v2/v3
        // (ProductId copy from the same CurrentVersion ProductId source,
        // legacy HardwareIdStatic/Dynamic + checksum fields, CRC32),
        // DigitalProductId4 (AdvancedPid + ActivationId GUID copy + Hash256),
        // SoftwareProtectionPlatform identifier values only behind explicit
        // --spp-identifiers opt-in, and MSLicensing ClientHWID (RDS licensing
        // hardware id). Journaled like every other reg value; SPP token store
        // and installed key untouched.
        const bool includeSppTokens = SppTokenRewriteOptIn(options.sppTokens, options.skipSpp);
        const bool includeSppIdentifiers =
            SppLiveIdentifiersOptIn(options.sppIdentifiers, options.skipSpp) || includeSppTokens;
        const bool includeProductKeys = ProductKeyLayerOptIn(options.productKeys, options.skipSpp);
        AddActivationLicensingPlan(plan, seedUtf8, activationProductIdSource,
                                   includeSppIdentifiers, includeProductKeys);
        AddActivationExtendedPlan(plan, seedUtf8, options);
        // OEM system-property copies (HP/Hewlett-Packard): static factory keys
        // that retain the original serial / UUID / product number. Read the
        // SMBIOS identity at apply time is wrong for a new identity because the
        // next boot stages the new SMBIOS (and there is no original table here).
        // Delete those stale copies instead; journal records restore them.
        {
            for (const wchar_t* base : {L"SOFTWARE\\HP", L"SOFTWARE\\Hewlett-Packard",
                                        L"SOFTWARE\\WOW6432Node\\HP", L"SOFTWARE\\WOW6432Node\\Hewlett-Packard"}) {
                for (const wchar_t* leaf : {L"CommonInfo", L"System Properties"}) {
                    const std::wstring key = std::wstring(base) + L"\\" + leaf;
                    // Registry value names are case-insensitive: querying both
                    // SerialNumber and serialnumber returns the same value, so
                    // only plan one deletion per logical value name.
                    for (const wchar_t* name : {L"SerialNumber", L"ProductNumber", L"UUID"}) {
                        AddRegDeletePlan(plan, key, name);
                    }
                }
            }
        }
        {
            SmbiosPlanSource smbSrc = ReadSmbiosPlanSource();
            if (smbSrc.ok) {
                AddSmbiosOemCachePlan(plan, seedUtf8, smbSrc.identity);
                if (smbSrc.cacheUsable) {
                    AddSmbiosLiveCachePlan(plan, seedUtf8, smbSrc.blob);
                } else {
                    Print(L"smbios cache: skipped (cache unusable for live rewrite)");
                }
            } else {
                Print(L"smbios cache: skipped (" + Utf8ToWide(smbSrc.reason) + L")");
            }
        }
        // Computer name (takes effect after reboot).
        const std::string newName = DerivedComputerName(seedUtf8);
        AddRegPlan(plan, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", L"ComputerName", newName);
        AddRegPlan(plan, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", L"ComputerName", newName);
        AddRegPlan(plan, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"Hostname", newName);
        AddRegPlan(plan, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", L"NV Hostname", newName);
        // Event Log service keeps the pre-rename name here.
        {
            // Optional trace copy only: some systems protect EventLog\State so
            // even elevated administrators cannot write it (access denied).
            // Skip it there rather than letting the whole apply fail.
            const std::wstring evKey = L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\State";
            RegValue last = RegQueryValue(evKey, L"LastComputerName");
            if (last.exists && last.type == REG_SZ && WideToUtf8(RegStringFromBytes(last.data)) != newName &&
                RegKeyWritable(evKey))
                AddRegPlan(plan, evKey, L"LastComputerName", newName);
        }
        // CPU identity registry/WMI caches (V5.0.1): aligned profile values
        // for ProcessorNameString/Identifier/VendorIdentifier/ProcessorId/
        // FeatureSet/~MHz/microcode caches and PROCESSOR_* env copies. The
        // HARDWARE hive is volatile and rebuilt from CPUID at every boot;
        // scrub-net re-applies the journal-derived values idempotently.
        AddCpuIdentityPlan(plan, seedUtf8);
    }

    if (!options.skipGpu) {
        std::map<std::string, GpuDisplaySelection> gpuByVenDev;
        std::string canonicalGpu;
        GpuUuidContext canonicalGpuCtx;
        bool canonicalHasNvidia = false;
        bool canonicalHasAny = false;
        for (const std::wstring& dev : RegEnumSubkeys(kEnumPciKey)) {
            const std::wstring devKey = kEnumPciKey + L"\\" + dev;
            for (const std::wstring& inst : RegEnumSubkeys(devKey)) {
                const std::wstring instKey = devKey + L"\\" + inst;
                RegValue cls = RegQueryValue(instKey, L"ClassGUID");
                if (!cls.exists || cls.type != REG_SZ) continue;
                if (_wcsicmp(RegStringFromBytes(cls.data).c_str(), kDisplayClassGuid.c_str()) != 0) continue;
                RegValue desc = RegQueryValue(instKey, L"DeviceDesc");
                RegValue mfg = RegQueryValue(instKey, L"Mfg");
                std::wstring descText, mfgText;
                const std::string origDesc = DecodeRegText(desc, descText) ? WideToUtf8(descText) : std::string();
                const std::string origMfg = DecodeRegText(mfg, mfgText) ? WideToUtf8(mfgText) : std::string();
                const GpuPciId orig = ReadGpuOrigPciIdentity(instKey, dev);
                GpuDisplaySelection sel;
                if (orig.valid) {
                    sel = SelectGpuDisplay(seedUtf8, orig, origMfg, origDesc);
                    if (sel.valid) {
                        gpuByVenDev[sel.orig.ven + ":" + sel.orig.dev] = sel;
                        AddGpuInstancePciPlan(plan, instKey, sel);
                    }
                }
                const GpuUuidContext instCtx = GpuContextFromSelection(sel);
                if (sel.valid) {
                    if (!canonicalHasAny || (sel.isNvidia && !canonicalHasNvidia)) {
                        canonicalGpuCtx = instCtx;
                        canonicalHasAny = true;
                        canonicalHasNvidia = sel.isNvidia;
                    }
                }
                const std::string name = sel.valid ? sel.model : DerivedGpuName(seedUtf8, origDesc);
                const std::string vendor = sel.valid ? sel.vendor : DerivedGpuMfg(seedUtf8, origMfg, origDesc);
                if (canonicalGpu.empty() && !origDesc.empty() &&
                    name != CrockfordToken(seedUtf8, "gpu-desc:" + origDesc))
                    canonicalGpu = name;
                if (!origDesc.empty() && name != origDesc)
                    AddRegStringLikePlan(plan, instKey, L"DeviceDesc", Utf8ToWide(name));
                if (!origMfg.empty() && vendor != origMfg)
                    AddRegStringLikePlan(plan, instKey, L"Mfg", Utf8ToWide(vendor));
                // GPU UUID cache copies on the display Enum instance/device key.
                AddGpuUuidValuesInKey(plan, instKey, seedUtf8, instCtx);
                AddGpuUuidValuesInKey(plan, instKey + L"\\Device Parameters", seedUtf8, instCtx);
                // Board serial / driver version/date copies.
                AddGpuMetadataValuesInKey(plan, instKey, seedUtf8);
                AddGpuMetadataValuesInKey(plan, instKey + L"\\Device Parameters", seedUtf8);
                AddGpuPnpMetadataValues(plan, instKey, seedUtf8);
            }
        }
        // Align each display-class key's driver strings with its catalog model
        // (Win32_VideoController VideoProcessor = ChipType/AdapterString) and
        // derive the MatchingDeviceId PCI identity copy, plus VBIOS strings/dates.
        const std::wstring classRoot = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + kDisplayClassGuid;
        for (const std::wstring& sub : RegEnumSubkeys(classRoot)) {
            if (sub.empty() || sub[0] < L'0' || sub[0] > L'9') continue; // skip Configuration/Properties
            const std::wstring clsKey = classRoot + L"\\" + sub;
            AddGpuClassPlan(plan, clsKey, seedUtf8, gpuByVenDev, canonicalGpu);
            if (!RegKeyWritable(clsKey)) continue;
            for (const wchar_t* vn : {L"HardwareInformation.BiosString",
                                      L"VideoBiosVersion", L"VideoBiosDate"}) {
                AddRegGpuVbiosPlan(plan, clsKey, vn, seedUtf8);
            }
            GpuUuidContext classCtx = canonicalGpuCtx;
            {
                RegValue md = RegQueryValue(clsKey, L"MatchingDeviceId");
                GpuPciId origMd;
                if (md.exists && md.type == REG_SZ) origMd = ParseGpuPciIdentity(RegStringFromBytes(md.data));
                if (origMd.valid) {
                    auto it = gpuByVenDev.find(origMd.ven + ":" + origMd.dev);
                    if (it != gpuByVenDev.end()) classCtx = GpuContextFromSelection(it->second);
                }
            }
            AddGpuUuidValuesInKey(plan, clsKey, seedUtf8, classCtx);
            AddGpuMetadataValuesInKey(plan, clsKey, seedUtf8);
        }
        // Per-adapter device keys (Control\Video\{GUID}\0000) carry the same
        // cached display GUID/GPU UUID values on many drivers; journal/restore
        // covers every value we rewrite here (only known UUID names/GPU tokens).
        const std::wstring videoRoot = L"SYSTEM\\CurrentControlSet\\Control\\Video";
        try {
            for (const std::wstring& vid : RegEnumSubkeys(videoRoot)) {
                const std::wstring vidKey = videoRoot + L"\\" + vid;
                for (const std::wstring& sub : RegEnumSubkeys(vidKey)) {
                    if (sub.empty() || sub[0] < L'0' || sub[0] > L'9') continue;
                    AddGpuUuidValuesInKey(plan, vidKey + L"\\" + sub, seedUtf8, canonicalGpuCtx);
                    AddGpuMetadataValuesInKey(plan, vidKey + L"\\" + sub, seedUtf8);
                }
            }
        } catch (const std::exception&) {
        }
        // NVIDIA vendor global caches (ClientUUID/PersistenceIdentifier/
        // ChipsetMatchID) are present only when the vendor user-mode stack is
        // installed; absent keys/values are a clean no-op.
        for (const wchar_t* nvKey : {
                 L"SOFTWARE\\NVIDIA Corporation\\Global",
                 L"SOFTWARE\\NVIDIA Corporation\\Global\\CoProcManager",
                 L"SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global",
                 L"SOFTWARE\\WOW6432Node\\NVIDIA Corporation\\Global\\CoProcManager"}) {
            GpuUuidContext nvCtx = canonicalGpuCtx;
            if (nvCtx.nvidiaChipId == 0) {
                nvCtx.isNvidia = true;
                nvCtx.nvidiaChipId = NvidiaDefaultChipId();
            }
            AddGpuUuidValuesInKey(plan, nvKey, seedUtf8, nvCtx);
            AddGpuMetadataValuesInKey(plan, nvKey, seedUtf8);
        }
        const std::wstring hwSys = L"HARDWARE\\DESCRIPTION\\System";
        if (RegKeyWritable(hwSys)) {
            for (const wchar_t* vn : {L"VideoBiosVersion", L"VideoBiosDate"}) {
                AddRegGpuVbiosPlan(plan, hwSys, vn, seedUtf8);
            }
        }
        plan.gpuNvidiaChipId = canonicalGpuCtx.nvidiaChipId;
        // Collect journaled live-visible GPU pairs for gpu-live-map.dat.
        CollectGpuLiveMapPairs(plan);
    }

    if (!options.skipRegistry && !options.skipStorageCtrl) {
        AddStorageControllerPlan(plan, seedUtf8);
    }
    if (!options.skipNicPnp) {
        AddNicPnpPlan(plan, seedUtf8);
    }

    std::map<std::wstring, DiskPnpIdentity> diskMap;
    std::map<std::wstring, std::wstring> volumeMap;
    if (!options.skipDiskPnp) {
        std::vector<std::wstring> processedDiskClassKeys;
        for (const std::wstring& dev : RegEnumSubkeys(kEnumScsiKey)) {
            const std::wstring devKey = kEnumScsiKey + L"\\" + dev;
            for (const std::wstring& inst : RegEnumSubkeys(devKey)) {
                const std::wstring instKey = devKey + L"\\" + inst;
                RegValue cls = RegQueryValue(instKey, L"ClassGUID");
                if (!cls.exists || cls.type != REG_SZ) continue;
                if (_wcsicmp(RegStringFromBytes(cls.data).c_str(), kDiskClassGuid.c_str()) != 0) continue;
                RegValue fn = RegQueryValue(instKey, L"FriendlyName");
                if (!fn.exists || fn.type != REG_SZ) continue;
                const std::string orig = WideToUtf8(RegStringFromBytes(fn.data));
                if (orig.empty()) continue;
                const std::string derivedModel = DiskProductToken(seedUtf8, orig);
                AddRegPlan(plan, instKey, L"FriendlyName", derivedModel);

                DiskPnpIdentity idn;
                idn.modelRaw = derivedModel;
                idn.oldFriendlyRaw = orig;
                idn.modelEnc = EncodeDiskHardwareToken(derivedModel);
                idn.vendorEnc = DerivedDiskVendorId(derivedModel);
                idn.vendorPad8 = FitDiskHardwareWidth(idn.vendorEnc, 8);
                idn.oldFriendlyEnc = EncodeDiskHardwareToken(orig);

                // Original vendor/product/revision for rewriting concatenated
                // hardware-ID variants (SCSI\Disk<VEN><PROD><REV>, etc.).
                std::string oldVendor, oldProduct, oldRev;
                ParseDiskScsiIdParts("SCSI\\" + WideToUtf8(dev), oldVendor, oldProduct, oldRev);
                auto harvestIdParts = [&](const RegValue& v) {
                    if (!v.exists) return;
                    if (v.type == REG_SZ) {
                        ParseDiskScsiIdParts(WideToUtf8(RegStringFromBytes(v.data)), oldVendor,
                                             oldProduct, oldRev);
                    } else if (v.type == REG_MULTI_SZ) {
                        for (const std::wstring& item : ParseMultiSzList(v.data)) {
                            ParseDiskScsiIdParts(WideToUtf8(item), oldVendor, oldProduct, oldRev);
                        }
                    }
                };
                harvestIdParts(RegQueryValue(instKey, L"DeviceDesc"));
                harvestIdParts(RegQueryValue(instKey, L"HardwareID"));
                harvestIdParts(RegQueryValue(instKey, L"CompatibleIDs"));
                if (oldProduct.empty()) oldProduct = orig;
                idn.revision = DerivedDiskRevision(seedUtf8, oldRev, oldProduct, "");
                idn.oldProductRaw = oldProduct;
                idn.oldProductEnc = EncodeDiskHardwareToken(oldProduct);
                if (!oldVendor.empty()) {
                    idn.oldVendorPad8 = FitDiskHardwareWidth(EncodeDiskHardwareToken(oldVendor), 8);
                }
                idn.oldRev = oldRev;
                diskMap[LowerAscii(dev)] = idn;

                auto addTextRewrite = [&](const std::wstring& name) {
                    RegValue v = RegQueryValue(instKey, name);
                    if (!v.exists || v.type != REG_SZ) return;
                    const std::string cur = WideToUtf8(RegStringFromBytes(v.data));
                    if (cur.empty()) return;
                    const std::string updated = RewriteDiskIdentityText(cur, idn);
                    if (updated != cur) AddRegPlan(plan, instKey, name, updated);
                };
                auto addMultiRewrite = [&](const std::wstring& name) {
                    RegValue v = RegQueryValue(instKey, name);
                    if (!v.exists || v.type != REG_MULTI_SZ) return;
                    std::vector<std::wstring> items = ParseMultiSzList(v.data);
                    bool changed = false;
                    for (std::wstring& item : items) {
                        const std::string cur = WideToUtf8(item);
                        const std::string updated = RewriteDiskIdentityText(cur, idn);
                        if (updated != cur) {
                            item = Utf8ToWide(updated);
                            changed = true;
                        }
                    }
                    if (!changed) return;
                    RegChange change;
                    change.subkey = instKey;
                    change.name = name;
                    change.old = std::move(v);
                    change.type = REG_MULTI_SZ;
                    change.newData = EncodeMultiSzList(items);
                    plan.regs.push_back(std::move(change));
                };
                addTextRewrite(L"DeviceDesc");
                addMultiRewrite(L"HardwareID");
                addMultiRewrite(L"CompatibleIDs");
                addTextRewrite(L"Mfg");

                // Model-bearing strings in the associated DiskDrive class key
                // (usually generic DriverDesc/MatchingDeviceId = GenDisk, which
                // the rewrite leaves untouched). Generic IDs are preserved.
                RegValue drv = RegQueryValue(instKey, L"Driver");
                if (drv.exists && drv.type == REG_SZ) {
                    const std::wstring driver = RegStringFromBytes(drv.data);
                    const std::wstring prefix = kDiskClassGuid + L"\\";
                    if (driver.size() > prefix.size() &&
                        _wcsnicmp(driver.c_str(), prefix.c_str(), prefix.size()) == 0) {
                        const std::wstring clsKey =
                            std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + driver;
                        if (std::find(processedDiskClassKeys.begin(), processedDiskClassKeys.end(),
                                      clsKey) == processedDiskClassKeys.end()) {
                            processedDiskClassKeys.push_back(clsKey);
                            for (const wchar_t* vn : {L"DriverDesc", L"Mfg", L"MatchingDeviceId",
                                                      L"HardwareInformation.AdapterString",
                                                      L"HardwareInformation.ChipType"}) {
                                RegValue cv = RegQueryValue(clsKey, vn);
                                if (!cv.exists || cv.type != REG_SZ) continue;
                                const std::string cur = WideToUtf8(RegStringFromBytes(cv.data));
                                if (cur.empty()) continue;
                                const std::string updated = RewriteDiskIdentityText(cur, idn);
                                if (updated != cur) AddRegPlan(plan, clsKey, vn, updated);
                            }
                        }
                    }
                }
            }
        }
    }

    if (!options.skipRegistry && !options.skipVolume) {
        AddMountedVolumeAliasPlan(plan, seedUtf8, &volumeMap);
    }
    if (!options.skipRegistry && !options.skipDiskPnp) {
        AddStorageServiceEnumPlan(plan, seedUtf8, diskMap, volumeMap);
    }
    if (!options.skipRegistry && !options.skipVolume) {
        AddStoragePnpKeyScrubPlan(plan, seedUtf8, diskMap, volumeMap);
    }
    if (!options.skipRegistry) {
        AddContainerIdPlan(plan, seedUtf8, diskMap, volumeMap);
    }
    if (!options.skipRegistry && !options.skipVolume) {
        AddMountPoints2Plan(plan, seedUtf8, volumeMap);
    }
    if (!options.skipRegistry && !options.skipDiskPnp) {
        AddDeviceMapScsiPlan(plan, seedUtf8, diskMap, volumeMap);
    }

    if (!options.skipVolume) {
        for (const std::wstring& drive : EnumerateFixedNtfsDrives()) {
            VolumeChange vc;
            vc.enabled = true;
            vc.drive = drive;
            vc.volumeGuid = QueryVolumeGuid(drive);
            NtfsBootGeometry geo{};
            vc.oldSector = ReadVolumeGeometrySector(drive, &geo);
            CheckNtfsBootSector(vc.oldSector, drive);
            vc.bytesPerSector = geo.bytesPerSector;
            vc.backupSectorOffset = geo.backupSectorOffset;
            vc.oldSerial.assign(vc.oldSector.begin() + static_cast<std::ptrdiff_t>(kSerialOffset),
                                vc.oldSector.begin() +
                                    static_cast<std::ptrdiff_t>(kSerialOffset + kSerialLen));
            const Bytes backup = ReadVolumeBytesAt(drive, geo.backupSectorOffset,
                                                   static_cast<size_t>(geo.bytesPerSector));
            CheckNtfsBootSectorFull(backup, drive);
            if (static_cast<uint64_t>(ReadLe16(backup.data() + 0x0B)) != geo.bytesPerSector ||
                ReadLe64(backup.data() + 0x28) != geo.totalSectors) {
                throw AppError(WideToUtf8(L"volume " + drive +
                                          L" backup boot sector geometry does not match primary (not patching)"));
            }
            vc.oldBackupSerial.assign(backup.begin() + static_cast<std::ptrdiff_t>(kSerialOffset),
                                      backup.begin() +
                                          static_cast<std::ptrdiff_t>(kSerialOffset + kSerialLen));
            vc.newSerial = DeriveSerial(seedUtf8, WideToUtf8(drive));
            if (vc.newSerial == vc.oldSerial) {
                vc.newSerial[0] = static_cast<uint8_t>(vc.newSerial[0] ^ 0x5A);
                if (vc.newSerial[0] == 0) vc.newSerial[0] = 1;
            }
            plan.volumes.push_back(std::move(vc));
        }
        if (plan.volumes.empty()) {
            throw AppError("no fixed NTFS volumes found (volume layer cannot be planned)", 1);
        }
    }

    if (options.arpSpoof && !options.skipArp) {
        // Opt-in IPv4 + IPv6 live neighbor spoof: derive and stage the gateway
        // neighbor entry per family when a live default route exists, otherwise
        // skip that family (or all) without failing the rest of apply. The
        // mutation itself is verified/fallback-guarded in CmdApply and
        // re-applied by scrub-net after reboot. Default-off because a static
        // fake gateway MAC breaks routed connectivity until restore.
        bool anyPlanned = false;
        bool queryFailed = false;
        for (uint16_t family : {static_cast<uint16_t>(AF_INET), static_cast<uint16_t>(AF_INET6)}) {
            ArpChange* target = (family == AF_INET) ? &plan.arp : &plan.arp6;
            try {
                RouteInfo route = FindDefaultRoute(family);
                if (!route.found) continue;
                if (!ValidateGatewayAddress(family, route.gateway)) {
                    queryFailed = true;
                    continue;
                }
                NeighborInfo current = QueryNeighbor(route.ifIndex, route.gateway, family);
                target->enabled = true;
                target->family = family;
                target->ifIndex = route.ifIndex;
                target->gateway = route.gateway;
                target->oldFound = current.found;
                if (current.found) {
                    target->oldState = current.state;
                    target->oldMac = current.mac;
                }
                target->newMac = arpSpoofMac;
                anyPlanned = true;
            } catch (const std::exception&) {
                *target = ArpChange();
                queryFailed = true;
            }
        }
        if (!anyPlanned) {
            plan.arpSkipReason = queryFailed ? L"net_query_failed" : L"no_default_route";
        }
    } else if (!options.skipArp) {
        plan.arpSkipReason = L"live_gateway_spoof_opt_in";
    }
    return plan;
}

std::vector<JournalRec> PlanToRecords(const Plan& plan) {
    std::vector<JournalRec> recs;
    for (const KeyOp& op : plan.keyOps) {
        if (op.remove) {
            if (!op.oldExists) continue;
            JournalRec oldRec;
            oldRec.kind = RecKind::KeyTree;
            oldRec.a = op.oldPath;
            oldRec.b = L"old";
            oldRec.c = L"PRESENT";
            oldRec.data = SerializeRegTree(op.oldTree);
            recs.push_back(std::move(oldRec));
            continue;
        }
        if (op.oldPath == op.newPath) continue;
        JournalRec oldRec;
        oldRec.kind = RecKind::KeyTree;
        oldRec.a = op.oldPath;
        oldRec.b = L"old";
        oldRec.c = op.oldExists ? L"PRESENT" : L"ABSENT";
        if (op.oldExists) oldRec.data = SerializeRegTree(op.oldTree);
        recs.push_back(std::move(oldRec));
        JournalRec newRec;
        newRec.kind = RecKind::KeyTree;
        newRec.a = op.newPath;
        newRec.b = L"new";
        newRec.c = L"ABSENT";
        recs.push_back(std::move(newRec));
    }
    for (const RegChange& change : plan.regs) {
        JournalRec rec;
        rec.kind = RecKind::Reg;
        rec.a = change.subkey;
        rec.b = change.name;
        rec.c = change.old.exists ? std::to_wstring(change.old.type) : L"ABSENT";
        rec.data = change.old.data;
        recs.push_back(std::move(rec));
    }
    for (const VolumeChange& volume : plan.volumes) {
        if (!volume.enabled) continue;
        JournalRec rec;
        rec.kind = RecKind::Volume;
        rec.a = volume.drive;
        rec.b = std::to_wstring(kSerialOffset);
        rec.c = std::to_wstring(kSerialLen);
        rec.data = volume.oldSerial;
        rec.d = volume.volumeGuid;
        recs.push_back(std::move(rec));
        JournalRec backupRec;
        backupRec.kind = RecKind::VolumeBackup;
        backupRec.a = volume.drive;
        backupRec.b = std::to_wstring(volume.backupSectorOffset);
        backupRec.c = std::to_wstring(kSerialLen);
        backupRec.data = volume.oldBackupSerial;
        backupRec.d = volume.volumeGuid;
        recs.push_back(std::move(backupRec));
    }
    for (const FileChange& change : plan.files) {
        JournalRec rec;
        rec.kind = RecKind::File;
        rec.a = change.path;
        if (change.remove) {
            rec.b = change.oldExists ? L"PRESENT" : L"ABSENT";
            rec.c = change.oldExists ? L"PRESENT" : L"ABSENT";
            if (change.oldExists) rec.data = change.oldData;
        } else {
            rec.b = change.mutate ? (change.existed ? L"PRESENT" : L"ABSENT") : L"BACKUP";
            rec.c = change.existed ? std::to_wstring(change.oldData.size()) : L"ABSENT";
            rec.data = change.oldData;
        }
        recs.push_back(std::move(rec));
    }
    if (plan.arp.enabled) {
        JournalRec rec;
        rec.kind = RecKind::Arp;
        rec.a = std::to_wstring(plan.arp.ifIndex);
        rec.b = plan.arp.gateway;
        rec.c = FormatMac(plan.arp.newMac);
        rec.data = EncodeArpOriginal(plan.arp.oldFound, plan.arp.oldState, plan.arp.oldMac);
        recs.push_back(std::move(rec));
    }
    if (plan.arp6.enabled) {
        JournalRec rec;
        rec.kind = RecKind::Arp;
        rec.a = std::to_wstring(plan.arp6.ifIndex);
        rec.b = plan.arp6.gateway;
        rec.c = FormatMac(plan.arp6.newMac);
        rec.data = EncodeArpOriginal(plan.arp6.oldFound, plan.arp6.oldState, plan.arp6.oldMac);
        recs.push_back(std::move(rec));
    }
    return recs;
}

// Undo journal records in reverse order.  Returns false (with details in
// errors) if any record could not be restored; the caller keeps the journal.
bool RestoreRecords(const std::vector<JournalRec>& recs, std::wstring& errors) {
    bool allOk = true;
    bool touchSppStore = false;
    for (const JournalRec& r : recs) {
        if (r.kind == RecKind::File && r.b != L"BACKUP") {
            touchSppStore = true;
            break;
        }
    }
    bool sppWasRunning = false;
    if (touchSppStore) {
        bool running = false;
        if (SppServiceState(running) && running) {
            sppWasRunning = true;
            SetSppServiceRunning(false);
        }
    }
    for (auto it = recs.rbegin(); it != recs.rend(); ++it) {
        const JournalRec& rec = *it;
        try {
            if (rec.kind == RecKind::Reg) {
                const std::wstring shownName = RegValueLogName(rec.a, rec.b);
                if (rec.c == L"ABSENT") {
                    bool deleted = RegDeleteValueIfExists(rec.a, rec.b);
                    Print(L"restore registry: HKLM\\" + RegLogSubkey(rec.a) + L"\\" + shownName +
                          (deleted ? L" deleted (value was absent before apply)"
                                   : L" already absent (was absent before apply)"));
                } else {
                    uint64_t typeValue = ParseUint64(rec.c);
                    if (typeValue > 0xFFFFFFFFULL) throw AppError("registry type out of range", 1);
                    const bool recreate = IsRestoreSelfHealingKey(rec.a);
                    RegSetValueData(rec.a, rec.b, static_cast<DWORD>(typeValue), rec.data,
                                    recreate);
                    // Original value is restored silently: never echo it to logs.
                    Print(L"restore registry: HKLM\\" + RegLogSubkey(rec.a) + L"\\" + shownName +
                          (recreate ? L" = ok (original restored; self-healing key ensured)"
                                    : L" = ok (original restored)"));
                }
            } else if (rec.kind == RecKind::KeyTree) {
                const bool opaque = IsTpmSensitivePath(rec.a);
                if (rec.c == L"ABSENT") {
                    DeleteRegKeyTree(rec.a);
                    if (opaque) Print(L"restore keytree: TPM EK cache entry deleted (opaque path)");
                    else Print(L"restore keytree: HKLM\\" + RegLogSubkey(rec.a) + L" deleted (key was absent before apply)");
                } else {
                    DeleteRegKeyTree(rec.a);
                    RegTree tree = DeserializeRegTree(rec.data);
                    WriteRegTreeRecursive(rec.a, tree);
                    if (opaque) Print(L"restore keytree: TPM EK cache entry restored (opaque path)");
                    else Print(L"restore keytree: HKLM\\" + RegLogSubkey(rec.a) + L" = ok (original tree restored)");
                }
            } else if (rec.kind == RecKind::File) {
                if (rec.b == L"BACKUP") {
                    Print(L"restore file: backup record kept (not modified by apply)");
                } else if (rec.b == L"ABSENT") {
                    DeleteFileW(rec.a.c_str());
                    Print(L"restore file: " + rec.a + L" deleted (file was absent before apply)");
                } else {
                    // Idempotent/safe restore: if the file already has the
                    // original bytes (e.g. apply failed before deleting it, or
                    // a previous restore already wrote it), do not rewrite it.
                    // Some Windows files (MeasuredBoot logs) deny overwrite of
                    // an existing handle even when delete/create succeeds.
                    Bytes current;
                    const bool sameAsOriginal =
                        ReadFileBytes(rec.a, current, 64u * 1024u * 1024u) && current == rec.data;
                    if (sameAsOriginal) {
                        Print(L"restore file: " + rec.a + L" already original (sha256=" +
                              Utf8ToWide(Sha256HexBytes(rec.data).substr(0, 16)) + L"...; not rewritten)");
                    } else {
                        if (!WriteFileBytesFlushed(rec.a, rec.data)) {
                            throw AppError(WideToUtf8(Win32ErrorText(L"restore file " + rec.a, GetLastError())));
                        }
                        Bytes verify;
                        if (!ReadFileBytes(rec.a, verify) || verify != rec.data) {
                            throw AppError(WideToUtf8(L"file restore verification failed: " + rec.a));
                        }
                        Print(L"restore file: " + rec.a + L" restored byte-for-byte (sha256=" +
                              Utf8ToWide(Sha256HexBytes(rec.data).substr(0, 16)) + L"...");
                    }
                }
            } else if (rec.kind == RecKind::Volume) {
                if (!rec.d.empty() && !VolumeGuidMatches(rec.d, QueryVolumeGuid(rec.a))) {
                    throw AppError(WideToUtf8(L"volume identity mismatch for " + rec.a +
                                              L" (drive letter now maps to a different volume; refusing restore write)"));
                }
                uint64_t offset = ParseUint64(rec.b);
                uint64_t length = ParseUint64(rec.c);
                if (offset > kSectorSize || length != rec.data.size() || offset + length > kSectorSize) {
                    throw AppError("volume journal record is out of range", 1);
                }
                PatchVolumeBytes(rec.a, static_cast<size_t>(offset), rec.data);
                std::wstring detail;
                if (offset == kSerialOffset && rec.data.size() == kSerialLen) {
                    detail = L" VBR serial restored (original hidden; mounted view updates on reboot)";
                }
                Print(L"restore volume: " + rec.a + detail);
            } else if (rec.kind == RecKind::VolumeBackup) {
                if (!rec.d.empty() && !VolumeGuidMatches(rec.d, QueryVolumeGuid(rec.a))) {
                    throw AppError(WideToUtf8(L"volume identity mismatch for " + rec.a +
                                              L" (drive letter now maps to a different volume; refusing restore write)"));
                }
                uint64_t sectorOffset = ParseUint64(rec.b);
                uint64_t length = ParseUint64(rec.c);
                if (sectorOffset < kSectorSize || length != kSerialLen || length != rec.data.size()) {
                    throw AppError("volume backup journal record is out of range", 1);
                }
                RestoreVolumeBackupSerial(rec.a, sectorOffset, rec.data);
                Print(L"restore volume: " + rec.a +
                      L" backup boot-sector serial restored (original hidden; mounted view updates on reboot)");
            } else {
                uint64_t ifIndex = ParseUint64(rec.a);
                if (ifIndex > 0xFFFFFFFFULL) throw AppError("interface index out of range", 1);
                Mac6 mac = ParseMac(rec.c);
                bool oldFound = false;
                NL_NEIGHBOR_STATE oldState = NlnsUnreachable;
                Mac6 oldMac{};
                DecodeArpOriginal(rec.data, oldFound, oldState, oldMac);
                const uint16_t family = GatewayFamilyFromText(rec.b);
                std::wstring note;
                if (oldFound && oldState == NlnsPermanent) {
                    RestoreStaticGatewayNeighbor(static_cast<uint32_t>(ifIndex), rec.b, oldMac, &note,
                                                 family);
                } else {
                    RemoveStaticGatewayNeighbor(static_cast<uint32_t>(ifIndex), rec.b, mac, &note,
                                                family);
                }
                Print(L"restore arp: ifIndex " + rec.a +
                      L" family=" + std::wstring(family == AF_INET6 ? L"ipv6" : L"ipv4") +
                      L" spoof_entry_removed=True;" + note);
            }
        } catch (const std::exception& exc) {
            const bool optionalEventLog =
                rec.kind == RecKind::Reg &&
                _wcsicmp(rec.a.c_str(), L"SYSTEM\\CurrentControlSet\\Services\\EventLog\\State") == 0 &&
                _wcsicmp(rec.b.c_str(), L"LastComputerName") == 0;
            if (optionalEventLog) {
                Print(L"restore registry: HKLM\\" + rec.a + L"\\" + rec.b +
                      L" skipped (optional trace value is not writable on this system)");
                continue;
            }
            allOk = false;
            std::wstring message = Utf8ToWide(exc.what());
            errors += L"\n  " + message;
            PrintErr(L"restore step failed: " + message);
        }
    }
    if (sppWasRunning) SetSppServiceRunning(true);
    return allOk;
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

bool IsActivationSensitiveLogKey(const std::wstring& subkey) {
    const std::wstring l = ActivationLowerAscii(subkey);
    if (l.find(L"softwareprotectionplatform") != std::wstring::npos) return true;
    if (l.find(L"identitycrl") != std::wstring::npos) return true;
    if (l.find(L"mslicensing") != std::wstring::npos) return true;
    if (l.find(L"onesettings") != std::wstring::npos) return true;
    if (l.find(L"diagtrack") != std::wstring::npos) return true;
    if (l.find(L"sqmclient") != std::wstring::npos) return true;
    if (l.find(L"advertisinginfo") != std::wstring::npos) return true;
    if (l.find(L"windows activation technologies") != std::wstring::npos) return true;
    if (l.find(L"\\windowsupdate") != std::wstring::npos) return true;
    if (l.find(L"security\\policy\\polacdms") != std::wstring::npos) return true;
    if (l.find(L"\\sam\\") != std::wstring::npos) return true;
    if (l.find(L"profilelist") != std::wstring::npos) return true;
    if (l.find(L"defaultproductkey") != std::wstring::npos) return true;
    if (l.find(L"digitalproductid") != std::wstring::npos) return true;
    if (l.find(L"internet explorer\\registration") != std::wstring::npos) return true;
    if (l == ActivationLowerAscii(kActivationCurrentVersionKey)) return true;
    return false;
}

int CmdApply(const ApplyOptions& options) {
    if (FileExists(kJournalPath)) {
        throw AppError("journal already exists at " + WideToUtf8(kJournalPath) +
                           ": run `CfgCtl.exe restore` first, or rebuild the work VM with vmctl reset",
                       3);
    }
    if (options.skipRegistry && options.skipVolume && options.skipGpu && options.skipDiskPnp &&
        options.skipStorageCtrl && options.skipNicPnp && options.skipArp && options.skipNetProf && options.skipTpm) {
        throw AppError("all layers skipped; nothing to do", 2);
    }
    if (options.seedGiven && !IsValidSeedText(options.seed)) {
        throw AppError("invalid seed: must be 1-63 printable ASCII characters (no control/newline/NUL)", 2);
    }
    const std::wstring seed = options.seedGiven ? options.seed : RandomSeed();
    Plan plan = BuildPlan(options, seed);
    std::vector<JournalRec> recs = PlanToRecords(plan);
    if (recs.empty()) throw AppError("nothing to change (no registry values, volume or ARP target)", 1);
    // Original single-marker call form: WriteJournal(seed, recs, TpmJournalMarker(options))
    WriteJournal(seed, recs, TpmJournalMarker(options),
                 ProductKeyLayerOptIn(options.productKeys, options.skipSpp),
                 SppTokenRewriteOptIn(options.sppTokens, options.skipSpp),
                 options.machineSid && !options.skipRegistry);

    // Optional failure injection for exercising the journal rollback path:
    // set CFGCTL_FAIL_AFTER=N to throw after the Nth applied step.
    int failAfter = 0;
    {
        wchar_t envBuf[32] = {};
        DWORD n = GetEnvironmentVariableW(L"CFGCTL_FAIL_AFTER", envBuf,
                                          static_cast<DWORD>(std::size(envBuf)));
        if (n > 0 && n < std::size(envBuf)) {
            try {
                failAfter = static_cast<int>(ParseUint64(envBuf));
            } catch (const std::exception&) {
                RemoveJournal();
                throw AppError("invalid CFGCTL_FAIL_AFTER value", 2);
            }
        }
    }
    int appliedSteps = 0;
    auto tick = [&]() {
        ++appliedSteps;
        if (failAfter > 0 && appliedSteps == failAfter) {
            throw AppError("injected failure after step " + std::to_string(appliedSteps) +
                               " (CFGCTL_FAIL_AFTER)",
                           1);
        }
    };

    bool failed = false;
    std::wstring failure;
    try {
        if (!WriteGpuLiveMap(seed, plan.gpuLivePairs, plan.gpuNvidiaChipId)) {
            throw AppError("failed to write GPU live map", 1);
        }
        for (const KeyOp& op : plan.keyOps) {
            if (op.remove) {
                DeleteRegKeyTree(op.oldPath);
                if (IsTpmSensitivePath(op.oldPath)) {
                    Print(L"registry keytree: TPM EK certificate cache entry removed (opaque path)");
                } else {
                    Print(L"registry keytree: cache entry removed (opaque path)");
                }
                tick();
                continue;
            }
            if (RegKeyExists(op.newPath) && op.oldPath != op.newPath) {
                throw AppError("key target already exists", 3);
            }
            if (op.oldPath != op.newPath) DeleteRegKeyTree(op.oldPath);
            else DeleteRegKeyTree(op.newPath);
            WriteRegTreeRecursive(op.newPath, op.newTree);
            Print(L"registry keytree: key moved/replaced (opaque)");
            tick();
        }
        for (const FileChange& file : plan.files) {
            if (!file.remove) continue;
            if (!DeleteFileW(file.path.c_str())) {
                DWORD err = GetLastError();
                if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
                    throw AppError(WideToUtf8(Win32ErrorText(L"delete " + file.path, err)));
                }
            }
            Print(IsTpmSensitiveFilePath(file.path)
                      ? L"file: TPM measured-boot/cache log removed (opaque path)"
                      : L"file: removed");
            tick();
        }
        for (const RegChange& change : plan.regs) {
            std::wstring shownNew;
            if (change.remove) {
                // Absent/already deleted (e.g. an alias root planned the same
                // per-user value twice) is idempotent success, not failure.
                const bool deleted = RegDeleteValueIfExists(change.subkey, change.name);
                shownNew = deleted ? L"<deleted>" : L"<already absent>";
            } else {
                RegSetValueData(change.subkey, change.name, change.type, change.newData);
                if (change.type == REG_DWORD && change.newData.size() == 4) {
                    DWORD v = static_cast<DWORD>(change.newData[0]) | (static_cast<DWORD>(change.newData[1]) << 8) |
                              (static_cast<DWORD>(change.newData[2]) << 16) | (static_cast<DWORD>(change.newData[3]) << 24);
                    shownNew = L"<dword " + std::to_wstring(v) + L">";
                } else if (change.type == REG_SZ || change.type == REG_EXPAND_SZ) {
                    if (IsCpuIdentityLogValue(change.subkey, change.name)) {
                        shownNew = L"<derived CPU identity>";
                    } else if (GpuLiveMapKeyRelevant(change.subkey) &&
                               IsGpuLiveMaskedValueName(change.name)) {
                        shownNew = L"<seed-derived>";
                    } else if ((_wcsicmp(change.name.c_str(), L"PnpInstanceID") == 0 &&
                                ContainsFold(WideToUtf8(change.subkey), "\\Control\\Network\\")) ||
                               _wcsicmp(change.name.c_str(), L"ContainerID") == 0) {
                        shownNew = L"<seed-derived opaque network id>";
                    } else {
                        shownNew = RegStringFromBytes(change.newData);
                    }
                } else if (_wcsicmp(change.subkey.c_str(), kMountedDevicesKey) == 0 &&
                           IsMountedVolumeAliasValueName(change.name)) {
                    shownNew = L"<seed-derived volume-GUID alias>";
                } else {
                    shownNew = L"<type " + std::to_wstring(change.type) + L", " + std::to_wstring(change.newData.size()) + L" bytes>";
                }
            }
            // Never print the original value (logs must not persist original identifiers).
            // Activation/SPP/MSA/telemetry derived values are also hashed rather than echoed.
            if (!change.remove && IsActivationSensitiveLogKey(change.subkey)) {
                shownNew = L"<derived hidden; sha256=" +
                           Utf8ToWide(Sha256HexBytes(change.newData).substr(0, 16)) + L"...>";
            }
            Print(L"registry: HKLM\\" + RegLogSubkey(change.subkey) + L"\\" + RegValueLogName(change.subkey, change.name) +
                  L": <original hidden> -> " + shownNew);
            tick();
        }
        bool anyFileMutate = false;
        for (const FileChange& f : plan.files) {
            if (f.mutate && f.newData != f.oldData) {
                anyFileMutate = true;
                break;
            }
        }
        bool sppWasRunning = false;
        if (anyFileMutate) {
            bool running = false;
            if (SppServiceState(running) && running) {
                sppWasRunning = true;
                SetSppServiceRunning(false);
            }
        }
        try {
            for (const FileChange& f : plan.files) {
                if (!f.mutate || f.newData == f.oldData) continue;
                if (!f.existed) {
                    if (!WriteFileBytesFlushed(f.path, f.newData)) {
                        throw AppError(WideToUtf8(Win32ErrorText(L"write file " + f.path, GetLastError())));
                    }
                } else {
                    if (!WriteFileBytesFlushed(f.path, f.newData)) {
                        throw AppError(WideToUtf8(Win32ErrorText(L"write file " + f.path, GetLastError())));
                    }
                }
                Bytes verify;
                if (!ReadFileBytes(f.path, verify) || verify != f.newData) {
                    throw AppError(WideToUtf8(L"file write verification failed: " + f.path));
                }
                Print(L"file: " + f.path + L" rewritten (journaled original; sha256=" +
                      Utf8ToWide(Sha256HexBytes(f.newData).substr(0, 16)) + L"... bytes=" +
                      std::to_wstring(f.newData.size()) + L")");
                tick();
            }
        } catch (...) {
            if (sppWasRunning) SetSppServiceRunning(true);
            throw;
        }
        if (sppWasRunning) SetSppServiceRunning(true);
        for (const VolumeChange& volume : plan.volumes) {
            if (!volume.enabled) continue;
            if (!volume.volumeGuid.empty() &&
                !VolumeGuidMatches(volume.volumeGuid, QueryVolumeGuid(volume.drive))) {
                throw AppError(WideToUtf8(L"volume identity changed before apply for " + volume.drive +
                                          L" (refusing VBR write)"));
            }
            PatchVolumeSerial(volume.drive, volume.bytesPerSector, volume.backupSectorOffset,
                              volume.newSerial);
            Print(L"volume: " + volume.drive + L" VBR + backup boot-sector serial -> 0x" +
                  FormatSerial64(volume.newSerial) + L" (both verified; takes effect after reboot; original hidden)");
            tick();
        }
        for (const ArpChange* arpChange : {&plan.arp, &plan.arp6}) {
            if (!arpChange->enabled) continue;
            const wchar_t* familyName = arpChange->family == AF_INET6 ? L"ipv6" : L"ipv4";
            bool arpOk = false;
            std::wstring arpReason;
            try {
                // Re-check the route immediately before mutating: if it moved
                // between planning and apply, or create/verify fails, skip with
                // a safe dynamic fallback instead of failing the whole layer.
                RouteInfo now = FindDefaultRoute(arpChange->family);
                if (!now.found || now.ifIndex != arpChange->ifIndex ||
                    now.gateway != arpChange->gateway) {
                    arpReason = L"route_changed";
                } else {
                    AddStaticGatewayNeighbor(arpChange->ifIndex, arpChange->gateway,
                                             arpChange->newMac, arpChange->family);
                    NeighborInfo check =
                        QueryNeighbor(arpChange->ifIndex, arpChange->gateway, arpChange->family);
                    if (check.found && check.state == NlnsPermanent &&
                        check.mac == arpChange->newMac) {
                        arpOk = true;
                    } else {
                        arpReason = L"verify_failed";
                        try {
                            RemoveStaticGatewayNeighbor(arpChange->ifIndex, arpChange->gateway,
                                                        arpChange->newMac, nullptr,
                                                        arpChange->family);
                        } catch (const std::exception&) {
                        }
                    }
                }
            } catch (const std::exception&) {
                arpReason = L"apply_failed";
                try {
                    RemoveStaticGatewayNeighbor(arpChange->ifIndex, arpChange->gateway,
                                                arpChange->newMac, nullptr,
                                                arpChange->family);
                } catch (const std::exception&) {
                }
            }
            if (arpOk) {
                Print(L"arp: family=" + std::wstring(familyName) + L" ifIndex " +
                      std::to_wstring(arpChange->ifIndex) +
                      L" static_gateway_entry=set permanent=True old_state=" +
                      NeighborStateName(arpChange->oldState) +
                      L" (per-boot; scrub-net reapplies it)");
            } else {
                Print(L"arp: family=" + std::wstring(familyName) +
                      L" skipped (safe fallback: " + arpReason + L")");
            }
            tick();
        }
    } catch (const std::exception& exc) {
        failed = true;
        failure = Utf8ToWide(exc.what());
    }
    if (failed) {
        PrintErr(L"apply failed: " + failure);
        PrintErr(L"rolling back from journal ...");
        std::wstring errors;
        bool rolledBack = RestoreRecords(recs, errors);
        if (rolledBack) {
            RemoveGpuLiveMap();
            RemoveJournal();
            PrintErr(L"rollback complete; journal removed");
        } else {
            PrintErr(L"rollback incomplete; journal kept at " + std::wstring(kJournalPath) + L":" + errors);
        }
        throw AppError("apply failed", 1);
    }
    Print(L"journal: " + std::wstring(kJournalPath) + L" (" + std::to_wstring(recs.size()) + L" record(s))");
    Print(L"gpu_live_map: entries=" + std::to_wstring(plan.gpuLivePairs.size()) +
          L" path_present=" + (FileExists(kGpuLiveMapPath) ? L"true" : L"false"));
    Print(L"seed: " + seed);
    if (options.skipRegistry) Print(L"skipped: registry");
    if (options.skipVolume) Print(L"skipped: volume (VBR serial and mounted volume-GUID aliases)");
    if (options.skipGpu) Print(L"skipped: gpu");
    if (options.skipDiskPnp) Print(L"skipped: diskpnp");
    if (options.skipStorageCtrl) Print(L"skipped: storagectrl");
    if (options.skipNicPnp) Print(L"skipped: nicpnp");
    if (options.skipArp) Print(L"skipped: arp");
    else if (!plan.arpSkipReason.empty()) {
        Print(L"arp: skipped (safe fallback: " + plan.arpSkipReason + L")");
    }
    if (options.skipNetProf) Print(L"skipped: netprof");
    if (!SppLiveIdentifiersOptIn(options.sppIdentifiers, options.skipSpp) &&
        !SppTokenRewriteOptIn(options.sppTokens, options.skipSpp)) {
        Print(L"skipped: spp_identifiers (default safe; opt in with --spp-identifiers)");
    }
    if (!ProductKeyLayerOptIn(options.productKeys, options.skipSpp)) {
        Print(L"skipped: product_keys (default safe; opt in with --product-keys)");
    }
    if (!SppTokenRewriteOptIn(options.sppTokens, options.skipSpp)) {
        Print(L"skipped: spp_tokens (default safe; opt in with --spp-tokens)");
    }
    if (options.skipMsa) Print(L"skipped: msa_telemetry");
    if (!options.machineSid) Print(L"skipped: machine_sid (high-risk opt-in with --machine-sid; SAM/SECURITY/ProfileList SIDs)");
    if (options.skipTpm) {
        Print(L"skipped: tpm");
    } else if (!options.skipRegistry) {
        Print(L"tpm: ek_cert_cache_scrubbed=" + std::to_wstring(plan.tpmEkCertEntries) +
              L" ekpub_scrubbed=" + std::wstring(plan.tpmEkPubPlanned ? L"true" : L"false") +
              L" admin_caches_scrubbed=" + std::to_wstring(plan.tpmAdminCaches) +
              L" measured_logs_scrubbed=" + std::to_wstring(plan.tpmMeasuredLogs) +
              L" skipped=" + std::to_wstring(plan.tpmSkipped) +
              L" (registry/measured-log caches only; hardware EK/TPM2 not modified; TPM absent/disabled is a clean no-op)");
    }
    Print(L"apply ok");
    return 0;
}

int CmdRestore() {
    if (!FileExists(kJournalPath)) {
        RemoveGpuLiveMap();
        Print(L"restore: no journal at " + std::wstring(kJournalPath) + L"; nothing to undo");
        return 0;
    }
    JournalFile journal = ReadJournal();
    std::wstring errors;
    if (!RestoreRecords(journal.recs, errors)) {
        throw AppError("restore incomplete; journal kept at " + WideToUtf8(kJournalPath) + ":" +
                       WideToUtf8(errors));
    }
    RemoveJournal();
    RemoveGpuLiveMap();
    Print(L"restore ok: " + std::to_wstring(journal.recs.size()) + L" record(s) undone; journal removed; gpu_live_map_removed=true");
    return 0;
}

// ---------------------------------------------------------------------------
// scrub-net: keep volatile DHCP cache and derived network copies aligned with
// the active spoof. Windows DHCP rewrites DhcpGatewayHardware/DhcpDomain/
// DhcpDomainSearchList on every boot/lease, reintroducing the hardware gateway
// MAC and original DNS suffix; adapter class keys can retain the original MAC
// in Ndi\Params\NetworkAddress\default; NetworkList signatures created after
// apply get the original gateway MAC/DNS suffix; DHCPv6 DUID can be rewritten.
// This command is idempotent and run at apply time + by a scheduled task at
// boot/logon (and periodically); it is a no-op unless the journal/seed is
// present. Volatile DHCP caches are regenerated from the seed and restored
// naturally when the task is removed and the journal is restored; persistent
// values discovered after apply (static DNS, OneSettings, DUID/signature
// copies) are write-ahead journaled before the first mutation so restore is
// exact. The ARP entry is volatile and re-applied only when the current
// default route still matches the journaled ifIndex+gateway.
// ---------------------------------------------------------------------------
struct JournalSigMac {
    std::wstring subkey;
    Mac6 mac{};
};

bool FindJournalRegOriginal(const std::vector<JournalRec>& recs, const std::wstring& subkey,
                            const std::wstring& name, RegValue& out) {
    const std::wstring wantKey = LowerAscii(subkey);
    const std::wstring wantName = LowerAscii(name);
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg) continue;
        if (LowerAscii(rec.a) != wantKey || LowerAscii(rec.b) != wantName) continue;
        if (rec.c == L"ABSENT") continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        out.exists = true;
        out.type = static_cast<DWORD>(typeValue);
        out.data = rec.data;
        return true;
    }
    return false;
}

int ScrubGpuVbiosRegistry(const std::string& seedUtf8, const std::vector<JournalRec>& recs) {
    int updated = 0;
    auto scrubValue = [&](const std::wstring& subkey, const std::wstring& name) {
        try {
            RegValue original;
            if (!FindJournalRegOriginal(recs, subkey, name, original)) return;
            RegValue current = RegQueryValue(subkey, name);
            if (!current.exists) return;
            DWORD wantType = REG_NONE;
            Bytes wantData;
            if (!BuildDerivedVbiosData(seedUtf8, name, original, wantType, wantData)) return;
            if (current.type == wantType && current.data == wantData) return;
            RegSetValueData(subkey, name, wantType, wantData);
            ++updated;
        } catch (const std::exception&) {
            // Volatile/optional VBIOS values: leave untouched if not writable.
        }
    };
    try {
        const std::wstring classRoot = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + kDisplayClassGuid;
        for (const std::wstring& sub : RegEnumSubkeys(classRoot)) {
            if (sub.empty() || sub[0] < L'0' || sub[0] > L'9') continue;
            const std::wstring clsKey = classRoot + L"\\" + sub;
            for (const wchar_t* vn : {L"HardwareInformation.BiosString", L"VideoBiosVersion", L"VideoBiosDate"}) {
                scrubValue(clsKey, vn);
            }
        }
    } catch (const std::exception&) {
    }
    const std::wstring hwSys = L"HARDWARE\\DESCRIPTION\\System";
    for (const wchar_t* vn : {L"VideoBiosVersion", L"VideoBiosDate"}) {
        scrubValue(hwSys, vn);
    }
    return updated;
}

// Idempotent boot scrub for persisted GPU registry surfaces (v4.5.27): replays
// the catalog-derived PCI identity/display strings for display Enum instances
// and display-class keys from journal originals, then the existing VBIOS
// string/date derivation. Only writes when current materialized registry values
// differ (PnP re-enumeration/reset after boot); never touches the instance key
// path/PNPDeviceID, Driver/Service/ClassGUID or absent values. Unknown or
// malformed original identities are skipped safely.
int ScrubGpuRegistry(const std::string& seedUtf8, const std::vector<JournalRec>& recs,
                     int& vbiosUpdated) {
    int updated = 0;
    auto sameName = [](const std::wstring& valueName, const wchar_t* want) {
        return _wcsicmp(valueName.c_str(), want) == 0;
    };
    auto applyValue = [&](const std::wstring& subkey, const std::wstring& name,
                          DWORD wantType, const Bytes& wantData) {
        try {
            RegValue current = RegQueryValue(subkey, name);
            if (!current.exists) return;
            if (current.type == wantType && current.data == wantData) return;
            RegSetValueData(subkey, name, wantType, wantData);
            ++updated;
        } catch (const std::exception&) {
            // Volatile/optional GPU values: leave untouched if not writable.
        }
    };
    auto readJournalOrCurrentText = [&](const std::wstring& key, const std::wstring& name,
                                        std::string& out) {
        RegValue v;
        std::wstring text;
        if (FindJournalRegOriginal(recs, key, name, v) && DecodeRegText(v, text)) {
            out = WideToUtf8(text);
            return;
        }
        RegValue cur = RegQueryValue(key, name);
        if (DecodeRegText(cur, text)) out = WideToUtf8(text);
    };

    std::map<std::string, GpuDisplaySelection> byVenDev;
    const std::wstring enumPrefix = kEnumPciKey + L"\\";
    const std::wstring classPrefix =
        std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + kDisplayClassGuid + L"\\";
    std::map<std::wstring, std::wstring> enumKeys;
    std::map<std::wstring, std::wstring> classKeys;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg) continue;
        if (rec.a.compare(0, enumPrefix.size(), enumPrefix) == 0) {
            if (sameName(rec.b, L"HardwareID") || sameName(rec.b, L"CompatibleIDs") ||
                sameName(rec.b, L"DeviceDesc") || sameName(rec.b, L"Mfg")) {
                enumKeys.emplace(LowerAscii(rec.a), rec.a);
            }
        } else if (rec.a.compare(0, classPrefix.size(), classPrefix) == 0) {
            if (sameName(rec.b, L"MatchingDeviceId") || sameName(rec.b, L"DriverDesc") ||
                sameName(rec.b, L"HardwareInformation.AdapterString") ||
                sameName(rec.b, L"HardwareInformation.ChipType") ||
                sameName(rec.b, L"VideoProcessor") || sameName(rec.b, L"ProviderName")) {
                classKeys.emplace(LowerAscii(rec.a), rec.a);
            }
        }
    }

    // Pass 1: display Enum instances (PCI info/display strings).
    for (const auto& kv : enumKeys) {
        const std::wstring key = kv.second;
        try {
            RegValue cls = RegQueryValue(key, L"ClassGUID");
            if (!cls.exists || cls.type != REG_SZ ||
                _wcsicmp(RegStringFromBytes(cls.data).c_str(), kDisplayClassGuid.c_str()) != 0) {
                continue;
            }
            std::wstring devName;
            if (key.size() > enumPrefix.size()) {
                const std::wstring rest = key.substr(enumPrefix.size());
                const size_t slash = rest.find(L'\\');
                devName = (slash == std::wstring::npos) ? rest : rest.substr(0, slash);
            }
            GpuPciId orig = ParseGpuPciIdentity(devName);
            if (!orig.valid) {
                RegValue origHw;
                if (FindJournalRegOriginal(recs, key, L"HardwareID", origHw) &&
                    origHw.type == REG_MULTI_SZ) {
                    try {
                        for (const std::wstring& item : RegMultiStringFromBytes(origHw.data)) {
                            orig = ParseGpuPciIdentity(item);
                            if (orig.valid) break;
                        }
                    } catch (const std::exception&) {
                        orig = GpuPciId();
                    }
                }
            }
            if (!orig.valid) continue;
            std::string origDesc, origMfg;
            readJournalOrCurrentText(key, L"DeviceDesc", origDesc);
            readJournalOrCurrentText(key, L"Mfg", origMfg);
            const GpuDisplaySelection sel = SelectGpuDisplay(seedUtf8, orig, origMfg, origDesc);
            if (!sel.valid) continue;
            byVenDev[sel.orig.ven + ":" + sel.orig.dev] = sel;
            for (const wchar_t* vn : {L"HardwareID", L"CompatibleIDs"}) {
                RegValue origVal;
                if (!FindJournalRegOriginal(recs, key, vn, origVal)) continue;
                Bytes want;
                if (!BuildDerivedPciMulti(origVal, sel, want)) continue;
                applyValue(key, vn, REG_MULTI_SZ, want);
            }
            const struct {
                const wchar_t* name;
                const std::string* value;
            } stringFields[] = {{L"DeviceDesc", &sel.model}, {L"Mfg", &sel.vendor}};
            for (const auto& f : stringFields) {
                if (f.value->empty()) continue;
                RegValue origVal;
                if (!FindJournalRegOriginal(recs, key, f.name, origVal)) continue;
                DWORD wantType = REG_NONE;
                Bytes want;
                if (!EncodeStringLikeBytes(origVal, Utf8ToWide(*f.value), wantType, want)) continue;
                applyValue(key, f.name, wantType, want);
            }
        } catch (const std::exception&) {
        }
    }

    // Pass 2: display-class keys (MatchingDeviceId/display strings).
    for (const auto& kv : classKeys) {
        const std::wstring key = kv.second;
        try {
            RegValue origMd;
            const bool haveMd = FindJournalRegOriginal(recs, key, L"MatchingDeviceId", origMd);
            GpuPciId orig;
            if (haveMd && origMd.type == REG_SZ) orig = ParseGpuPciIdentity(RegStringFromBytes(origMd.data));
            GpuDisplaySelection sel;
            if (orig.valid) {
                auto it = byVenDev.find(orig.ven + ":" + orig.dev);
                if (it != byVenDev.end() && it->second.entry != nullptr) {
                    sel = it->second;
                    sel.orig = orig;
                    sel.derived = GpuPciIdFromCatalog(*sel.entry, orig);
                    sel.valid = sel.derived.valid;
                } else {
                    std::string origDesc, origMfg;
                    readJournalOrCurrentText(key, L"DriverDesc", origDesc);
                    readJournalOrCurrentText(key, L"ProviderName", origMfg);
                    sel = SelectGpuDisplay(seedUtf8, orig, origMfg, origDesc);
                }
            }
            if (haveMd && orig.valid && sel.valid && origMd.type == REG_SZ) {
                const std::wstring text = RegStringFromBytes(origMd.data);
                const std::wstring repl = RewritePciIdentityText(text, sel.orig, sel.derived);
                if (repl != text) applyValue(key, L"MatchingDeviceId", REG_SZ, RegStringBytes(repl));
            }
            if (sel.valid) {
                const struct {
                    const wchar_t* name;
                    const std::string* value;
                } fields[] = {
                    {L"DriverDesc", &sel.model},
                    {L"HardwareInformation.AdapterString", &sel.model},
                    {L"HardwareInformation.ChipType", &sel.model},
                    {L"VideoProcessor", &sel.model},
                    {L"ProviderName", &sel.vendor}};
                for (const auto& f : fields) {
                    if (f.value->empty()) continue;
                    RegValue origVal;
                    if (!FindJournalRegOriginal(recs, key, f.name, origVal)) continue;
                    DWORD wantType = REG_NONE;
                    Bytes want;
                    if (!EncodeStringLikeBytes(origVal, Utf8ToWide(*f.value), wantType, want)) continue;
                    applyValue(key, f.name, wantType, want);
                }
            }
        } catch (const std::exception&) {
        }
    }

    vbiosUpdated = ScrubGpuVbiosRegistry(seedUtf8, recs);
    return updated + vbiosUpdated;
}


// Idempotent boot scrub for activation/licensing registry caches: replays the
// deterministic derivation from journaled originals so a Windows refresh of
// DigitalProductId/DigitalProductId4, SPP identifier caches or MSLicensing
// ClientHWID is rewritten to the same seed-derived values. No-op when values
// are absent; SPP token store / live WMI license state untouched.
int ScrubActivationLicensing(const std::string& seedUtf8, const std::vector<JournalRec>& recs) {
    int updated = 0;
    auto applyValue = [&](const std::wstring& key, const std::wstring& name, DWORD wantType,
                          const Bytes& wantData) {
        try {
            RegValue cur = RegQueryValue(key, name);
            if (!cur.exists) return;
            if (cur.type == wantType && cur.data == wantData) return;
            if (!RegKeyWritable(key)) return;
            RegSetValueData(key, name, wantType, wantData);
            ++updated;
        } catch (const std::exception&) {
            // Optional/licensing cache values: leave untouched if not writable.
        }
    };
    const std::wstring curVerLower = LowerAscii(kActivationCurrentVersionKey);
    const std::wstring cvDefLower = LowerAscii(kActivationDefaultProductKey2Key);
    const std::wstring wowCvLower = LowerAscii(kActivationWowCurrentVersionKey);
    const std::wstring wowDefLower = LowerAscii(kActivationWowDefaultProductKey2Key);
    const std::wstring sppLower = LowerAscii(kActivationSppKey);
    const std::wstring sppWowLower = LowerAscii(kActivationSppWowKey);
    const std::wstring msLower = LowerAscii(kActivationMsLicensingHardwareKey);
    const std::wstring watLower = LowerAscii(kActivationWatStoreKey);
    const std::wstring watWowLower = LowerAscii(kActivationWatStoreWowKey);
    auto isDpidKey = [&](const std::wstring& k) {
        return k == curVerLower || k == cvDefLower || k == wowCvLower || k == wowDefLower;
    };
    std::string productIdSource;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        if (LowerAscii(rec.a) != curVerLower || LowerAscii(rec.b) != L"productid") continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue == REG_SZ) {
            productIdSource = WideToUtf8(RegStringFromBytes(rec.data));
            break;
        }
    }
    auto applySppValue = [&](const std::wstring& key, const std::wstring& name, DWORD origType,
                             const Bytes& origData, DWORD wantType, const Bytes& wantData) {
        try {
            RegValue cur = RegQueryValue(key, name);
            if (!cur.exists) return;
            if (!IsSppLiveIdentifierWriteAllowed(cur.type, cur.data, origType, origData, wantType,
                                                 wantData)) {
                return; // already derived or freshly refreshed by SPP: never clobber
            }
            if (!RegKeyWritable(key)) return;
            RegSetValueData(key, name, wantType, wantData);
            ++updated;
        } catch (const std::exception&) {
            // Optional/licensing cache values: leave untouched if not writable.
        }
    };
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        const DWORD origType = static_cast<DWORD>(typeValue);
        const std::wstring keyLower = LowerAscii(rec.a);
        const std::wstring nameLower = LowerAscii(rec.b);
        if (isDpidKey(keyLower) && nameLower == L"digitalproductid") {
            if (origType != REG_BINARY) continue;
            Bytes want;
            bool ok = (rec.data.size() == 50)
                          ? BuildDerivedDpid2(seedUtf8, rec.data, want)
                          : BuildDerivedDpid3(seedUtf8, rec.data, want, productIdSource);
            if (ok) applyValue(rec.a, rec.b, REG_BINARY, want);
        } else if (isDpidKey(keyLower) && nameLower == L"digitalproductid4") {
            if (origType != REG_BINARY) continue;
            Bytes want;
            if (BuildDerivedDpid4(seedUtf8, rec.data, want)) {
                applyValue(rec.a, rec.b, REG_BINARY, want);
            }
        } else if ((keyLower == sppLower || keyLower == sppWowLower) &&
                   IsSppIdentifierValueName(rec.b)) {
            DWORD wantType = REG_NONE;
            Bytes wantData;
            if (BuildDerivedSppIdentifierValue(seedUtf8, rec.b, origType, rec.data, wantType,
                                               wantData)) {
                applySppValue(rec.a, rec.b, origType, rec.data, wantType, wantData);
            }
        } else if (keyLower == msLower && nameLower == L"clienthwid") {
            if (origType != REG_BINARY) continue;
            Bytes want;
            if (BuildDerivedClientHwid(seedUtf8, rec.data, want)) {
                applyValue(rec.a, rec.b, REG_BINARY, want);
            }
        } else if ((keyLower == watLower || keyLower == watWowLower) &&
                   nameLower == L"machineid") {
            // WAT AdminObject\Store MachineId re-derives from the journaled
            // original using the shared wat-machine-id domain (idempotent).
            if (origType != REG_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (orig.empty()) continue;
            const std::string want = DeriveWatMachineIdText(seedUtf8, orig);
            if (!want.empty() && want != orig) {
                applyValue(rec.a, rec.b, REG_SZ, RegStringBytes(Utf8ToWide(want)));
            }
        }
    }
    return updated;
}

// Boot-time scrub for EAC Hardware\DeviceMap\Scsi Identifier/SerialNumber
// copies; derives from journaled originals and never rewrites non-disk paths.
int ScrubDeviceMapScsiFromJournal(const std::string& seedUtf8,
                                  const std::vector<JournalRec>& recs) {
    int updated = 0;
    const std::wstring prefix = kDeviceMapScsiKey + L"\\";
    const std::wstring enumScsiPrefix = L"system\\currentcontrolset\\enum\\scsi\\";
    std::vector<std::pair<std::string, std::string>> diskModels;
    for (const JournalRec& fr : recs) {
        if (fr.kind != RecKind::Reg || fr.c == L"ABSENT") continue;
        const std::wstring fa = LowerAscii(fr.a);
        if (fa.compare(0, enumScsiPrefix.size(), enumScsiPrefix) != 0) continue;
        if (LowerAscii(fr.b) != L"friendlyname") continue;
        uint64_t ft = 0;
        try { ft = ParseUint64(fr.c); } catch (const std::exception&) { continue; }
        if (ft != REG_SZ) continue;
        const std::string origF = WideToUtf8(RegStringFromBytes(fr.data));
        if (origF.empty()) continue;
        diskModels.push_back({origF, DiskProductToken(seedUtf8, origF)});
    }
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        if (!StartsWithFoldW(rec.a, prefix)) continue;
        if (rec.b != L"Identifier" && rec.b != L"SerialNumber") continue;
        uint64_t typeValue = 0;
        try { typeValue = ParseUint64(rec.c); } catch (const std::exception&) { continue; }
        if (typeValue != REG_SZ) continue;
        const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
        if (orig.empty()) continue;
        std::string want = DerivedDiskSerial(seedUtf8, orig);
        if (rec.b == L"Identifier") {
            want = DiskProductToken(seedUtf8, orig);
            for (const auto& dm : diskModels) {
                if (!dm.first.empty() && ContainsFold(orig, dm.first.c_str())) {
                    want = dm.second;
                    break;
                }
            }
        }
        if (want.empty() || want == orig) continue;
        try {
            if (!RegKeyWritable(rec.a)) continue;
            RegValue cur = RegQueryValue(rec.a, rec.b);
            if (cur.exists && cur.type == REG_SZ &&
                WideToUtf8(RegStringFromBytes(cur.data)) == want) continue;
            RegSetValueData(rec.a, rec.b, REG_SZ, RegStringBytes(Utf8ToWide(want)));
            ++updated;
        } catch (const std::exception&) {
        }
    }
    return updated;
}


// Idempotent boot scrub for all journaled CPU identity registry caches.
// Re-derives from journaled originals so values survive the volatile
// HARDWARE hive reset after reboot. Never touches files/persistence outside
// journaled registry values.
int ScrubCpuRegistry(const std::string& seedUtf8, const std::vector<JournalRec>& recs,
                     int& skipped) {
    int updated = 0;
    skipped = 0;
    const std::wstring cpuPrefix = std::wstring(kCentralProcessorKey) + L"\\";
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg) continue;
        const bool isCpu = rec.a.compare(0, cpuPrefix.size(), cpuPrefix) == 0;
        const bool isEnv = _wcsicmp(rec.a.c_str(), kSessionManagerEnvKey) == 0 &&
                           IsCpuEnvValueName(rec.b);
        if (!isCpu && !isEnv) continue;
        try {
            const bool absentBefore = (rec.c == L"ABSENT");
            const DWORD origType = absentBefore ? REG_NONE : static_cast<DWORD>(ParseUint64(rec.c));
            const std::string origName = isCpu ? FindCpuOrigName(recs, rec.a) : std::string();
            if (isCpu && origName.empty() &&
                _wcsicmp(rec.b.c_str(), L"ProcessorNameString") != 0) {
                skipped++;
                continue;
            }
            std::string context = isCpu ? origName : std::string();
            if (isEnv) {
                context = FindAnyCpuOrigName(recs);
                if (context.empty()) {
                    for (const JournalRec& rr : recs) {
                        if (rr.kind != RecKind::Reg || rr.c == L"ABSENT") continue;
                        if (_wcsicmp(rr.a.c_str(), kSessionManagerEnvKey) != 0) continue;
                        if (_wcsicmp(rr.b.c_str(), L"PROCESSOR_IDENTIFIER") != 0) continue;
                        try {
                            if (ParseUint64(rr.c) != REG_SZ) continue;
                        } catch (const std::exception&) { continue; }
                        std::string ident = WideToUtf8(RegStringFromBytes(rr.data));
                        const size_t comma = ident.find(", ");
                        if (comma != std::string::npos) ident = ident.substr(0, comma);
                        context = ident;
                        break;
                    }
                }
            }
            const CpuProfile* prof = SelectCpuProfile(seedUtf8, context, std::string());
            if (prof == nullptr) { skipped++; continue; }

            auto setString = [&](const std::string& want) {
                RegValue cur = RegQueryValue(rec.a, rec.b);
                if (cur.exists && cur.type == REG_SZ &&
                    WideToUtf8(RegStringFromBytes(cur.data)) == want) return;
                if (!RegKeyWritable(rec.a)) { skipped++; return; }
                RegSetValueData(rec.a, rec.b, REG_SZ, RegStringBytes(Utf8ToWide(want)));
                updated++;
            };
            auto setDword = [&](DWORD want) {
                RegValue cur = RegQueryValue(rec.a, rec.b);
                if (cur.exists && cur.type == REG_DWORD && cur.data.size() == 4) {
                    DWORD v = static_cast<DWORD>(cur.data[0]) | (static_cast<DWORD>(cur.data[1]) << 8) |
                              (static_cast<DWORD>(cur.data[2]) << 16) | (static_cast<DWORD>(cur.data[3]) << 24);
                    if (v == want) return;
                }
                if (!RegKeyWritable(rec.a)) { skipped++; return; }
                Bytes b = {static_cast<uint8_t>(want & 0xFF),
                           static_cast<uint8_t>((want >> 8) & 0xFF),
                           static_cast<uint8_t>((want >> 16) & 0xFF),
                           static_cast<uint8_t>((want >> 24) & 0xFF)};
                RegSetValueData(rec.a, rec.b, REG_DWORD, b);
                updated++;
            };

            if (isEnv) {
                if (_wcsicmp(rec.b.c_str(), L"PROCESSOR_IDENTIFIER") == 0) {
                    setString(DerivedCpuIdentifier(seedUtf8, context) + ", " +
                              DerivedCpuVendor(seedUtf8, context));
                } else if (_wcsicmp(rec.b.c_str(), L"PROCESSOR_LEVEL") == 0) {
                    setString(std::to_string(prof->family));
                } else if (_wcsicmp(rec.b.c_str(), L"PROCESSOR_REVISION") == 0) {
                    char rev[8];
                    std::snprintf(rev, sizeof(rev), "%02x%02x", prof->model, prof->stepping);
                    setString(rev);
                }
                continue;
            }

            if (rec.b == L"ProcessorNameString") {
                if (!absentBefore && origType != REG_SZ) { skipped++; continue; }
                setString(DerivedCpuName(seedUtf8, origName));
            } else if (rec.b == L"Identifier") {
                if (!absentBefore && origType != REG_SZ) { skipped++; continue; }
                setString(DerivedCpuIdentifier(seedUtf8, origName));
            } else if (rec.b == L"VendorIdentifier") {
                if (!absentBefore && origType != REG_SZ) { skipped++; continue; }
                setString(DerivedCpuVendor(seedUtf8, origName));
            } else if (rec.b == L"ProcessorId") {
                if (!absentBefore && origType != REG_SZ) { skipped++; continue; }
                setString(DerivedCpuProcessorId(seedUtf8, origName));
            } else if (rec.b == L"FeatureSet") {
                if (!absentBefore && origType != REG_DWORD) { skipped++; continue; }
                setDword(DerivedCpuFeatureSet(seedUtf8, origName));
            } else if (rec.b == L"~MHz") {
                if (!absentBefore && origType != REG_DWORD) { skipped++; continue; }
                setDword(DerivedCpuClockMhz(seedUtf8, origName));
            } else if (rec.b == L"Update Revision" || rec.b == L"Previous Update Revision") {
                if (absentBefore || origType != REG_BINARY || rec.data.empty() ||
                    rec.data.size() > 32) { skipped++; continue; }
                const Bytes want = DerivedCpuUcode(seedUtf8, origName, rec.b, rec.data);
                RegValue cur = RegQueryValue(rec.a, rec.b);
                if (cur.exists && cur.type == REG_BINARY && cur.data == want) continue;
                if (!RegKeyWritable(rec.a)) { skipped++; continue; }
                RegSetValueData(rec.a, rec.b, REG_BINARY, want);
                updated++;
            } else {
                skipped++;
            }
        } catch (const std::exception&) {
            skipped++;
        }
    }
    return updated;
}

// Replay product-key opt-in derivation from journal originals (runs after
// ScrubActivationLicensing so base DPID fields/ActivationId/ProductId are
// already re-derived, then CDKeyBytes/CDKey256Hash/Hash256/CRC32 are updated).
int ScrubActivationProductKeys(const std::string& seedUtf8,
                               const std::vector<JournalRec>& recs) {
    int updated = 0;
    const std::wstring curVerLower = LowerAscii(kActivationCurrentVersionKey);
    const std::wstring dpidKeys[] = {
        LowerAscii(kActivationCurrentVersionKey), LowerAscii(kActivationDefaultProductKeyKey),
        LowerAscii(kActivationDefaultProductKey2Key), LowerAscii(kActivationWowCurrentVersionKey),
        LowerAscii(kActivationWowDefaultProductKeyKey),
        LowerAscii(kActivationWowDefaultProductKey2Key)};
    auto isDpidKey = [&](const std::wstring& k) {
        for (const std::wstring& d : dpidKeys) {
            if (k == d) return true;
        }
        return false;
    };
    auto applyValue = [&](const std::wstring& key, const std::wstring& name, DWORD wantType,
                          const Bytes& wantData) {
        try {
            RegValue cur = RegQueryValue(key, name);
            if (!cur.exists) return;
            if (cur.type == wantType && cur.data == wantData) return;
            if (!RegKeyWritable(key)) return;
            RegSetValueData(key, name, wantType, wantData);
            ++updated;
        } catch (const std::exception&) {
        }
    };
    std::string productIdSource;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        if (LowerAscii(rec.a) != curVerLower || LowerAscii(rec.b) != L"productid") continue;
        try {
            if (ParseUint64(rec.c) == REG_SZ) {
                productIdSource = WideToUtf8(RegStringFromBytes(rec.data));
                break;
            }
        } catch (const std::exception&) {
        }
    }
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        const DWORD origType = static_cast<DWORD>(typeValue);
        const std::wstring keyLower = LowerAscii(rec.a);
        const std::wstring nameLower = LowerAscii(rec.b);
        if (isDpidKey(keyLower) && nameLower == L"digitalproductid") {
            if (origType != REG_BINARY) continue;
            Bytes want, pk;
            bool ok = (rec.data.size() == 50)
                          ? BuildDerivedDpid2(seedUtf8, rec.data, want)
                          : BuildDerivedDpid3(seedUtf8, rec.data, want, productIdSource);
            if (ok && rec.data.size() != 50 && BuildDerivedDpid3ProductKey(seedUtf8, want, pk)) {
                want = std::move(pk);
            }
            if (ok) applyValue(rec.a, rec.b, REG_BINARY, want);
        } else if (isDpidKey(keyLower) && nameLower == L"digitalproductid4") {
            if (origType != REG_BINARY) continue;
            Bytes want, pk;
            if (BuildDerivedDpid4(seedUtf8, rec.data, want) &&
                BuildDerivedDpid4ProductKey(seedUtf8, want, pk)) {
                want = std::move(pk);
                applyValue(rec.a, rec.b, REG_BINARY, want);
            }
        } else if ((keyLower == LowerAscii(kActivationSppKey) ||
                    keyLower == LowerAscii(kActivationSppWowKey)) &&
                   (nameLower == L"backupproductkeydefault" || nameLower == L"backupproductkey")) {
            if (origType != REG_SZ && origType != REG_EXPAND_SZ) continue;
            const std::string origText = WideToUtf8(RegStringFromBytes(rec.data));
            std::string repl;
            if (BuildDerivedProductKeyText(seedUtf8, origText, repl)) {
                applyValue(rec.a, rec.b, origType, RegStringBytes(Utf8ToWide(repl)));
            }
        }
    }
    return updated;
}

int ScrubActivationExtendedCaches(const std::string& seedUtf8,
                                  const std::vector<JournalRec>& recs) {
    int updated = 0;
    auto applyText = [&](const std::wstring& key, const std::wstring& name, DWORD type,
                         const std::wstring& want) {
        try {
            RegValue cur = RegQueryValue(key, name);
            if (!cur.exists) return;
            if (cur.type != REG_SZ && cur.type != REG_EXPAND_SZ) return;
            if (RegStringFromBytes(cur.data) == want) return;
            if (!RegKeyWritable(key)) return;
            RegSetValueData(key, name, type, RegStringBytes(want));
            ++updated;
        } catch (const std::exception&) {
        }
    };
    const std::wstring newTelemetry =
        Utf8ToWide(FormatUuid(DeriveUuid(seedUtf8, "telemetry-machine-id"), true, true, true));
    const std::wstring wsdKeyLower =
        LowerAscii(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\OneSettings\\WSD\\SetupPlatform\\QueryParameters");
    const std::wstring advKeyLower =
        LowerAscii(L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo");
    std::string productIdSource;
    for (const JournalRec& rec0 : recs) {
        if (rec0.kind != RecKind::Reg || rec0.c == L"ABSENT") continue;
        if (LowerAscii(rec0.a) != LowerAscii(kActivationCurrentVersionKey) ||
            LowerAscii(rec0.b) != L"productid") continue;
        uint64_t tv = 0;
        try { tv = ParseUint64(rec0.c); } catch (const std::exception&) { continue; }
        if (tv != REG_SZ) continue;
        const std::string s0 = WideToUtf8(RegStringFromBytes(rec0.data));
        if (!s0.empty()) { productIdSource = s0; break; }
    }
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        const DWORD origType = static_cast<DWORD>(typeValue);
        const std::wstring keyLower = LowerAscii(rec.a);
        const std::wstring nameLower = LowerAscii(rec.b);
        const std::string nameText = WideToUtf8(rec.b);
        // ProductId copies and InstallDate are def-derived from journal originals.
        if (nameLower == L"productid" && origType == REG_SZ) {
            if (keyLower == LowerAscii(kActivationCurrentVersionKey) ||
                keyLower == LowerAscii(kActivationDefaultProductKeyKey) ||
                keyLower == LowerAscii(kActivationDefaultProductKey2Key) ||
                keyLower == LowerAscii(kActivationWowCurrentVersionKey) ||
                keyLower == LowerAscii(kActivationWowDefaultProductKeyKey) ||
                keyLower == LowerAscii(kActivationWowDefaultProductKey2Key) ||
                keyLower == LowerAscii(kActivationIeRegistrationKey) ||
                keyLower == LowerAscii(kActivationWowIeRegistrationKey)) {
                const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
                const std::string source =
                    (keyLower == LowerAscii(kActivationCurrentVersionKey) || productIdSource.empty())
                        ? orig
                        : productIdSource;
                const std::wstring want = Utf8ToWide(DerivedProductId(seedUtf8, source));
                applyText(rec.a, rec.b, REG_SZ, want);
            }
            continue;
        }
        if (nameLower == L"installdate" && origType == REG_DWORD && rec.data.size() == 4 &&
            keyLower == LowerAscii(kActivationCurrentVersionKey)) {
            try {
                RegValue cur = RegQueryValue(rec.a, rec.b);
                if (!cur.exists || cur.type != REG_DWORD) continue;
                const uint32_t oldEpoch = ReadLe32At(rec.data, 0);
                Hash32 h = Sha256("hwidlab/hwidctl/v1/install-date:" + seedUtf8);
                uint32_t spanDays = 100 + ((static_cast<uint32_t>(h[0]) << 8 | h[1]) % 500);
                uint32_t delta = spanDays * 86400u;
                uint32_t wantEpoch = (oldEpoch > delta) ? (oldEpoch - delta) : oldEpoch;
                if (ReadLe32At(cur.data, 0) == wantEpoch) continue;
                if (!RegKeyWritable(rec.a)) continue;
                Bytes want(4, 0);
                WriteLe32At(want, 0, wantEpoch);
                RegSetValueData(rec.a, rec.b, REG_DWORD, want);
                ++updated;
            } catch (const std::exception&) {
            }
            continue;
        }
        // WAT AdminObject Store MachineId (EAC GetMachineId hashes this value).
        if (keyLower == LowerAscii(kActivationWatStoreKey) && nameLower == L"machineid" &&
            (origType == REG_SZ || origType == REG_EXPAND_SZ)) {
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            const std::string derived = DeriveWatMachineIdText(seedUtf8, orig);
            if (!orig.empty() && !derived.empty() && derived != orig) {
                applyText(rec.a, rec.b, origType, Utf8ToWide(derived));
            }
            continue;
        }
        // Windows Update client IDs + SusClientIdValidation drop-on-rotate.
        if (keyLower == LowerAscii(kWindowsUpdateKey) ||
            keyLower == LowerAscii(kWindowsUpdateWowKey)) {
            if (nameLower == L"susclientidvalidation") {
                try {
                    RegValue cur = RegQueryValue(rec.a, rec.b);
                    if (cur.exists && RegDeleteValueIfExists(rec.a, rec.b)) ++updated;
                } catch (const std::exception&) {
                }
                continue;
            }
            if (origType != REG_SZ && origType != REG_EXPAND_SZ) continue;
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (orig.empty()) continue;
            if (nameLower == L"susclientid") {
                const std::wstring want = Utf8ToWide(
                    FormatUuid(DeriveUuid(seedUtf8, "wu-susclientid"), false, false, true));
                applyText(rec.a, rec.b, origType, want);
            } else if (nameLower == L"clientid" || nameLower == L"wuclientid" ||
                       nameLower == L"pingid") {
                std::string repl;
                if (!DeriveActivationGuidText(seedUtf8, "wu-" + WideToUtf8(nameLower), orig, repl)) {
                    repl = DeriveFixedAsciiToken(seedUtf8, "wu-" + WideToUtf8(nameLower), orig);
                }
                if (repl != orig) applyText(rec.a, rec.b, origType, Utf8ToWide(repl));
            } else if (nameLower == L"accountdomainsid") {
                std::string repl;
                if (DeriveSid21Text(seedUtf8, orig, repl)) {
                    applyText(rec.a, rec.b, origType, Utf8ToWide(repl));
                }
            }
            continue;
        }
        // MSA / GDID local copies.
        if (keyLower.find(L"\\identitycrl\\") != std::wstring::npos) {
            if (keyLower.find(L"\\property") != std::wstring::npos &&
                IsHexText(nameText, 16)) {
                const std::string newName = DeriveMsaIdentityText(seedUtf8, nameText);
                if (newName.empty() || newName == nameText) continue;
                try {
                    RegValue oldCur = RegQueryValue(rec.a, rec.b);
                    if (!oldCur.exists) continue;
                    RegValue newCur = RegQueryValue(rec.a, Utf8ToWide(newName));
                    if (newCur.exists) continue;
                    if (!RegKeyWritable(rec.a)) continue;
                    Bytes newData = rec.data;
                    Bytes o(nameText.begin(), nameText.end());
                    Bytes r(newName.begin(), newName.end());
                    ReplaceSameLengthBytes(newData, o, r);
                    Bytes o16, r16;
                    for (char c : nameText) {
                        o16.push_back(static_cast<uint8_t>(c));
                        o16.push_back(0);
                    }
                    for (char c : newName) {
                        r16.push_back(static_cast<uint8_t>(c));
                        r16.push_back(0);
                    }
                    ReplaceSameLengthBytes(newData, o16, r16);
                    RegSetValueData(rec.a, Utf8ToWide(newName), origType, newData);
                    RegDeleteValueIfExists(rec.a, rec.b);
                    ++updated;
                } catch (const std::exception&) {
                }
            } else if (nameLower == L"lid" || nameLower == L"puid" || nameLower == L"gdid" ||
                       nameLower == L"deviceid" || nameLower == L"globaldeviceid" ||
                       nameLower == L"userpuid" || nameLower == L"cid") {
                if (origType != REG_SZ && origType != REG_EXPAND_SZ) continue;
                const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
                const std::string derived = DeriveMsaIdentityText(seedUtf8, orig);
                if (!derived.empty() && derived != orig) {
                    applyText(rec.a, rec.b, origType, Utf8ToWide(derived));
                }
            }
            continue;
        }
        // Telemetry / OneSettings caches.
        if (keyLower == advKeyLower && nameLower == L"id" && origType == REG_SZ) {
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (!orig.empty()) {
                Hash32 h = Sha256("hwidlab/adv-id/v1/" + seedUtf8 + ":" + orig);
                const std::string newId = HexEncode(Bytes(h.begin(), h.begin() + 16));
                applyText(rec.a, rec.b, REG_SZ, Utf8ToWide(newId));
            }
            continue;
        }
        if ((keyLower.find(L"\\onesettings\\") != std::wstring::npos ||
             keyLower.find(L"\\diagtrack") != std::wstring::npos ||
             keyLower.find(L"\\telemetry") != std::wstring::npos) &&
            (origType == REG_SZ || origType == REG_EXPAND_SZ)) {
            const std::string orig = WideToUtf8(RegStringFromBytes(rec.data));
            if (orig.empty()) continue;
            if (nameLower == L"deviceid" || nameLower == L"device-id" ||
                nameLower == L"machineid" || nameLower == L"temporarydeviceid") {
                if (keyLower.find(L"\\onesettings\\") != std::wstring::npos &&
                    (nameLower == L"deviceid" || nameLower == L"device-id")) {
                    applyText(rec.a, rec.b, origType, newTelemetry);
                } else {
                    const std::string derived = DeriveTelemetryDeviceIdText(seedUtf8, orig);
                    if (!derived.empty() && derived != orig) {
                        applyText(rec.a, rec.b, origType, Utf8ToWide(derived));
                    }
                }
            } else if (nameLower == L"puid" || nameLower == L"gdid" ||
                       nameLower == L"globaldeviceid") {
                const std::string derived = DeriveMsaIdentityText(seedUtf8, orig);
                if (!derived.empty() && derived != orig) {
                    applyText(rec.a, rec.b, origType, Utf8ToWide(derived));
                }
            }
            continue;
        }
        if (keyLower == LowerAscii(L"SOFTWARE\\Microsoft\\SQMClient") &&
            nameLower == L"machineid" && origType == REG_SZ) {
            applyText(rec.a, rec.b, REG_SZ, newTelemetry);
        }
    }
    return updated;
}

int ScrubSppTokenStore(const std::string& seedUtf8, const std::vector<JournalRec>& recs) {
    std::vector<SppTokenReplacement> reps;
    const std::wstring sppLower = LowerAscii(kActivationSppKey);
    const std::wstring sppWowLower = LowerAscii(kActivationSppWowKey);
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        uint64_t typeValue = 0;
        try {
            typeValue = ParseUint64(rec.c);
        } catch (const std::exception&) {
            continue;
        }
        if (typeValue > 0xFFFFFFFFULL) continue;
        const DWORD origType = static_cast<DWORD>(typeValue);
        const std::wstring keyLower = LowerAscii(rec.a);
        const std::wstring nameLower = LowerAscii(rec.b);
        if (keyLower == sppLower || keyLower == sppWowLower) {
            if (IsSppIdentifierValueName(rec.b)) {
                DWORD wantType = REG_NONE;
                Bytes want;
                if (!BuildDerivedSppIdentifierValue(seedUtf8, rec.b, origType, rec.data, wantType,
                                                    want)) {
                    continue;
                }
                if (origType == REG_SZ || origType == REG_EXPAND_SZ) {
                    AppendTokenTextReplacement(reps, WideToUtf8(RegStringFromBytes(rec.data)),
                                               WideToUtf8(RegStringFromBytes(want)));
                } else if (origType == REG_BINARY) {
                    AppendTokenBinaryReplacement(reps, rec.data, want);
                    const std::string ohex = HexEncode(rec.data);
                    const std::string rhex = HexEncode(want);
                    AppendTokenTextReplacement(reps, ohex, rhex);
                    if (!rec.data.empty() && rec.data.size() == want.size()) {
                        const std::string o64 = JournalBase64(std::string(
                            reinterpret_cast<const char*>(rec.data.data()), rec.data.size()));
                        const std::string r64 = JournalBase64(std::string(
                            reinterpret_cast<const char*>(want.data()), want.size()));
                        AppendTokenTextReplacement(reps, o64, r64);
                    }
                }
            } else if (nameLower == L"backupproductkeydefault" ||
                       nameLower == L"backupproductkey") {
                if (origType != REG_SZ && origType != REG_EXPAND_SZ) continue;
                const std::string origText = WideToUtf8(RegStringFromBytes(rec.data));
                std::string repl;
                if (BuildDerivedProductKeyText(seedUtf8, origText, repl)) {
                    AppendTokenTextReplacement(reps, origText, repl);
                }
            }
        }
        if ((nameLower == L"digitalproductid" || nameLower == L"digitalproductid4") &&
            origType == REG_BINARY) {
            Bytes cd;
            if (nameLower == L"digitalproductid4") {
                if (rec.data.size() < 1272) continue;
                cd.assign(rec.data.begin() + 808, rec.data.begin() + 824);
            } else {
                if (rec.data.size() < 164) continue;
                cd.assign(rec.data.begin() + 52, rec.data.begin() + 68);
            }
            std::string compact;
            if (!DecodeCdKeyBytes(cd, compact)) continue;
            const std::string derived = DeriveProductKeyCompact(seedUtf8, compact);
            AppendTokenTextReplacement(reps, FormatProductKeyCompact(compact),
                                       FormatProductKeyCompact(derived));
            AppendTokenTextReplacement(reps, compact, derived);
        }
    }
    if (reps.empty()) return 0;
    int updated = 0;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::File || rec.b != L"PRESENT") continue;
        const std::wstring lowerPath = LowerAscii(rec.a);
        if (lowerPath.size() < 10 ||
            lowerPath.compare(lowerPath.size() - 10, 10, L"tokens.dat") != 0) {
            continue;
        }
        Bytes cur;
        if (!ReadFileBytes(rec.a, cur)) continue;
        Bytes out;
        int count = 0;
        if (!RewriteTokenStoreV3(cur, reps, out, &count) || count == 0 || out == cur) continue;
        bool running = false;
        const bool wasRunning = SppServiceState(running) && running;
        if (wasRunning) SetSppServiceRunning(false);
        const bool wrote = WriteFileBytesFlushed(rec.a, out);
        if (wasRunning) SetSppServiceRunning(true);
        if (wrote) ++updated;
    }
    return updated;
}

int ScrubMachineSidLayer(const std::string& seedUtf8, const std::vector<JournalRec>& recs) {
    int updated = 0;
    const std::wstring polLower = LowerAscii(kMachineSidSecurityKey);
    const std::wstring samALower = LowerAscii(kMachineSidSamKeyA);
    const std::wstring samBLower = LowerAscii(kMachineSidSamKeyB);
    const std::wstring profLower = LowerAscii(kProfileListKey) + L"\\";
    for (const JournalRec& rec : recs) {
        if (rec.kind == RecKind::Reg && rec.c != L"ABSENT") {
            uint64_t typeValue = 0;
            try {
                typeValue = ParseUint64(rec.c);
            } catch (const std::exception&) {
                continue;
            }
            if (typeValue != REG_BINARY) continue;
            const std::wstring keyLower = LowerAscii(rec.a);
            const std::wstring nameLower = LowerAscii(rec.b);
            try {
                Bytes want;
                bool ok = false;
                bool match = false;
                if (keyLower == polLower && rec.b.empty()) {
                    ok = DeriveSidBinary(seedUtf8, rec.data, want);
                    match = true;
                } else if ((keyLower == samALower || keyLower == samBLower) &&
                           nameLower == L"v") {
                    ok = DeriveSamVLast12(seedUtf8, rec.data, want);
                    match = true;
                }
                if (!match || !ok) continue;
                RegValue cur = RegQueryValue(rec.a, rec.b);
                if (!cur.exists || cur.type != REG_BINARY) continue;
                if (cur.data == want) continue;
                if (!RegKeyWritable(rec.a)) continue;
                RegSetValueData(rec.a, rec.b, REG_BINARY, want);
                ++updated;
            } catch (const std::exception&) {
            }
        } else if (rec.kind == RecKind::KeyTree && rec.b == L"old" && rec.c == L"PRESENT") {
            const std::wstring keyLower = LowerAscii(rec.a);
            if (keyLower.compare(0, profLower.size(), profLower) != 0) continue;
            const size_t slash = rec.a.rfind(L'\\');
            if (slash == std::wstring::npos) continue;
            const std::string oldSid = WideToUtf8(rec.a.substr(slash + 1));
            uint32_t a = 0, b = 0, c = 0;
            size_t tail = 0;
            if (!ParseSid21Prefix(oldSid, a, b, c, tail)) continue;
            std::string newSid;
            if (!DeriveSid21Text(seedUtf8, oldSid, newSid) || newSid == oldSid) continue;
            const std::wstring newPath = rec.a.substr(0, slash + 1) + Utf8ToWide(newSid);
            try {
                if (!RegKeyExists(rec.a) || RegKeyExists(newPath)) continue;
                RegTree tree = DeserializeRegTree(rec.data);
                bool sidFound = false;
                for (RegTreeValue& v : tree.values) {
                    if (_wcsicmp(v.name.c_str(), L"Sid") == 0 && v.type == REG_BINARY) {
                        Bytes nd;
                        if (DeriveSidBinary(seedUtf8, v.data, nd)) {
                            v.data = std::move(nd);
                            sidFound = true;
                        }
                    }
                }
                if (!sidFound) continue;
                DeleteRegKeyTree(rec.a);
                WriteRegTreeRecursive(newPath, tree);
                ++updated;
            } catch (const std::exception&) {
            }
        }
    }
    return updated;
}

bool IsHexWchar(wchar_t c) {
    return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F');
}

bool LooksLikeGuidKey(const std::wstring& s) {
    if (s.size() != 38 || s.front() != L'{' || s.back() != L'}') return false;
    static const int kParts[5] = {8, 4, 4, 4, 12};
    size_t pos = 1;
    for (int part = 0; part < 5; ++part) {
        for (int k = 0; k < kParts[part]; ++k) {
            if (pos >= s.size() || !IsHexWchar(s[pos++])) return false;
        }
        if (part < 4) {
            if (pos >= s.size() || s[pos++] != L'-') return false;
        }
    }
    return pos == s.size() - 1;
}

// Boot-time scrub for cached OEM IDs / firmware UUID copies that Windows keeps
// outside the live SMBIOS views. Idempotent and only runs while a spoof journal
// is present. Never touches kernel-managed HKLM\HARDWARE\ACPI or Enum\ACPI.
int ScrubOemCaches(bool quiet) {
    if (!FileExists(kJournalPath)) return 0;
    std::wstring journalSeed;
    Bytes smbiosOriginal;
    bool haveSmbiosOriginal = false;
    try {
        JournalFile jf = ReadJournal();
        if (IsValidSeedText(jf.seed)) journalSeed = jf.seed;
        for (const JournalRec& rec : jf.recs) {
            if (rec.kind != RecKind::Reg) continue;
            if (_wcsicmp(rec.a.c_str(), kMssmbiosDataKey) != 0 ||
                _wcsicmp(rec.b.c_str(), kMssmbiosDataValue) != 0) continue;
            if (rec.c == L"ABSENT") break;
            try {
                const uint64_t typeValue = ParseUint64(rec.c);
                if (typeValue == REG_BINARY && !rec.data.empty()) {
                    smbiosOriginal = rec.data;
                    haveSmbiosOriginal = true;
                }
            } catch (const std::exception&) {
            }
            break;
        }
    } catch (const std::exception&) {
    }
    SmbiosIdentity id;
    bool haveDerivedSmbios = false;
    Bytes derivedSmbios;
    if (haveSmbiosOriginal && !journalSeed.empty()) {
        SmbiosTablePatchInfo info;
        if (BuildDerivedSmbiosTable(WideToUtf8(journalSeed), smbiosOriginal, derivedSmbios, &info)) {
            haveDerivedSmbios = true;
            id = ParseSmbiosIdentityBlob(derivedSmbios);
        }
    }
    if (!id.ok && !id.hasType0 && !id.hasType1 && !id.hasType2 && !id.hasType3) {
        id = ReadSmbiosIdentity();
    }
    int updated = 0, skipped = 0, hcRemoved = 0, hcFailed = 0, cacheUpdated = 0;
    int cacheAlready = 0, cacheSkipped = 0;

    auto syncVal = [&](const std::wstring& key, const std::wstring& name,
                       const std::string& live) {
        if (live.empty()) return;
        RegValue v;
        try { v = RegQueryValue(key, name); } catch (const std::exception&) { skipped++; return; }
        if (!v.exists || v.type != REG_SZ) return;
        const std::wstring expected = Utf8ToWide(live);
        if (RegStringFromBytes(v.data) == expected) return;
        if (!RegKeyWritable(key)) { skipped++; return; }
        try {
            RegSetValueData(key, name, REG_SZ, RegStringBytes(expected));
            updated++;
        } catch (const std::exception&) {
            skipped++;
        }
    };

    if (id.hasType0 || id.hasType1 || id.hasType2 || id.hasType3) {
        const std::wstring si = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
        const std::wstring hc = L"SYSTEM\\HardwareConfig\\Current";
        const std::wstring hb = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
        for (const std::wstring& key : {si, hc, hb}) {
            syncVal(key, L"SystemManufacturer", id.manufacturer);
            syncVal(key, L"SystemProductName", id.product);
            syncVal(key, L"SystemVersion", id.version);
            syncVal(key, L"SystemSKU", id.sku);
            syncVal(key, L"SystemFamily", id.family);
            syncVal(key, L"SystemSerialNumber", id.serial);
            syncVal(key, L"SystemUUID", id.uuid);
            syncVal(key, L"BIOSVendor", id.biosVendor);
            syncVal(key, L"BIOSVersion", id.biosVersion);
            syncVal(key, L"BIOSReleaseDate", id.biosDate);
            syncVal(key, L"BaseBoardManufacturer", id.boardManufacturer);
            syncVal(key, L"BaseBoardProduct", id.boardProduct);
            syncVal(key, L"BaseBoardVersion", id.boardVersion);
            syncVal(key, L"BaseBoardSerialNumber", id.boardSerial);
            syncVal(key, L"BaseBoardAssetTag", id.boardAsset);
            syncVal(key, L"ChassisManufacturer", id.chassisManufacturer);
            syncVal(key, L"ChassisVersion", id.chassisVersion);
            syncVal(key, L"ChassisSerialNumber", id.chassisSerial);
            syncVal(key, L"ChassisAssetTag", id.chassisAsset);
        }
    }

    // HardwareConfig keeps one key per firmware UUID; remove leftover original
    // UUID keys once the spoofed UUID is active so old UUID strings do not stay.
    if (!id.uuid.empty()) {
        const std::wstring root = L"SYSTEM\\HardwareConfig";
        try {
            const std::wstring live = AsciiToWide(id.uuid);
            for (const std::wstring& sub : RegEnumSubkeys(root)) {
                if (!LooksLikeGuidKey(sub)) continue;
                std::wstring inner = sub.substr(1, sub.size() - 2);
                if (_wcsicmp(inner.c_str(), live.c_str()) == 0) continue;
                try {
                    DeleteRegKeyTree(root + L"\\" + sub);
                    hcRemoved++;
                } catch (const std::exception&) {
                    hcFailed++;
                }
            }
        } catch (const std::exception&) {
            hcFailed++;
        }
    }

    // The mssmbios service stores a copy of the raw SMBIOS table in its Data
    // value. Replay from the journaled original when the current blob is the
    // original (rewrite to derived) or already derived (no-op); never clobber
    // an unrelated refresh that matches neither. Legacy journals without an
    // SMBiosData record keep the old live-raw sync behavior.
    try {
        if (haveSmbiosOriginal && !journalSeed.empty()) {
            RegValue cur = RegQueryValue(kMssmbiosDataKey, kMssmbiosDataValue);
            if (cur.exists && cur.type == REG_BINARY && haveDerivedSmbios) {
                switch (DecideSmbiosCacheScrub(smbiosOriginal, derivedSmbios, cur.data)) {
                    case SmbiosCacheScrubAction::WriteDerived:
                        if (RegKeyWritable(kMssmbiosDataKey)) {
                            RegSetValueData(kMssmbiosDataKey, kMssmbiosDataValue, REG_BINARY,
                                            derivedSmbios);
                            cacheUpdated++;
                        } else {
                            cacheSkipped++;
                        }
                        break;
                    case SmbiosCacheScrubAction::AlreadyDerived:
                        cacheAlready++;
                        break;
                    case SmbiosCacheScrubAction::SkipUnrelated:
                        cacheSkipped++;
                        break;
                }
            } else {
                cacheSkipped++;
            }
        } else {
            Bytes raw;
            std::string reason;
            if (ReadLiveSmbiosRaw(raw, reason)) {
                RegValue cur = RegQueryValue(kMssmbiosDataKey, kMssmbiosDataValue);
                if (cur.exists && cur.type == REG_BINARY && cur.data != raw &&
                    RegKeyWritable(kMssmbiosDataKey)) {
                    RegSetValueData(kMssmbiosDataKey, kMssmbiosDataValue, REG_BINARY, raw);
                    cacheUpdated++;
                }
            }
        }
    } catch (const std::exception&) {
        skipped++;
        cacheSkipped++;
    }

    if (!quiet) {
        Print(L"scrub-oem: updated=" + std::to_wstring(updated) +
              L" skipped=" + std::to_wstring(skipped) +
              L" hardwareconfig_stale_removed=" + std::to_wstring(hcRemoved) +
              L" hardwareconfig_failed=" + std::to_wstring(hcFailed) +
              L" smbios_cache_updated=" + std::to_wstring(cacheUpdated) +
              L" smbios_cache_already_derived=" + std::to_wstring(cacheAlready) +
              L" smbios_cache_skipped=" + std::to_wstring(cacheSkipped));
    }
    return 0;
}

int CmdScrubOem(bool quiet) { return ScrubOemCaches(quiet); }


// Idempotent boot scrub for the v5 disk/volume registry layers: replays the
// deterministic derivations from journaled originals when Windows/PnP
// restores original values after reboot or creates refreshed copies. The
// journal is never modified here; restore still uses the original records.
int ScrubDiskVolumeRegistry(const std::string& seed, const std::vector<JournalRec>& recs) {
    int updated = 0;
    const std::wstring scsiPrefix = L"system\\currentcontrolset\\enum\\scsi\\";
    const std::wstring mountedLower = LowerAscii(kMountedDevicesKey);

    // Reconstruct disk PnP identities from journaled original Enum\SCSI values.
    struct ScsiInstanceState {
        std::wstring dev;
        std::wstring instKey;
        std::map<std::wstring, RegValue> orig;
    };
    std::map<std::wstring, ScsiInstanceState> scsiInst;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        const std::wstring lower = LowerAscii(rec.a);
        if (lower.compare(0, scsiPrefix.size(), scsiPrefix) != 0) continue;
        const std::wstring rest = rec.a.substr(scsiPrefix.size());
        const size_t slash = rest.find(L'\\');
        if (slash == std::wstring::npos || slash == 0 || slash + 1 >= rest.size()) continue;
        const std::wstring devLower = LowerAscii(rest.substr(0, slash));
        const std::wstring instLower = LowerAscii(rec.a);
        ScsiInstanceState& st = scsiInst[instLower];
        if (st.instKey.empty()) {
            st.dev = rest.substr(0, slash);
            st.instKey = rec.a;
        }
        uint64_t typeVal = 0;
        try { typeVal = ParseUint64(rec.c); } catch (const std::exception&) { continue; }
        if (typeVal > 0xFFFFFFFFULL) continue;
        RegValue v;
        v.exists = true;
        v.type = static_cast<DWORD>(typeVal);
        v.data = rec.data;
        st.orig[LowerAscii(rec.b)] = std::move(v);
        (void)devLower;
    }
    std::map<std::wstring, DiskPnpIdentity> diskMap;
    std::map<std::wstring, std::string> devIdToModelLower;
    for (auto& kv : scsiInst) {
        ScsiInstanceState& st = kv.second;
        if (st.dev.empty()) continue;
        auto itFn = st.orig.find(L"friendlyname");
        if (itFn == st.orig.end() || itFn->second.type != REG_SZ) continue;
        const std::string orig = WideToUtf8(RegStringFromBytes(itFn->second.data));
        if (orig.empty()) continue;
        const std::string derivedModel = DiskProductToken(seed, orig);
        DiskPnpIdentity idn;
        idn.modelRaw = derivedModel;
        idn.oldFriendlyRaw = orig;
        idn.modelEnc = EncodeDiskHardwareToken(derivedModel);
        idn.vendorEnc = DerivedDiskVendorId(derivedModel);
        idn.vendorPad8 = FitDiskHardwareWidth(idn.vendorEnc, 8);
        idn.oldFriendlyEnc = EncodeDiskHardwareToken(orig);
        std::string oldVendor, oldProduct, oldRev;
        ParseDiskScsiIdParts("SCSI\\" + WideToUtf8(st.dev), oldVendor, oldProduct, oldRev);
        auto harvest = [&](const wchar_t* key) {
            auto it = st.orig.find(key);
            if (it == st.orig.end()) return;
            const RegValue& v = it->second;
            if (v.type == REG_SZ) {
                ParseDiskScsiIdParts(WideToUtf8(RegStringFromBytes(v.data)), oldVendor,
                                     oldProduct, oldRev);
            } else if (v.type == REG_MULTI_SZ) {
                try {
                    for (const std::wstring& item : ParseMultiSzList(v.data))
                        ParseDiskScsiIdParts(WideToUtf8(item), oldVendor, oldProduct, oldRev);
                } catch (const std::exception&) {}
            }
        };
        harvest(L"devicedesc");
        harvest(L"hardwareid");
        harvest(L"compatibleids");
        if (oldProduct.empty()) oldProduct = orig;
        idn.revision = DerivedDiskRevision(seed, oldRev, oldProduct, "");
        idn.oldProductEnc = EncodeDiskHardwareToken(oldProduct);
        if (!oldVendor.empty())
            idn.oldVendorPad8 = FitDiskHardwareWidth(EncodeDiskHardwareToken(oldVendor), 8);
        idn.oldRev = oldRev;
        const std::wstring devLower = LowerAscii(st.dev);
        diskMap[devLower] = idn;
        devIdToModelLower[devLower] = derivedModel;
    }

    // Reconstruct volume alias mapping from journaled MountedDevices records.
    std::map<std::wstring, std::wstring> volumeMap;
    struct OldAlias { std::wstring guidLower; Bytes data; bool used = false; };
    std::vector<OldAlias> oldAliases;
    struct NewAlias { std::wstring guidText; Bytes data; };
    std::vector<NewAlias> newAliases;
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg) continue;
        if (LowerAscii(rec.a) != mountedLower) continue;
        MountedVolumeAlias alias;
        if (!ParseMountedVolumeAliasName(rec.b, alias)) continue;
        if (rec.c == L"ABSENT") {
            newAliases.push_back({alias.guidText, rec.data});
        } else {
            oldAliases.push_back({LowerAscii(alias.guidText), rec.data, false});
        }
    }
    for (const NewAlias& na : newAliases) {
        for (OldAlias& oa : oldAliases) {
            if (!oa.used && oa.data == na.data) {
                volumeMap[oa.guidLower] = na.guidText;
                oa.used = true;
                break;
            }
        }
    }

    // Replay value records for this layer's registry surfaces.
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
        uint64_t typeVal = 0;
        try { typeVal = ParseUint64(rec.c); } catch (const std::exception&) { continue; }
        if (typeVal > 0xFFFFFFFFULL) continue;
        const DWORD origType = static_cast<DWORD>(typeVal);
        const std::wstring keyLower = LowerAscii(rec.a);
        const std::wstring nameLower = LowerAscii(rec.b);
        const bool scsiSurface = keyLower.compare(0, scsiPrefix.size(), scsiPrefix) == 0;
        const bool serviceEnum = keyLower.find(L"\\services\\") != std::wstring::npos &&
                                 keyLower.size() >= 5 &&
                                 keyLower.compare(keyLower.size() - 5, 5, L"\\enum") == 0;
        const bool deviceMapSurface =
            keyLower.find(L"\\hardware\\devicemap\\scsi") != std::wstring::npos;
        const bool storageSurface =
            keyLower.find(L"\\enum\\storage\\") != std::wstring::npos ||
            keyLower.find(L"\\control\\deviceclasses\\") != std::wstring::npos ||
            keyLower.find(L"\\control\\class\\") != std::wstring::npos ||
            keyLower.find(L"\\services\\volsnap") != std::wstring::npos ||
            keyLower.find(L"\\services\\volmgr") != std::wstring::npos ||
            keyLower.find(L"\\mountpoints2") != std::wstring::npos ||
            (keyLower == mountedLower && IsMountedVolumeAliasValueName(rec.b));
        const bool containerSurface = nameLower == L"containerid";
        if (!scsiSurface && !serviceEnum && !storageSurface && !containerSurface &&
            !deviceMapSurface) continue;

        RegValue original;
        original.exists = true;
        original.type = origType;
        original.data = rec.data;
        Bytes want;
        bool haveWant = false;

        if (containerSurface && origType == REG_SZ) {
            std::wstring text = RegStringFromBytes(rec.data);
            const bool braces = text.size() == 38 && text.front() == L'{' && text.back() == L'}';
            std::wstring core = braces ? text.substr(1, 36) : text;
            Uuid16 orig{};
            if (ParseGuidCanonicalW(core, orig)) {
                const Uuid16 derived = DeriveUuidStruct(seed, "container-id:" +
                                                              WideToUtf8(LowerAscii(core)));
                const std::wstring newText = FormatGuidStructW(derived, braces,
                                                               GuidTextHasUpper(core));
                if (newText != text) {
                    want = RegStringBytes(newText);
                    haveWant = true;
                }
            }
        } else if (keyLower == mountedLower) {
            // MountedDevices alias records are handled below (name moves /
            // boot-safe data preservation + journal replay).
            continue;
        } else if (scsiSurface) {
            const std::wstring rest = rec.a.substr(scsiPrefix.size());
            const size_t slash = rest.find(L'\\');
            if (slash == std::wstring::npos) continue;
            const std::wstring devLower = LowerAscii(rest.substr(0, slash));
            auto it = diskMap.find(devLower);
            if (nameLower == L"friendlyname" && origType == REG_SZ) {
                auto mit = devIdToModelLower.find(devLower);
                if (mit != devIdToModelLower.end()) {
                    want = RegStringBytes(Utf8ToWide(mit->second));
                    haveWant = true;
                }
            } else if (it != diskMap.end()) {
                const DiskPnpIdentity& idn = it->second;
                if (origType == REG_SZ) {
                    const std::string cur = WideToUtf8(RegStringFromBytes(rec.data));
                    const std::string next = RewriteDiskIdentityText(cur, idn);
                    if (next != cur) {
                        want = RegStringBytes(Utf8ToWide(next));
                        haveWant = true;
                    }
                } else if (origType == REG_MULTI_SZ) {
                    try {
                        std::vector<std::wstring> items = ParseMultiSzList(rec.data);
                        bool changed = false;
                        for (std::wstring& item : items) {
                            const std::string cur = WideToUtf8(item);
                            const std::string next = RewriteDiskIdentityText(cur, idn);
                            if (next != cur) { item = Utf8ToWide(next); changed = true; }
                        }
                        if (changed) {
                            want = EncodeMultiSzList(items);
                            haveWant = true;
                        }
                    } catch (const std::exception&) {}
                }
            }
        }
        if (!haveWant && deviceMapSurface &&
            (origType == REG_SZ || origType == REG_EXPAND_SZ)) {
            const std::string oldUtf8 = WideToUtf8(RegStringFromBytes(rec.data));
            const std::string newUtf8 = DeriveDeviceMapValue(seed, rec.b, oldUtf8,
                                                             diskMap, volumeMap);
            if (newUtf8 != oldUtf8) {
                want = RegStringBytes(Utf8ToWide(newUtf8));
                haveWant = true;
            }
        }
        if (!haveWant && (serviceEnum || storageSurface || deviceMapSurface)) {
            const bool allBraced = keyLower.find(L"\\mountpoints2") != std::wstring::npos;
            if (RewriteRegValueDataForDiskVolume(seed, origType, rec.data, diskMap, volumeMap,
                                                 true, allBraced, want)) {
                haveWant = true;
            }
        }
        if (!haveWant || want == original.data) continue;
        try {
            RegValue cur = RegQueryValue(rec.a, rec.b);
            if (!cur.exists || cur.type != origType) continue;
            if (cur.data == want) continue;
            // Only touch untouched originals or already-derived copies; leave a
            // refreshed/unrelated value from Windows untouched.
            if (cur.data != original.data) continue;
            RegSetValueData(rec.a, rec.b, origType, want);
            updated++;
        } catch (const std::exception&) {
        }
    }

    // MountedDevices alias replay: ensure derived alias entries exist with the
    // original (boot-safe) binary blobs and old aliases stay removed.
    for (const JournalRec& rec : recs) {
        if (rec.kind != RecKind::Reg) continue;
        if (LowerAscii(rec.a) != mountedLower) continue;
        MountedVolumeAlias alias;
        if (!ParseMountedVolumeAliasName(rec.b, alias)) continue;
        try {
            if (rec.c == L"ABSENT") {
                RegValue cur = RegQueryValue(kMountedDevicesKey, rec.b);
                if (!cur.exists) {
                    RegSetValueData(kMountedDevicesKey, rec.b, REG_BINARY, rec.data);
                    updated++;
                } else if (cur.exists && cur.type == REG_BINARY && cur.data != rec.data) {
                    // Keep the derived alias's original immutable volume ID.
                    RegSetValueData(kMountedDevicesKey, rec.b, REG_BINARY, rec.data);
                    updated++;
                }
            } else {
                if (RegDeleteValueIfExists(kMountedDevicesKey, rec.b)) updated++;
            }
        } catch (const std::exception&) {
        }
    }

    // Replay journaled key moves (DeviceContainers / MountPoints2 recreated by
    // PnP/Explorer after reboot). Old keys are removed once their derived
    // counterpart exists; journal restore still recreates originals.
    for (size_t i = 0; i + 1 < recs.size(); ++i) {
        if (recs[i].kind != RecKind::KeyTree || recs[i + 1].kind != RecKind::KeyTree) continue;
        if (recs[i].b != L"old" || recs[i + 1].b != L"new") continue;
        const std::wstring oldPath = recs[i].a;
        const std::wstring newPath = recs[i + 1].a;
        if (oldPath == newPath) continue;
        const std::wstring oldLower = LowerAscii(oldPath);
        const bool mount = oldLower.find(L"\\mountpoints2") != std::wstring::npos;
        const bool container = oldLower.find(L"\\devicecontainers") != std::wstring::npos;
        if (!mount && !container) continue;
        try {
            const bool oldExists = RegKeyExists(oldPath);
            const bool newExists = RegKeyExists(newPath);
            if (newExists && oldExists) {
                DeleteRegKeyTree(oldPath);
                updated++;
            } else if (oldExists && !newExists) {
                RegTree tree = ReadRegTree(oldPath);
                if (mount) {
                    RewriteMountPointsTree(tree, seed, volumeMap);
                } else {
                    static const std::map<std::wstring, DiskPnpIdentity> kNoDisk;
                    std::function<void(RegTree&)> scrub = [&](RegTree& t) {
                        for (RegTreeValue& v : t.values) {
                            if (v.type != REG_SZ && v.type != REG_EXPAND_SZ &&
                                v.type != REG_MULTI_SZ) continue;
                            Bytes nd;
                            if (RewriteRegValueDataForDiskVolume(seed, v.type, v.data, kNoDisk,
                                                                 volumeMap, true, false, nd))
                                v.data = std::move(nd);
                        }
                        for (auto& c : t.subkeys) scrub(c.second);
                    };
                    scrub(tree);
                }
                WriteRegTreeRecursive(newPath, tree);
                DeleteRegKeyTree(oldPath);
                updated++;
            }
        } catch (const std::exception&) {
        }
    }
    return updated;
}

int CmdScrubNet(bool quiet) {
    if (!FileExists(kJournalPath)) return 0;
    // The scheduled boot scrub also aligns cached OEM/SMBIOS copies; keep this
    // silent here so existing callers/task XML continue to work unchanged.
    ScrubOemCaches(true);
    std::wstring seed;
    std::vector<JournalRec> journalRecs;
    JournalFile journal;
    bool haveJournal = false;
    try {
        journal = ReadJournal();
        seed = journal.seed;
        journalRecs = journal.recs;
        haveJournal = true;
    } catch (const std::exception&) {
        seed.clear();
    }
    bool tpmLayerActive = false;
    TpmScrubResult tpmScrub;
    if (haveJournal) {
        tpmLayerActive = JournalTpmLayerActive(journal);
        if (tpmLayerActive) {
            try {
                tpmScrub = ScrubTpmCaches();
            } catch (const std::exception&) {
                tpmScrub.failed++;
            }
        }
    }
    if (seed.empty()) {
        // Legacy V2 fallback: filter service stored the master seed.
        RegValue sv = RegQueryValue(L"SYSTEM\\CurrentControlSet\\Services\\OemCfgFilter\\Parameters", L"Seed");
        if (sv.exists && sv.type == REG_SZ) seed = RegStringFromBytes(sv.data);
    }
    if (!seed.empty() && !IsValidSeedText(seed)) {
        throw AppError("journal seed is invalid (expected 1-63 printable ASCII characters)", 1);
    }
    if (seed.empty()) {
        if (!quiet && tpmLayerActive) {
            Print(L"scrub-net: tpm_cert_cache_removed=" + std::to_wstring(tpmScrub.certEntriesRemoved) +
                  L" tpm_identity_values_removed=" + std::to_wstring(tpmScrub.identityValuesRemoved) +
                  L" tpm_admin_values_removed=" + std::to_wstring(tpmScrub.adminValuesRemoved) +
                  L" tpm_admin_trees_removed=" + std::to_wstring(tpmScrub.adminTreesRemoved) +
                  L" tpm_measured_logs_removed=" + std::to_wstring(tpmScrub.measuredLogsRemoved) +
                  L" tpm_skipped=" + std::to_wstring(tpmScrub.skipped) +
                  L" tpm_failed=" + std::to_wstring(tpmScrub.failed));
        }
        return 0;
    }
    const std::string seedUtf8 = WideToUtf8(seed);
    const Mac6 spoofGw = DeriveMac(seedUtf8);
    bool journalDirty = false;
    const bool canJournalNew = haveJournal && !journal.seed.empty() && IsValidSeedText(journal.seed);
    // Write persistent values discovered/rewritten after apply. A new value is
    // journaled (original or ABSENT) and flushed before the first mutation so
    // restore can undo it exactly. Volatile DHCP caches keep their existing
    // regenerate-on-lease behavior and are not routed through this helper.
    auto writePersistent = [&](const std::wstring& key, const std::wstring& name, DWORD type,
                               const Bytes& data) -> bool {
        RegValue cur;
        try { cur = RegQueryValue(key, name); } catch (const std::exception&) { return false; }
        if (cur.exists && cur.type == type && cur.data == data) return false;
        const bool hadRec = JournalHasRegRecord(journal, key, name);
        if (!hadRec) {
            if (!canJournalNew) return false;
            try {
                if (!JournalEnsureRegRecord(journal, key, name, journalDirty)) return false;
                FlushJournalIfDirty(journal, journalDirty);
            } catch (const std::exception&) {
                return false;
            }
        }
        try {
            RegSetValueData(key, name, type, data);
            return true;
        } catch (const std::exception&) {
            return false;
        }
    };

    // Re-apply the journaled static gateway neighbor after reboot (neighbor
    // cache is volatile). Only when the current default route still matches
    // the journaled ifIndex+gateway; otherwise skip safely (no disruption).
    int arpReapplied = 0, arp6Reapplied = 0, arpAlready = 0, arpSkipped = 0;
    if (haveJournal) {
        std::map<uint16_t, RouteInfo> routes;
        std::map<uint16_t, bool> routeOk;
        for (const JournalRec& rec : journal.recs) {
            if (rec.kind != RecKind::Arp) continue;
            const uint16_t family = GatewayFamilyFromText(rec.b);
            if (routeOk.find(family) == routeOk.end()) {
                RouteInfo r;
                bool ok = false;
                try {
                    r = FindDefaultRoute(family);
                    ok = r.found;
                } catch (const std::exception&) {
                    ok = false;
                }
                routes[family] = r;
                routeOk[family] = ok;
            }
            const RouteInfo& route = routes[family];
            uint64_t recIf = 0;
            bool parsable = true;
            try { recIf = ParseUint64(rec.a); } catch (const std::exception&) { parsable = false; }
            Mac6 spoof{};
            if (!parsable || recIf > 0xFFFFFFFFULL) { arpSkipped++; continue; }
            try { spoof = ParseMac(rec.c); } catch (const std::exception&) { arpSkipped++; continue; }
            if (!routeOk[family] || route.ifIndex != static_cast<uint32_t>(recIf) ||
                route.gateway != rec.b) {
                arpSkipped++;
                continue;
            }
            try {
                NeighborInfo cur = QueryNeighbor(route.ifIndex, route.gateway, family);
                if (cur.found && cur.state == NlnsPermanent && cur.mac == spoof) {
                    arpAlready++;
                    continue;
                }
                AddStaticGatewayNeighbor(route.ifIndex, route.gateway, spoof, family);
                NeighborInfo check = QueryNeighbor(route.ifIndex, route.gateway, family);
                if (check.found && check.state == NlnsPermanent && check.mac == spoof) {
                    arpReapplied++;
                    if (family == AF_INET6) arp6Reapplied++;
                } else {
                    arpSkipped++;
                    try {
                        RemoveStaticGatewayNeighbor(route.ifIndex, route.gateway, spoof, nullptr,
                                                    family);
                    } catch (const std::exception&) {}
                }
            } catch (const std::exception&) {
                arpSkipped++;
                try {
                    RemoveStaticGatewayNeighbor(route.ifIndex, route.gateway, spoof, nullptr,
                                                family);
                } catch (const std::exception&) {}
            }
        }
    }

    // Old signature values recorded by CfgCtl apply let us repair a signature
    // that still carries the original value (and stay idempotent once derived).
    std::vector<JournalSigMac> journalSigMacs;
    if (haveJournal) {
        const std::wstring sigPrefix = std::wstring(kNetworkListKey) + L"\\Signatures\\";
        for (const JournalRec& rec : journal.recs) {
            if (rec.kind != RecKind::Reg) continue;
            if (rec.a.size() < sigPrefix.size() ||
                _wcsnicmp(rec.a.c_str(), sigPrefix.c_str(), sigPrefix.size()) != 0) continue;
            if (_wcsicmp(rec.b.c_str(), L"DefaultGatewayMac") == 0 && rec.c == L"3" && rec.data.size() == 6) {
                JournalSigMac m;
                m.subkey = rec.a;
                std::copy(rec.data.begin(), rec.data.end(), m.mac.begin());
                journalSigMacs.push_back(std::move(m));
            }
        }
    }

    int interfaces = 0, gwUpdated = 0, domUpdated = 0, cpuUpdated = 0, cpuSkipped = 0;
    int dnsUpdated = 0, onesettingsUpdated = 0;
    const std::wstring base = kTcpipInterfacesKey;
    for (const std::wstring& iface : RegEnumSubkeys(base)) {
        interfaces++;
        const std::wstring path = base + L"\\" + iface;
        RegValue gwh = RegQueryValue(path, L"DhcpGatewayHardware");
        if (gwh.exists && gwh.type == REG_BINARY && gwh.data.size() >= 6) {
            Mac6 cur{};
            std::copy(gwh.data.end() - 6, gwh.data.end(), cur.begin());
            if (cur != spoofGw) {
                Bytes data = gwh.data;
                std::copy(spoofGw.begin(), spoofGw.end(), data.end() - 6);
                RegSetValueData(path, L"DhcpGatewayHardware", REG_BINARY, data);
                gwUpdated++;
            }
        }
        for (const wchar_t* name : {L"DhcpDomain", L"DhcpDomainSearchList"}) {
            RegValue v = RegQueryValue(path, name);
            if (!v.exists) continue;
            if (v.type == REG_SZ) {
                const std::wstring old = RegStringFromBytes(v.data);
                const std::wstring repl = ScrubDnsSuffix(seedUtf8, old);
                if (repl != old) {
                    RegSetValueData(path, name, REG_SZ, RegStringBytes(repl));
                    domUpdated++;
                }
            } else if (v.type == REG_MULTI_SZ) {
                const std::wstring text = BytesToWString(v.data);
                std::vector<std::wstring> items;
                size_t pos = 0;
                bool changed = false;
                while (pos < text.size()) {
                    size_t end = text.find(L'\0', pos);
                    if (end == std::wstring::npos) end = text.size();
                    const std::wstring item = text.substr(pos, end - pos);
                    if (!item.empty()) {
                        const std::wstring repl = ScrubDnsSuffix(seedUtf8, item);
                        if (repl != item) {
                            changed = true;
                        }
                        items.push_back(repl);
                    }
                    pos = end + 1;
                }
                if (changed) {
                    Bytes data;
                    for (const auto& item : items) {
                        Bytes b = WStringToBytes(item);
                        data.insert(data.end(), b.begin(), b.end());
                        data.push_back(0); data.push_back(0);
                    }
                    data.push_back(0); data.push_back(0);
                    RegSetValueData(path, name, REG_MULTI_SZ, data);
                    domUpdated++;
                }
            }
        }
    }
    // Static DNS suffix/search-list values (global + per-interface, Tcpip and
    // Tcpip6). Persistent values are journaled write-ahead on first change;
    // DHCP domain fields above are volatile and regenerate on lease.
    {
        auto scrubDnsKey = [&](const std::wstring& key) {
            for (const wchar_t* name : {L"Domain", L"SearchList"}) {
                RegValue v;
                try { v = RegQueryValue(key, name); } catch (const std::exception&) { continue; }
                if (!v.exists) continue;
                if (v.type == REG_SZ || v.type == REG_EXPAND_SZ) {
                    const std::wstring old = RegStringFromBytes(v.data);
                    if (old.empty()) continue;
                    const bool listMode = (std::wstring(name) == L"SearchList");
                    const std::wstring repl = listMode ? ScrubDnsSuffixList(seedUtf8, old)
                                                       : ScrubDnsSuffix(seedUtf8, old);
                    if (repl == old) continue;
                    if (writePersistent(key, name, v.type, RegStringBytes(repl))) dnsUpdated++;
                } else if (v.type == REG_MULTI_SZ) {
                    std::vector<std::wstring> items;
                    if (!ParseMultiSz(v.data, items)) continue;
                    bool changed = false;
                    for (std::wstring& item : items) {
                        const std::wstring repl = ScrubDnsSuffix(seedUtf8, item);
                        if (repl != item) { item = repl; changed = true; }
                    }
                    if (!changed) continue;
                    if (writePersistent(key, name, REG_MULTI_SZ, BuildMultiSz(items))) dnsUpdated++;
                }
            }
        };
        const std::wstring tcpipParams =
            L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters";
        const std::wstring tcpip6Params =
            L"SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters";
        scrubDnsKey(tcpipParams);
        scrubDnsKey(tcpip6Params);
        for (const wchar_t* root : {kTcpipInterfacesKey, kTcpip6InterfacesKey}) {
            for (const std::wstring& iface : RegEnumSubkeys(root)) {
                scrubDnsKey(std::wstring(root) + L"\\" + iface);
            }
        }
    }

    // OneSettings cached telemetry device id copies: sync every reachable
    // deviceid value to the derived SQM/telemetry id (write-ahead journal for
    // keys created after apply).
    {
        const std::string telemetry =
            FormatUuid(DeriveUuid(seedUtf8, "telemetry-machine-id"), true, true, true);
        const Bytes desired = RegStringBytes(Utf8ToWide(telemetry));
        for (const wchar_t* root : {kOneSettingsRoot, kOneSettingsWowRoot}) {
            if (!RegKeyExists(root)) continue;
            std::vector<std::wstring> keys;
            keys.push_back(root);
            CollectRegSubkeysRecursive(root, keys);
            for (const std::wstring& key : keys) {
                std::vector<RegEnumEntry> vals;
                try { vals = RegEnumValues(key); } catch (const std::exception&) { continue; }
                for (const RegEnumEntry& val : vals) {
                    if (!IsOneSettingsDeviceIdName(val.name) || val.type != REG_SZ) continue;
                    if (writePersistent(key, val.name, REG_SZ, desired)) onesettingsUpdated++;
                }
            }
        }
    }

    // NetworkList profiles created after apply (new network after reboot):
    // rename to the same derived UUID/name/date scheme and update matching
    // signature references, with write-ahead KeyTree/Reg journal records so
    // restore recovers the newly created original profile/signature exactly.
    int netProfileScrubbed = 0;
    if (canJournalNew) {
        const std::wstring profilesKey = std::wstring(kNetworkListKey) + L"\\Profiles";
        try {
            for (const std::wstring& oldGuid : RegEnumSubkeys(profilesKey)) {
                if (oldGuid.size() < 3 || oldGuid.front() != L'{' || oldGuid.back() != L'}') continue;
                const std::wstring oldPath = profilesKey + L"\\" + oldGuid;
                if (JournalHasKeyTreePath(journal, oldPath)) continue;
                RegTree oldTree = ReadRegTree(oldPath);
                if (oldTree.values.empty() && oldTree.subkeys.empty()) continue;
                const std::wstring oldLower = LowerAscii(oldGuid);
                std::wstring newGuid;
                for (int attempt = 0; attempt < 16; ++attempt) {
                    const std::string domain = "net-profile:" + WideToUtf8(oldLower) +
                                               (attempt == 0 ? std::string() : ":" + std::to_string(attempt));
                    const std::wstring cand =
                        AsciiToWide(FormatUuid(DeriveUuid(seedUtf8, domain), true, true, true));
                    const std::wstring candPath = profilesKey + L"\\" + cand;
                    if (_wcsicmp(cand.c_str(), oldGuid.c_str()) == 0) continue;
                    if (RegKeyExists(candPath) || JournalHasKeyTreePath(journal, candPath)) continue;
                    newGuid = cand;
                    break;
                }
                if (newGuid.empty()) continue;
                const std::wstring newPath = profilesKey + L"\\" + newGuid;
                const std::wstring newName = DeriveNetProfileName(seedUtf8, oldLower);
                RegTree newTree = oldTree;
                TreeSetString(newTree, L"ProfileName", newName);
                TreeSetString(newTree, L"Description", newName);
                Bytes created, last;
                DeriveProfileDates(seedUtf8, oldLower, created, last);
                TreeSetSystemTime(newTree, L"DateCreated", created);
                TreeSetSystemTime(newTree, L"DateLastConnected", last);
                // Write-ahead keytree records (old PRESENT -> new ABSENT) before
                // moving the key. Restore reverses them in reverse order.
                JournalRec oldRec;
                oldRec.kind = RecKind::KeyTree;
                oldRec.a = oldPath;
                oldRec.b = L"old";
                oldRec.c = L"PRESENT";
                oldRec.data = SerializeRegTree(oldTree);
                journal.recs.push_back(std::move(oldRec));
                JournalRec newRec;
                newRec.kind = RecKind::KeyTree;
                newRec.a = newPath;
                newRec.b = L"new";
                newRec.c = L"ABSENT";
                journal.recs.push_back(std::move(newRec));
                journalDirty = true;
                FlushJournalIfDirty(journal, journalDirty);
                DeleteRegKeyTree(oldPath);
                WriteRegTreeRecursive(newPath, newTree);
                netProfileScrubbed++;
                // Repoint matching signatures to the derived profile GUID/name.
                for (const wchar_t* kind : {L"Unmanaged", L"Managed"}) {
                    const std::wstring sigRoot =
                        std::wstring(kNetworkListKey) + L"\\Signatures\\" + kind;
                    for (const std::wstring& sigKey : RegEnumSubkeys(sigRoot)) {
                        const std::wstring sigPath = sigRoot + L"\\" + sigKey;
                        RegValue pg = RegQueryValue(sigPath, L"ProfileGuid");
                        if (!pg.exists || pg.type != REG_SZ) continue;
                        if (_wcsicmp(RegStringFromBytes(pg.data).c_str(), oldGuid.c_str()) != 0) continue;
                        writePersistent(sigPath, L"ProfileGuid", REG_SZ, RegStringBytes(newGuid));
                        for (const wchar_t* name : {L"Description", L"FirstNetwork"}) {
                            RegValue v = RegQueryValue(sigPath, name);
                            if (v.exists && v.type == REG_SZ &&
                                _wcsicmp(RegStringFromBytes(v.data).c_str(), newName.c_str()) != 0) {
                                writePersistent(sigPath, name, REG_SZ, RegStringBytes(newName));
                            }
                        }
                    }
                }
            }
        } catch (const std::exception&) {
            // Keep the other scrub layers resilient; next tick retries.
        }
    }

    int nicPnpUpdated = 0;
    if (haveJournal) {
        try {
            ScrubNicPnpFromJournal(seedUtf8, journal, nicPnpUpdated);
        } catch (const std::exception&) {
            // Keep the DHCP scrubber resilient; a later boot retries the repair.
        }
    }

    // Keep the NDI keyword default aligned with the active spoofed
    // NetworkAddress so the original MAC cannot linger in the class key.
    int nicDefaultUpdated = 0;
    for (const std::wstring& sub : RegEnumSubkeys(kNetClassRoot)) {
        if (!IsNumericSubkey(sub)) continue; // skip Configuration/Properties (ACL-protected)
        const std::wstring clsKey = std::wstring(kNetClassRoot) + L"\\" + sub;
        RegValue na = RegQueryValue(clsKey, L"NetworkAddress");
        if (!na.exists || na.type != REG_SZ) continue;
        const std::wstring spoof = RegStringFromBytes(na.data);
        if (spoof.empty()) continue;
        const std::wstring paramKey = clsKey + L"\\Ndi\\Params\\NetworkAddress";
        RegValue def = RegQueryValue(paramKey, L"default");
        if (def.exists && def.type == REG_SZ) {
            if (_wcsicmp(RegStringFromBytes(def.data).c_str(), spoof.c_str()) != 0) {
                RegSetValueData(paramKey, L"default", REG_SZ, RegStringBytes(spoof));
                nicDefaultUpdated++;
            }
        }
    }

    // Scrub DHCPv6 DUID copies (global + any per-interface copies).
    int duidUpdated = 0;
    auto scrubDuid = [&](const std::wstring& key) {
        RegValue d = RegQueryValue(key, L"Dhcpv6DUID");
        if (!d.exists || d.type != REG_BINARY || d.data.size() < 10 || d.data.size() > 64) return;
        Bytes nd = DeriveDhcpv6Duid(seedUtf8, d.data.size());
        if (nd != d.data && writePersistent(key, L"Dhcpv6DUID", REG_BINARY, nd)) {
            duidUpdated++;
        }
    };
    scrubDuid(kTcpip6ParametersKey);
    for (const std::wstring& iface : RegEnumSubkeys(kTcpip6InterfacesKey)) {
        scrubDuid(std::wstring(kTcpip6InterfacesKey) + L"\\" + iface);
    }

    // NetworkList signatures: repair original values not handled at apply time
    // (new signatures after apply) or restored partially. Derive for active
    // gateway via wire ARP so a previous spoofed neighbor cache entry does not
    // mask the real hardware MAC.
    int sigGwUpdated = 0, sigSuffixUpdated = 0;
    RouteInfo route;
    bool gatewayResolved = false;
    Mac6 gatewayOrig{};
    try {
        route = FindDefaultRoute();
        if (route.found) gatewayResolved = SendArpGatewayMac(route, gatewayOrig);
    } catch (const std::exception&) {
        gatewayResolved = false;
    }
    for (const wchar_t* kind : {L"Unmanaged", L"Managed"}) {
        const std::wstring sigRoot = std::wstring(kNetworkListKey) + L"\\Signatures\\" + kind;
        for (const std::wstring& sigKey : RegEnumSubkeys(sigRoot)) {
            const std::wstring sigPath = sigRoot + L"\\" + sigKey;
            RegValue gw = RegQueryValue(sigPath, L"DefaultGatewayMac");
            if (gw.exists && gw.type == REG_BINARY && gw.data.size() == 6) {
                Mac6 cur{};
                std::copy(gw.data.begin(), gw.data.end(), cur.begin());
                Mac6 repl = cur;
                if (gatewayResolved && cur == gatewayOrig && cur != spoofGw) {
                    repl = spoofGw;
                } else {
                    for (const auto& old : journalSigMacs) {
                        if (_wcsicmp(old.subkey.c_str(), sigPath.c_str()) == 0 && old.mac == cur) {
                            Mac6 derived = (gatewayResolved && cur == gatewayOrig)
                                               ? spoofGw
                                               : DeriveGatewayMac(seedUtf8, cur);
                            if (derived != cur) repl = derived;
                            break;
                        }
                    }
                }
                if (repl != cur) {
                    if (writePersistent(sigPath, L"DefaultGatewayMac", REG_BINARY,
                                        Bytes(repl.begin(), repl.end()))) {
                        sigGwUpdated++;
                    }
                }
            }
            RegValue dns = RegQueryValue(sigPath, L"DnsSuffix");
            if (dns.exists && dns.type == REG_SZ) {
                const std::wstring cur = RegStringFromBytes(dns.data);
                // Any non-derived suffix is rewritten every boot tick (new
                // signatures after apply are journaled write-ahead on first
                // rewrite, so restore still recovers their original suffix).
                if (!cur.empty() && !IsDerivedDnsSuffix(cur)) {
                    const std::wstring repl = DeriveDnsSuffix(seedUtf8, LowerAscii(cur));
                    if (repl != cur &&
                        writePersistent(sigPath, L"DnsSuffix", REG_SZ, RegStringBytes(repl))) {
                        sigSuffixUpdated++;
                    }
                }
            }
        }
    }

    if (haveJournal) {
        try {
            cpuUpdated = ScrubCpuRegistry(seedUtf8, journal.recs, cpuSkipped);
        } catch (const std::exception&) {
            cpuSkipped++;
        }
    }
    // Re-apply volatile HARDWARE\DeviceMap\Scsi Identifier/SerialNumber copies
    // after boot from the journaled originals (idempotent; journal untouched).
    int scsiDeviceMapUpdated = 0;
    if (haveJournal) {
        const std::wstring mapRoot = L"HARDWARE\\DeviceMap\\Scsi\\";
        for (const JournalRec& rec : journal.recs) {
            if (rec.kind != RecKind::Reg || rec.c == L"ABSENT") continue;
            if (rec.a.size() <= mapRoot.size() ||
                _wcsnicmp(rec.a.c_str(), mapRoot.c_str(), mapRoot.size()) != 0) continue;
            if (_wcsicmp(rec.b.c_str(), L"Identifier") != 0 &&
                _wcsicmp(rec.b.c_str(), L"SerialNumber") != 0) continue;
            try {
                if (ParseUint64(rec.c) != REG_SZ) continue;
                const std::wstring orig = RegStringFromBytes(rec.data);
                if (orig.empty()) continue;
                const std::string domain =
                    (_wcsicmp(rec.b.c_str(), L"Identifier") == 0)
                        ? "devicemap-scsi-identifier" : "devicemap-scsi-serial";
                const std::string desired =
                    DerivedStoragePattern(seedUtf8, domain, WideToUtf8(orig));
                RegValue cur = RegQueryValue(rec.a, rec.b);
                if (!cur.exists || cur.type != REG_SZ) continue;
                const std::string curText = WideToUtf8(RegStringFromBytes(cur.data));
                if (curText == desired) continue;
                if (curText != WideToUtf8(orig)) continue;
                if (!RegKeyWritable(rec.a)) continue;
                RegSetValueData(rec.a, rec.b, REG_SZ, RegStringBytes(Utf8ToWide(desired)));
                scsiDeviceMapUpdated++;
            } catch (const std::exception&) {
            }
        }
    }
    int gpuVbiosUpdated = 0;
    const int gpuUuidUpdated = journalRecs.empty()
                                   ? 0
                                   : ScrubGpuUuidRegistry(seedUtf8, journalRecs);
    const int gpuMetadataUpdated = journalRecs.empty()
                                       ? 0
                                       : ScrubGpuMetadataRegistry(seedUtf8, journalRecs);
    const int gpuUpdated = journalRecs.empty()
                               ? 0
                               : ScrubGpuRegistry(seedUtf8, journalRecs, gpuVbiosUpdated);
    int activationUpdated = 0;
    int deviceMapUpdated = 0;
    int activationExtUpdated = 0;
    int activationTokensUpdated = 0;
    if (haveJournal) {
        try {
            activationUpdated = ScrubActivationLicensing(seedUtf8, journalRecs);
        } catch (const std::exception&) {
        }
        try {
            deviceMapUpdated = ScrubDeviceMapScsiFromJournal(seedUtf8, journalRecs);
            if (journal.productKeysActive) {
                activationUpdated += ScrubActivationProductKeys(seedUtf8, journalRecs);
            }
            activationExtUpdated = ScrubActivationExtendedCaches(seedUtf8, journalRecs);
            if (journal.sppTokensActive) {
                activationTokensUpdated = ScrubSppTokenStore(seedUtf8, journalRecs);
            }
            if (journal.machineSidActive) {
                activationExtUpdated += ScrubMachineSidLayer(seedUtf8, journalRecs);
            }
        } catch (const std::exception&) {
        }
    }
    int diskVolumeUpdated = 0;
    if (haveJournal) {
        try {
            diskVolumeUpdated = ScrubDiskVolumeRegistry(seedUtf8, journalRecs);
        } catch (const std::exception&) {
        }
    }
    if (!quiet) {
        Print(L"scrub-net: interfaces=" + std::to_wstring(interfaces) +
              L" gateway_mac_updated=" + std::to_wstring(gwUpdated) +
              L" domain_updated=" + std::to_wstring(domUpdated) +
              L" dns_updated=" + std::to_wstring(dnsUpdated) +
              L" onesettings_updated=" + std::to_wstring(onesettingsUpdated) +
              L" netprofiles_scrubbed=" + std::to_wstring(netProfileScrubbed) +
              L" nicpnp_updated=" + std::to_wstring(nicPnpUpdated) +
              L" nic_default_updated=" + std::to_wstring(nicDefaultUpdated) +
              L" duid_updated=" + std::to_wstring(duidUpdated) +
              L" arp_reapplied=" + std::to_wstring(arpReapplied) +
              L" arp6_reapplied=" + std::to_wstring(arp6Reapplied) +
              L" arp_already_ok=" + std::to_wstring(arpAlready) +
              L" arp_skipped=" + std::to_wstring(arpSkipped) +
              L" sig_gw_updated=" + std::to_wstring(sigGwUpdated) +
              L" sig_suffix_updated=" + std::to_wstring(sigSuffixUpdated) +
              L" gpu_registry_updated=" + std::to_wstring(gpuUpdated - gpuVbiosUpdated) +
              L" gpu_vbios_updated=" + std::to_wstring(gpuVbiosUpdated) +
              L" gpu_uuid_updated=" + std::to_wstring(gpuUuidUpdated) +
              L" gpu_metadata_updated=" + std::to_wstring(gpuMetadataUpdated) +
              L" cpu_updated=" + std::to_wstring(cpuUpdated) +
              L" cpu_skipped=" + std::to_wstring(cpuSkipped) +
              L" devicemap_scsi_updated=" + std::to_wstring(scsiDeviceMapUpdated) +
              L" activation_updated=" + std::to_wstring(activationUpdated) +
              L" devicemap_scsi_updated=" + std::to_wstring(deviceMapUpdated) +
              L" activation_ext_updated=" + std::to_wstring(activationExtUpdated) +
              L" activation_tokens_updated=" + std::to_wstring(activationTokensUpdated) +
              L" disk_volume_updated=" + std::to_wstring(diskVolumeUpdated) +
              L" tpm_layer_active=" + std::wstring(tpmLayerActive ? L"true" : L"false") +
              L" tpm_cert_cache_removed=" + std::to_wstring(tpmScrub.certEntriesRemoved) +
              L" tpm_identity_values_removed=" + std::to_wstring(tpmScrub.identityValuesRemoved) +
              L" tpm_admin_values_removed=" + std::to_wstring(tpmScrub.adminValuesRemoved) +
              L" tpm_admin_trees_removed=" + std::to_wstring(tpmScrub.adminTreesRemoved) +
              L" tpm_measured_logs_removed=" + std::to_wstring(tpmScrub.measuredLogsRemoved) +
              L" tpm_skipped=" + std::to_wstring(tpmScrub.skipped) +
              L" tpm_failed=" + std::to_wstring(tpmScrub.failed));
    }
    return 0;
}

// ---------------------------------------------------------------------------
// status (read-only)
// ---------------------------------------------------------------------------

std::string JsonQuote(const std::wstring& text) {
    const std::string s = WideToUtf8(text);
    std::string out = "\"";
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
            out += buf;
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    out += "\"";
    return out;
}

std::wstring Win32VolumeSerial(wchar_t letter) {
    const wchar_t root[4] = {letter, L':', L'\\', L'\0'};
    DWORD serial = 0;
    if (!GetVolumeInformationW(root, nullptr, 0, &serial, nullptr, nullptr, nullptr, 0)) {
        throw AppError(WideToUtf8(Win32ErrorText(L"GetVolumeInformationW", GetLastError())));
    }
    wchar_t buf[16] = {};
    std::swprintf(buf, 16, L"%08X", static_cast<unsigned>(serial));
    return std::wstring(buf);
}

struct StatusSnapshot {
    bool journalExists = false;
    bool journalParsed = false;
    size_t journalRecords = 0;
    std::wstring journalSeed;
    std::wstring journalError;
    bool tpmLayerKnown = false;
    bool tpmLayerActive = false;

    std::wstring registryError;
    std::wstring machineGuid;
    std::vector<std::pair<std::wstring, std::wstring>> hwProfiles;
    std::wstring telemetryId;

    std::wstring volumeError;
    std::wstring vbrSerial;
    std::wstring vbrLow;
    std::wstring vbrBackupSerial;
    bool vbrBackupMatches = false;
    std::wstring win32Serial;

    std::wstring netError;
    bool routeFound = false;
    uint32_t ifIndex = 0;
    std::wstring gateway;
    bool neighborFound = false;
    std::wstring neighborMac;
    std::wstring neighborState;
    // Neighbor state is volatile. "Permanent" means we injected a static entry;
    // "Reachable" means it came up naturally after ARP probe.

    std::wstring registryErrorDetail;
    std::wstring volumeErrorDetail;
    std::wstring netErrorDetail;
    std::wstring journalErrorDetail;

    // Read-only NDIS cached permanent MAC summary (counts/booleans only; never
    // prints raw MAC bytes). This surface is not writable in user mode.
    bool permanentMacOk = false;
    PermanentMacSummary permanentMac;
    std::wstring permanentMacError;
};

std::wstring RedactStatusId(const std::wstring& v) {
    if (v.empty() || v == L"<absent>") return v;
    Hash32 h = Sha256(WideToUtf8(v));
    static const wchar_t hex[] = L"0123456789abcdef";
    std::wstring out = L"sha256:";
    for (size_t i = 0; i < 16; ++i) out.push_back(hex[(h[i] >> 4) & 0xF]), out.push_back(hex[h[i] & 0xF]);
    return out;
}

std::wstring RegValueTextOrAbsent(const RegValue& v) {
    if (!v.exists) return L"<absent>";
    if (v.type == REG_SZ || v.type == REG_EXPAND_SZ) return RegStringFromBytes(v.data);
    return L"<type " + std::to_wstring(v.type) + L", " + std::to_wstring(v.data.size()) + L" bytes>";
}

StatusSnapshot CollectStatus() {
    StatusSnapshot s;
    s.journalExists = FileExists(kJournalPath);
    if (s.journalExists) {
        try {
            JournalFile j = ReadJournal();
            s.journalParsed = true;
            s.journalRecords = j.recs.size();
            s.journalSeed = j.seed;
            s.tpmLayerKnown = j.tpmLayerKnown;
            s.tpmLayerActive = JournalTpmLayerActive(j);
        } catch (const std::exception& exc) {
            s.journalErrorDetail = Utf8ToWide(exc.what());
        }
    }
    try {
        s.machineGuid = RegValueTextOrAbsent(RegQueryValue(kMachineGuidKey, kMachineGuidName));
        for (const std::wstring& sub : RegEnumSubkeys(kHwProfilesKey)) {
            RegValue v = RegQueryValue(std::wstring(kHwProfilesKey) + L"\\" + sub, kHwProfileGuidName);
            if (v.exists) s.hwProfiles.emplace_back(sub, RegValueTextOrAbsent(v));
        }
        s.telemetryId = RegValueTextOrAbsent(RegQueryValue(kSqmKey, kSqmMachineIdName));
    } catch (const std::exception& exc) {
        s.registryErrorDetail = Utf8ToWide(exc.what());
    }
    try {
        Bytes sector = ReadVolumeSector(L"C:");
        CheckNtfsBootSector(sector, L"C:");
        Bytes serial(sector.begin() + static_cast<std::ptrdiff_t>(kSerialOffset),
                     sector.begin() + static_cast<std::ptrdiff_t>(kSerialOffset + kSerialLen));
        s.vbrSerial = FormatSerial64(serial);
        s.vbrLow = s.vbrSerial.substr(8, 8);
        const NtfsBootGeometry geo = ParseNtfsBootGeometry(sector, L"C:");
        ValidateVolumeSizeMatchesGeometry(L"C:", geo);
        const Bytes backup = ReadVolumeBytesAt(L"C:", geo.backupSectorOffset,
                                               static_cast<size_t>(geo.bytesPerSector));
        CheckNtfsBootSectorFull(backup, L"C:");
        Bytes backupSerial(backup.begin() + static_cast<std::ptrdiff_t>(kSerialOffset),
                           backup.begin() + static_cast<std::ptrdiff_t>(kSerialOffset + kSerialLen));
        s.vbrBackupSerial = FormatSerial64(backupSerial);
        s.vbrBackupMatches = (backupSerial == serial);
        s.win32Serial = Win32VolumeSerial(L'C');
    } catch (const std::exception& exc) {
        s.volumeErrorDetail = Utf8ToWide(exc.what());
    }
    try {
        RouteInfo route = FindDefaultRoute();
        s.routeFound = route.found;
        if (route.found) {
            s.ifIndex = route.ifIndex;
            s.gateway = route.gateway;
            NeighborInfo n = QueryNeighbor(route.ifIndex, route.gateway);
            s.neighborFound = n.found;
            if (n.found) {
                s.neighborMac = FormatMac(n.mac);
                s.neighborState = NeighborStateName(n.state);
            }
        }
    } catch (const std::exception& exc) {
        s.netErrorDetail = Utf8ToWide(exc.what());
    }
    try {
        std::string seedUtf8;
        if (!s.journalSeed.empty() && IsValidSeedText(s.journalSeed)) {
            seedUtf8 = WideToUtf8(s.journalSeed);
        }
        s.permanentMacOk =
            QueryPermanentMacSummary(seedUtf8, !seedUtf8.empty(), s.permanentMac, s.permanentMacError);
    } catch (const std::exception& exc) {
        s.permanentMacOk = false;
        s.permanentMacError = Utf8ToWide(exc.what());
    }
    // Status is diagnostic: never print raw identifiers/serials/UUIDs/MACs.
    s.machineGuid = RedactStatusId(s.machineGuid);
    for (auto& hp : s.hwProfiles) hp.second = RedactStatusId(hp.second);
    s.telemetryId = RedactStatusId(s.telemetryId);
    s.vbrSerial = RedactStatusId(s.vbrSerial);
    s.vbrLow = RedactStatusId(s.vbrLow);
    s.vbrBackupSerial = RedactStatusId(s.vbrBackupSerial);
    s.win32Serial = RedactStatusId(s.win32Serial);
    if (!s.gateway.empty()) s.gateway = RedactStatusId(s.gateway);
    if (!s.neighborMac.empty()) s.neighborMac = RedactStatusId(s.neighborMac);
    return s;
}

int CmdStatus(bool asJson) {
    StatusSnapshot s = CollectStatus();
    if (asJson) {
        std::string out = "{\n";
        out += "  \"journal\": {\"exists\": " + std::string(s.journalExists ? "true" : "false");
        if (s.journalExists) {
            out += ", \"parsed\": " + std::string(s.journalParsed ? "true" : "false");
            if (s.journalParsed) {
                out += ", \"records\": " + std::to_string(s.journalRecords);
                if (IsValidSeedText(s.journalSeed)) {
                    out += ", \"seed_fp\": " + JsonQuote(SeedFingerprint(s.journalSeed));
                    out += ", \"seed_ref\": " + JsonQuote(Utf8ToWide(SeedTokenEncode(s.journalSeed)));
                }
            } else {
                out += ", \"error\": " + JsonQuote(s.journalErrorDetail);
            }
        }
        out += "},\n";
        out += "  \"tpm\": {\"layerKnown\": " + std::string(s.tpmLayerKnown ? "true" : "false") +
               ", \"layerActive\": " + std::string(s.tpmLayerActive ? "true" : "false") + "},\n";
        out += "  \"registry\": {";
        if (!s.registryErrorDetail.empty()) {
            out += "\"error\": " + JsonQuote(s.registryErrorDetail);
        } else {
            out += "\"machineGuid\": " + JsonQuote(s.machineGuid);
            out += ", \"hardwareProfileGuids\": {";
            for (size_t i = 0; i < s.hwProfiles.size(); ++i) {
                if (i != 0) out += ", ";
                out += JsonQuote(s.hwProfiles[i].first) + ": " + JsonQuote(s.hwProfiles[i].second);
            }
            out += "}, \"telemetryMachineId\": " + JsonQuote(s.telemetryId);
        }
        out += "},\n";
        out += "  \"volume\": {";
        if (!s.volumeErrorDetail.empty()) {
            out += "\"error\": " + JsonQuote(s.volumeErrorDetail);
        } else {
            out += "\"drive\": \"C:\", \"vbrSerial\": " + JsonQuote(s.vbrSerial);
            out += ", \"vbrSerialLow\": " + JsonQuote(s.vbrLow);
            out += ", \"vbrBackupSerial\": " + JsonQuote(s.vbrBackupSerial);
            out += ", \"vbrBackupMatches\": " + std::string(s.vbrBackupMatches ? "true" : "false");
            out += ", \"win32Serial\": " + JsonQuote(s.win32Serial);
        }
        out += "},\n";
        out += "  \"arp\": {";
        if (!s.netErrorDetail.empty()) {
            out += "\"error\": " + JsonQuote(s.netErrorDetail);
        } else if (!s.routeFound) {
            out += "\"routeFound\": false";
        } else {
            out += "\"routeFound\": true, \"interfaceIndex\": " + std::to_string(s.ifIndex);
            out += ", \"gateway\": " + JsonQuote(s.gateway);
            out += ", \"neighborFound\": " + std::string(s.neighborFound ? "true" : "false");
            if (s.neighborFound) {
                out += ", \"neighborMac\": " + JsonQuote(s.neighborMac);
                out += ", \"neighborState\": " + JsonQuote(s.neighborState);
                out += ", \"static\": " + std::string(s.neighborState == L"Permanent" ? "true" : "false");
            }
        }
        out += "},\n";
        out += "  \"permanentMac\": {";
        if (!s.permanentMacOk) {
            out += "\"error\": " + JsonQuote(s.permanentMacError);
        } else {
            out += "\"adapters\": " + std::to_string(s.permanentMac.adapters);
            out += ", \"withPermanent\": " + std::to_string(s.permanentMac.withPermanent);
            out += ", \"currentEqualsPermanent\": " +
                   std::to_string(s.permanentMac.currentEqualsPermanent);
            out += ", \"spoofMatchesCurrent\": " +
                   std::to_string(s.permanentMac.spoofMatchesCurrent);
            out += ", \"residual\": " + std::to_string(s.permanentMac.residual);
            out += ", \"source\": \"ndis_ifblock_cached\"";
            out += ", \"writable\": false";
        }
        out += "}\n}\n";
        WriteAll(GetStdHandle(STD_OUTPUT_HANDLE), out);
        return 0;
    }

    Print(L"journal: " + (s.journalExists
                             ? (s.journalParsed ? L"present (" + std::to_wstring(s.journalRecords) +
                                                      L" record(s), seed_fp=" + SeedFingerprint(s.journalSeed) + L")"
                                                : L"present but unreadable: " + s.journalErrorDetail)
                             : L"absent"));
    Print(L"tpm: layerActive=" + std::wstring(s.tpmLayerActive ? L"true" : L"false") +
          L" layerKnown=" + std::wstring(s.tpmLayerKnown ? L"true" : L"false"));
    if (!s.registryErrorDetail.empty()) {
        Print(L"registry: ERROR " + s.registryErrorDetail);
    } else {
        Print(L"registry: machineGuid=" + s.machineGuid);
        for (const auto& profile : s.hwProfiles) {
            Print(L"registry: hwProfileGuid[" + profile.first + L"]=" + profile.second);
        }
        Print(L"registry: telemetryMachineId=" + s.telemetryId);
    }
    if (!s.volumeErrorDetail.empty()) {
        Print(L"volume: ERROR " + s.volumeErrorDetail);
    } else {
        Print(L"volume: C: vbrSerial=0x" + s.vbrSerial + L" (low " + s.vbrLow + L"), backup=0x" +
              s.vbrBackupSerial + (s.vbrBackupMatches ? L" (match)" : L" (MISMATCH)") +
              L", win32Serial=" + s.win32Serial);
    }
    if (!s.netErrorDetail.empty()) {
        Print(L"arp: ERROR " + s.netErrorDetail);
    } else if (!s.routeFound) {
        Print(L"arp: no IPv4 default route");
    } else if (!s.neighborFound) {
        Print(L"arp: ifIndex=" + std::to_wstring(s.ifIndex) + L" gateway=" + s.gateway +
              L" neighbor=<none>");
    } else {
        Print(L"arp: ifIndex=" + std::to_wstring(s.ifIndex) + L" gateway=" + s.gateway + L" mac=" +
              s.neighborMac + L" state=" + s.neighborState);
    }
    if (!s.permanentMacOk) {
        Print(L"permanentMac: ERROR " + s.permanentMacError);
    } else {
        Print(L"permanentMac: adapters=" + std::to_wstring(s.permanentMac.adapters) +
              L" withPermanent=" + std::to_wstring(s.permanentMac.withPermanent) +
              L" currentEqualsPermanent=" +
              std::to_wstring(s.permanentMac.currentEqualsPermanent) +
              L" spoofMatchesCurrent=" + std::to_wstring(s.permanentMac.spoofMatchesCurrent) +
              L" residual=" + std::to_wstring(s.permanentMac.residual) +
              L" source=ndis_ifblock_cached writable=false");
    }
    return 0;
}

// ---------------------------------------------------------------------------
// selftest and entry point
// ---------------------------------------------------------------------------

int CmdSelftest() {
    int passed = 0;
    auto check = [&](bool ok, const char* name) {
        if (!ok) throw AppError(std::string("selftest failed: ") + name, 1);
        ++passed;
    };
    auto expectThrow = [&](const std::function<void()>& fn, const char* name) {
        bool threw = false;
        try {
            fn();
        } catch (const std::exception&) {
            threw = true;
        }
        if (!threw) throw AppError(std::string("selftest failed (expected throw): ") + name, 1);
        ++passed;
    };

    // Hex encoding.
    check(HexEncode(Bytes{0x00, 0x0f, 0xa5, 0xff}) == "000fa5ff", "hex encode");
    check(HexDecode("000fa5ff") == (Bytes{0x00, 0x0f, 0xa5, 0xff}), "hex decode");
    check(HexDecode("") == Bytes{}, "hex decode empty");
    expectThrow([] { HexDecode("abc"); }, "hex odd length");
    expectThrow([] { HexDecode("zz"); }, "hex bad digit");

    // UTF-8 round trip (non-ASCII code points via universal character names).
    const std::wstring sample = L"h\u00e4wid-\u2713";
    check(Utf8ToWide(WideToUtf8(sample)) == sample, "utf8 roundtrip");
    check(WideToUtf8(sample).size() == 10, "utf8 multibyte length");
    check(WideToUtf8(L"ascii").size() == 5, "utf8 ascii length");

    // UUID formatting and version/variant bits.
    Uuid16 seq{};
    for (size_t i = 0; i < seq.size(); ++i) seq[i] = static_cast<uint8_t>(i);
    check(FormatUuid(seq, false, false, false) == "00010203-0405-0607-0809-0a0b0c0d0e0f",
          "uuid plain lower");
    check(FormatUuid(seq, true, true, true) == "{00010203-0405-4607-8809-0A0B0C0D0E0F}",
          "uuid v4 upper braces");
    const std::string derivedText = FormatUuid(DeriveUuid("seed-a", "machine-guid"), false, false, true);
    check(derivedText.size() == 36 && derivedText[14] == '4', "derived uuid version 4");
    check(derivedText[19] == '8' || derivedText[19] == '9' || derivedText[19] == 'a' ||
              derivedText[19] == 'b',
          "derived uuid variant");
    check(derivedText[8] == '-' && derivedText[13] == '-' && derivedText[18] == '-' &&
              derivedText[23] == '-',
          "derived uuid dashes");

    // Seed derivation: deterministic, length-bounded, domain/seed separated.
    const Bytes d1 = Derive("seed-a", "machine-guid", 16);
    const Bytes d2 = Derive("seed-a", "machine-guid", 16);
    const Bytes d3 = Derive("seed-b", "machine-guid", 16);
    const Bytes d4 = Derive("seed-a", "telemetry-machine-id", 16);
    check(d1 == d2 && d1 != d3 && d1 != d4 && d1.size() == 16, "derive deterministic and separated");
    expectThrow([] { Derive("seed", "x", 33); }, "derive max length");

    // SMBIOS/SYSID derivation must mirror lab/uefi/OemCfgUefi.c exactly so
    // registry caches updated before reboot match the patched firmware values.
    check(DeriveSmbiosPattern("seed-a", "system-serial", "S3Z9N0X12345") == "S3M5A8S10270",
          "smbios pattern serial vector");
    check(DeriveSmbiosPattern("seed-b", "system-serial", "S3Z9N0X12345") != "S3M5A8S10270",
          "smbios pattern seed separated");
    check(DeriveSmbiosFamily("test-seed", "system-family", "103C_5335KV HP OMEN") ==
              "285T_5068PI HP OMEN",
          "smbios family vector keeps brand words");
    check(IsSmbiosPlaceholder("Default string") && IsSmbiosPlaceholder("Asset Tag") &&
              !IsSmbiosPlaceholder("SYS123456"),
          "smbios placeholder helper");
    // v4.5.29 SMBIOS system UUID matches OemCfgUefi.c golden vectors: first 10
    // standard bytes from the existing SHA-256 + RFC 4122 v4/variant bits, last
    // 6 bytes = canonical netcfg v2 Ethernet/global MAC from the ORIGINAL UUID
    // last 6 bytes (raw bytes 10..15) with same seed/OUI/fallback/retry rules.
    const Uuid16 origUuid1{0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x43, 0x33,
                           0x84, 0x44, 0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC};
    const Uuid16 origUuid2{0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x43, 0x33,
                           0x84, 0x44, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    const Uuid16 origUuid3{0x38, 0x44, 0x43, 0x35, 0x37, 0x34, 0x44, 0x37,
                           0x46, 0x51, 0xE4, 0xE7, 0x49, 0x34, 0x99, 0x7A};
    const Uuid16 macUuid1 = DeriveSmbiosUuid("test-seed", "system-uuid", origUuid1);
    const Uuid16 macUuid2 = DeriveSmbiosUuid("test-seed", "system-uuid", origUuid2);
    const Uuid16 macUuid3 = DeriveSmbiosUuid("test-seed", "system-uuid", origUuid3);
    check(FormatUuid(macUuid1, false, true, false) ==
              "AAAB674C-5F50-4900-92D3-001B2164A8DE",
          "smbios uuid MAC-coherent golden vector 1");
    check(FormatUuid(macUuid2, false, true, false) ==
              "AAAB674C-5F50-4900-92D3-001018BE66B6",
          "smbios uuid MAC-coherent golden vector LAA fallback");
    check(FormatUuid(macUuid3, false, true, false) ==
              "AAAB674C-5F50-4900-92D3-E4E74987FCCD",
          "smbios uuid MAC-coherent golden vector target-shaped suffix");
    check(FormatUuid(DeriveSmbiosUuid("other-seed", "system-uuid", origUuid1), false, true,
                     false) != FormatUuid(macUuid1, false, true, false),
          "smbios uuid MAC-coherent seed separated");
    check(DeriveSmbiosUuid("test-seed", "system-uuid", origUuid1) == macUuid1,
          "smbios uuid MAC-coherent deterministic");
    // Type 3 layout sanity: serial is 0x07, asset tag 0x08 (SMBIOS Chassis spec offsets).
    check(DeriveSmbiosPattern("test-seed", "chassis-asset", "CASSET77") == "BFZJYX01",
          "smbios chassis asset domain");
    check(DeriveSmbiosChassisSerial("test-seed", "CHASS123") == "HOKLP690",
          "smbios chassis serial domain");
    const std::string chassisPlaceholder =
        DeriveSmbiosChassisSerial("test-seed", "Chassis Serial Number");
    check(chassisPlaceholder == "Hoklpuv Uxtwsk Pycull" &&
              chassisPlaceholder.size() == 21 && chassisPlaceholder[7] == ' ' &&
              chassisPlaceholder[14] == ' ',
          "smbios chassis serial placeholder derived");
    check(DeriveSmbiosChassisSerial("other-seed", "Chassis Serial Number") !=
              chassisPlaceholder,
          "smbios chassis serial seed separated");
    check(DeriveSmbiosChassisSerial("test-seed", "").empty(),
          "smbios chassis serial empty kept");

    // v4.5.26 SMBIOS remaining fields mirror OemCfgUefi.c (per-field domains,
    // format-preserving strings, date shapes, indexed multi-instance types).
    check(DeriveSmbiosPattern("test-seed", "bios-vendor", "AMI") == "MBG",
          "smbios bios vendor vector");
    check(DeriveSmbiosPattern("test-seed", "bios-version", "1.23.4") == "8.28.5",
          "smbios bios version vector");
    check(DeriveSmbiosPattern("test-seed", "system-manufacturer", "HP") == "MW" &&
              DeriveSmbiosPattern("test-seed", "system-product", "OMEN Test") == "FLCZ Brqr" &&
              DeriveSmbiosPattern("test-seed", "system-version", "1.0") == "2.4",
          "smbios system manufacturer/product/version vectors");
    check(DeriveSmbiosPattern("test-seed", "baseboard-manufacturer", "HP") == "TS" &&
              DeriveSmbiosPattern("test-seed", "baseboard-product", "BoardProd") == "LgykmSuac" &&
              DeriveSmbiosPattern("test-seed", "baseboard-version", "A.1") == "G.5",
          "smbios baseboard manufacturer/product/version vectors");
    check(DeriveSmbiosPattern("test-seed", "chassis-manufacturer", "HP") == "GT" &&
              DeriveSmbiosPattern("test-seed", "chassis-version", "ChassisVer") == "FxwsarxVst",
          "smbios chassis manufacturer/version vectors");
    check(DeriveSmbiosPattern("test-seed", "processor-manufacturer", "GenuineIntel") ==
                  "HgcfatdNghag" &&
              DeriveSmbiosPattern("test-seed", "processor-version", "Test CPU") == "Efsl TOI",
          "smbios processor manufacturer/version vectors");
    check(DeriveSmbiosDate("test-seed", "bios-date", "03/26/2021") == "07/25/2010" &&
              DeriveSmbiosDate("test-seed", "bios-date", "03/26/2021").size() == 10 &&
              DeriveSmbiosDate("test-seed", "bios-date", "03/26/2021")[2] == '/' &&
              DeriveSmbiosDate("test-seed", "bios-date", "03/26/2021")[5] == '/',
          "smbios bios date MM/DD/YYYY shape vector");
    check(DeriveSmbiosDate("other-seed", "bios-date", "03/26/2021") !=
              DeriveSmbiosDate("test-seed", "bios-date", "03/26/2021"),
          "smbios bios date seed separated");
    check(DeriveSmbiosDate("test-seed", "bios-date", "2021-03-26") == "2066-09-27" &&
              DeriveSmbiosDate("test-seed", "bios-date", "03/26/21") == "07/25/10" &&
              DeriveSmbiosDate("test-seed", "bios-date", "03/26/21").size() == 8,
          "smbios bios date ISO/two-digit shapes");
    check(DeriveSmbiosDate("test-seed", "bios-date", "Rev 1.0") ==
              DeriveSmbiosPattern("test-seed", "bios-date", "Rev 1.0") &&
              DeriveSmbiosDate("test-seed", "bios-date", "Rev 1.0").size() == 7,
          "smbios bios date non-date fallback");
    check(DeriveSmbiosDateField("test-seed", "03/26/2021") == "07/25/2010" &&
              DeriveSmbiosDateField("test-seed", "Not Specified").empty() &&
              DeriveSmbiosDateField("test-seed", "").empty(),
          "smbios bios date field placeholder/empty skipped");
    check(DeriveSmbiosField("test-seed", "system-manufacturer", 0, "HP") == "MW" &&
              DeriveSmbiosField("test-seed", "system-manufacturer", 0, "Default string").empty() &&
              DeriveSmbiosField("test-seed", "system-manufacturer", 0, "").empty(),
          "smbios new field placeholder/empty skipped");
    check(DeriveSmbiosField("test-seed", "baseboard-manufacturer", 0, "HP") == "TS" &&
              DeriveSmbiosField("test-seed", "baseboard-manufacturer", 1, "HP") == "MO" &&
              DeriveSmbiosField("test-seed", "baseboard-manufacturer", 0, "HP") !=
                  DeriveSmbiosField("test-seed", "baseboard-manufacturer", 1, "HP"),
          "smbios baseboard multi-structure indexed domains");
    check(DeriveSmbiosField("test-seed", "processor-manufacturer", 0, "GenuineIntel") ==
                  "HgcfatdNghag" &&
              DeriveSmbiosField("test-seed", "processor-manufacturer", 1, "GenuineIntel") ==
                  "KzknkykTagvn" &&
              DeriveSmbiosField("test-seed", "processor-manufacturer", 0, "GenuineIntel") !=
                  DeriveSmbiosField("test-seed", "processor-manufacturer", 1, "GenuineIntel"),
          "smbios processor multi-structure indexed domains");
    check(DeriveSmbiosChassisSerialAt("test-seed", "Chassis Serial Number", 0) ==
                  "Hoklpuv Uxtwsk Pycull" &&
              DeriveSmbiosChassisSerialAt("test-seed", "Chassis Serial Number", 1) !=
                  "Hoklpuv Uxtwsk Pycull" &&
              DeriveSmbiosChassisSerialAt("test-seed", "Chassis Serial Number", 1).size() == 21 &&
              DeriveSmbiosChassisSerialAt("test-seed", "", 1).empty(),
          "smbios chassis serial indexed policy");
    check(DeriveSmbiosField("test-seed", "baseboard-asset", 1, "BASSET99") !=
              DeriveSmbiosField("test-seed", "baseboard-asset", 0, "BASSET99") &&
              DeriveSmbiosField("test-seed", "baseboard-asset", 1, "BASSET99") ==
                  DeriveSmbiosPattern("test-seed", "baseboard-asset:1", "BASSET99") &&
              DeriveSmbiosField("test-seed", "baseboard-serial", 1, "BOARD123") !=
                  DeriveSmbiosField("test-seed", "baseboard-serial", 0, "BOARD123") &&
              DeriveSmbiosField("test-seed", "processor-version", 1, "Test CPU") ==
                  DeriveSmbiosPattern("test-seed", "processor-version:1", "Test CPU"),
          "smbios indexed field domain suffix vectors");

    // SMBIOS raw table rewrite/restore/scrub vectors (live SMBiosData path):
    // same fields/domains/placeholder policy as OemCfgUefi.c, in-place byte
    // length/layout preserving, exact original restore, scrub decisions, and
    // malformed/unsupported no-op.
    {
        struct SmbiosTestStruc {
            Bytes fmt;
            std::vector<std::string> strs;
        };
        auto makeStruc = [](uint8_t type, uint16_t handle, size_t len,
                            std::vector<std::string> strs) {
            SmbiosTestStruc t;
            t.fmt.assign(len, 0);
            t.fmt[0] = type;
            t.fmt[1] = static_cast<uint8_t>(len);
            t.fmt[2] = static_cast<uint8_t>(handle & 0xFF);
            t.fmt[3] = static_cast<uint8_t>((handle >> 8) & 0xFF);
            t.strs = std::move(strs);
            return t;
        };
        auto buildBlob = [](const std::vector<SmbiosTestStruc>& list) {
            Bytes table;
            for (const SmbiosTestStruc& t : list) {
                table.insert(table.end(), t.fmt.begin(), t.fmt.end());
                if (t.strs.empty()) {
                    table.push_back(0);
                    table.push_back(0);
                } else {
                    for (const std::string& str : t.strs) {
                        table.insert(table.end(), str.begin(), str.end());
                        table.push_back(0);
                    }
                    table.push_back(0);
                }
            }
            Bytes blob(8, 0);
            blob[1] = 3;
            blob[2] = 2;
            const uint32_t tl = static_cast<uint32_t>(table.size());
            blob[4] = static_cast<uint8_t>(tl & 0xFF);
            blob[5] = static_cast<uint8_t>((tl >> 8) & 0xFF);
            blob[6] = static_cast<uint8_t>((tl >> 16) & 0xFF);
            blob[7] = static_cast<uint8_t>((tl >> 24) & 0xFF);
            blob.insert(blob.end(), table.begin(), table.end());
            return blob;
        };
        std::vector<SmbiosTestStruc> list;
        SmbiosTestStruc t0 = makeStruc(0, 0, 0x12, {"AMI", "1.23.4", "03/26/2021"});
        t0.fmt[4] = 1; t0.fmt[5] = 2; t0.fmt[8] = 3;
        list.push_back(std::move(t0));
        SmbiosTestStruc t1 = makeStruc(1, 1, 0x1B,
            {"HP", "OMEN Test", "1.0", "SYS12345", "SKU123", "103C_5335KV HP OMEN"});
        t1.fmt[4] = 1; t1.fmt[5] = 2; t1.fmt[6] = 3; t1.fmt[7] = 4;
        SmbiosUuidStdToLe(origUuid1, t1.fmt.data() + 0x08);
        t1.fmt[0x19] = 5; t1.fmt[0x1A] = 6;
        list.push_back(std::move(t1));
        SmbiosTestStruc t2 = makeStruc(2, 2, 0x09,
            {"HP", "BoardProd", "A.1", "BOARD123", "BASSET99"});
        for (size_t i = 0; i < 5; ++i) t2.fmt[4 + i] = static_cast<uint8_t>(i + 1);
        list.push_back(std::move(t2));
        SmbiosTestStruc t3 = makeStruc(3, 3, 0x12,
            {"HP", "ChassisVer", "CHASS123", "CASSET77"});
        t3.fmt[4] = 1; t3.fmt[6] = 2; t3.fmt[7] = 3; t3.fmt[8] = 4;
        t3.fmt[0x0E] = 0x11; t3.fmt[0x0F] = 0x22; t3.fmt[0x10] = 0x33; t3.fmt[0x11] = 0x44;
        list.push_back(std::move(t3));
        SmbiosTestStruc t4 = makeStruc(4, 4, 0x23,
            {"GenuineIntel", "Test CPU", "PROCSER123", "PASSET123", "PART12345"});
        t4.fmt[0x07] = 1; t4.fmt[0x10] = 2; t4.fmt[0x20] = 3;
        t4.fmt[0x21] = 4; t4.fmt[0x22] = 5;
        list.push_back(std::move(t4));
        SmbiosTestStruc t17 = makeStruc(17, 17, 0x34,
            {"Samsung", "DIMMSER123", "DASSET123", "PARTDIMM123", "FW123"});
        t17.fmt[0x0C] = 0x00; t17.fmt[0x0D] = 0x20; // populated (8192)
        t17.fmt[0x17] = 1; t17.fmt[0x18] = 2; t17.fmt[0x19] = 3;
        t17.fmt[0x1A] = 4; t17.fmt[0x2B] = 5;
        for (size_t k = 0; k < 4; ++k) {
            t17.fmt[0x2C + k * 2] = static_cast<uint8_t>(0x11 + k);
            t17.fmt[0x2D + k * 2] = static_cast<uint8_t>(0x31 + k);
        }
        list.push_back(std::move(t17));
        SmbiosTestStruc t17Empty = makeStruc(17, 18, 0x34,
            {"EmptySlot", "EMPTYSER", "DASSET999", "PART999", "FW999"});
        t17Empty.fmt[0x17] = 1; t17Empty.fmt[0x18] = 2; t17Empty.fmt[0x19] = 3;
        t17Empty.fmt[0x1A] = 4; t17Empty.fmt[0x2B] = 5;
        t17Empty.fmt[0x2C] = 0x77; t17Empty.fmt[0x2D] = 0x66;
        list.push_back(std::move(t17Empty));
        SmbiosTestStruc t22 = makeStruc(22, 22, 0x08, {"BATT123"});
        t22.fmt[0x07] = 1;
        list.push_back(std::move(t22));
        SmbiosTestStruc t11 = makeStruc(11, 11, 0x04,
            {"SYS12345", "OEM-KEEP", "11111111-2222-4333-8444-001B21AABBCC"});
        list.push_back(std::move(t11));
        list.push_back(makeStruc(127, 127, 0x04, {}));
        const Bytes smbiosInput = buildBlob(list);
        Bytes smbiosDerived;
        SmbiosTablePatchInfo tinfo;
        auto headerLenOf = [](const Bytes& b) -> uint32_t {
            return static_cast<uint32_t>(b[4]) | (static_cast<uint32_t>(b[5]) << 8) |
                   (static_cast<uint32_t>(b[6]) << 16) | (static_cast<uint32_t>(b[7]) << 24);
        };
        check(BuildDerivedSmbiosTable("test-seed", smbiosInput, smbiosDerived, &tinfo) &&
                  tinfo.changed && smbiosDerived.size() >= smbiosInput.size() &&
                  smbiosDerived.size() >= 8 && headerLenOf(smbiosDerived) == smbiosDerived.size() - 8 &&
                  smbiosDerived[0] == smbiosInput[0] && smbiosDerived[1] == smbiosInput[1] &&
                  smbiosDerived[2] == smbiosInput[2] && smbiosDerived[3] == smbiosInput[3],
              "smbios table rewrite length and header preserved");
        std::vector<SmbiosTableStruct> parsed;
        size_t parsedLen = 0;
        std::string parseReason;
        check(ParseSmbiosRawBlob(smbiosDerived, parsed, parsedLen, parseReason) &&
                  parsed.size() == list.size(),
              "smbios table rewrite parses");
        auto nth = [&](uint8_t type, size_t wantNth) -> const SmbiosTableStruct* {
            size_t n = 0;
            for (const SmbiosTableStruct& st : parsed) {
                if (st.type != type) continue;
                if (n == wantNth) return &st;
                ++n;
            }
            return nullptr;
        };
        std::string f1, f2, f3;
        const SmbiosTableStruct* pt0 = nth(0, 0);
        check(pt0 && SmbiosTableGetFieldString(smbiosDerived, *pt0, 0x04, f1) &&
                  f1 == "MBG" &&
                  SmbiosTableGetFieldString(smbiosDerived, *pt0, 0x05, f2) && f2 == "8.28.5" &&
                  SmbiosTableGetFieldString(smbiosDerived, *pt0, 0x08, f3) && f3 == "07/25/2010",
              "smbios table rewrite type0 fields");
        const SmbiosTableStruct* pt1 = nth(1, 0);
        check(pt1 && SmbiosTableGetFieldString(smbiosDerived, *pt1, 0x07, f1) &&
                  f1 == DeriveSmbiosPattern("test-seed", "system-serial", "SYS12345") &&
                  f1 == "JCB41848",
              "smbios table rewrite type1 serial relation");
        check(pt1 && FormatUuid(SmbiosUuidLeToStd(smbiosDerived.data() + pt1->fmtOff + 0x08),
                                false, true, false) ==
                        "AAAB674C-5F50-4900-92D3-001B2164A8DE",
              "smbios table rewrite type1 uuid MAC-coherent vector");
        check(pt1 && SmbiosTableGetFieldString(smbiosDerived, *pt1, 0x1A, f1) &&
                  f1 == "285T_5068PI HP OMEN",
              "smbios table rewrite type1 family domain");
        const SmbiosTableStruct* pt2 = nth(2, 0);
        check(pt2 && SmbiosTableGetFieldString(smbiosDerived, *pt2, 0x04, f1) && f1 == "TS" &&
                  SmbiosTableGetFieldString(smbiosDerived, *pt2, 0x07, f2) &&
                  f2 == DeriveSmbiosPattern("test-seed", "baseboard-serial", "BOARD123"),
              "smbios table rewrite type2 domains");
        const SmbiosTableStruct* pt3 = nth(3, 0);
        const Hash32 oemHash = DeriveSmbiosHash("test-seed", "chassis-oem");
        check(pt3 && SmbiosTableGetFieldString(smbiosDerived, *pt3, 0x07, f1) &&
                  f1 == "HOKLP690" &&
                  std::memcmp(smbiosDerived.data() + pt3->fmtOff + 0x0E, oemHash.data(), 4) == 0,
              "smbios table rewrite type3 chassis serial and oem");
        const SmbiosTableStruct* pt4 = nth(4, 0);
        check(pt4 && SmbiosTableGetFieldString(smbiosDerived, *pt4, 0x07, f1) &&
                  f1 == "Intel(R) Corporation" &&
                  SmbiosTableGetFieldString(smbiosDerived, *pt4, 0x10, f3) &&
                  f3 == "Intel(R) Core(TM) i9-13900K" &&
                  SmbiosTableGetFieldString(smbiosDerived, *pt4, 0x20, f2) &&
                  f2 == DeriveSmbiosPattern("test-seed", "processor-serial", "PROCSER123") &&
                  smbiosDerived[pt4->fmtOff + 0x06] == 0xCF &&
                  smbiosDerived[pt4->fmtOff + 0x08] == 0x71 && smbiosDerived[pt4->fmtOff + 0x0A] == 0x0B &&
                  smbiosDerived[pt4->fmtOff + 0x0C] == 0xFF && smbiosDerived[pt4->fmtOff + 0x0E] == 0xEB,
              "smbios table rewrite type4 domains");
        const SmbiosTableStruct* pt17 = nth(17, 0);
        const SmbiosTableStruct* pt17Empty = nth(17, 1);
        const Hash32 memIdHash = DeriveSmbiosHash("test-seed", "memory-mfg-id:0");
        uint16_t wantMemId = static_cast<uint16_t>((static_cast<uint16_t>(memIdHash[0]) << 8) |
                                                   memIdHash[1]);
        if (wantMemId == 0) wantMemId = 1;
        uint16_t gotMemId = 0;
        if (pt17) {
            gotMemId = static_cast<uint16_t>(smbiosDerived[pt17->fmtOff + 0x2C]) |
                       (static_cast<uint16_t>(smbiosDerived[pt17->fmtOff + 0x2D]) << 8);
        }
        check(pt17 && SmbiosTableGetFieldString(smbiosDerived, *pt17, 0x18, f1) &&
                  f1 == DeriveSmbiosPattern("test-seed", "memory-serial:0", "DIMMSER123") &&
                  SmbiosTableGetFieldString(smbiosDerived, *pt17, 0x17, f2) &&
                  f2 == DeriveSmbiosPattern("test-seed", "memory-manufacturer:0", "Samsung") &&
                  gotMemId == wantMemId,
              "smbios table rewrite type17 populated indexed domains");
        check(pt17Empty && SmbiosTableGetFieldString(smbiosDerived, *pt17Empty, 0x18, f1) &&
                  f1 == "EMPTYSER" && smbiosDerived[pt17Empty->fmtOff + 0x2C] == 0x77,
              "smbios table rewrite type17 empty slot preserved");
        const SmbiosTableStruct* pt22 = nth(22, 0);
        check(pt22 && SmbiosTableGetFieldString(smbiosDerived, *pt22, 0x07, f1) &&
                  f1 == DeriveSmbiosPattern("test-seed", "battery-serial", "BATT123"),
              "smbios table rewrite type22 battery serial");
        const SmbiosTableStruct* pt11 = nth(11, 0);
        std::string s11a, s11b, s11c;
        check(pt11 && SmbiosTableGetString(smbiosDerived, *pt11, 1, s11a) &&
                  s11a == "JCB41848" &&
                  SmbiosTableGetString(smbiosDerived, *pt11, 2, s11b) &&
                  s11b == "OEM-KEEP" &&
                  SmbiosTableGetString(smbiosDerived, *pt11, 3, s11c) &&
                  s11c == "AAAB674C-5F50-4900-92D3-001B2164A8DE",
              "smbios table rewrite type11 token scrub");
        // Exact restore: original blob remains unchanged and journal roundtrips.
        check(smbiosInput.size() <= smbiosDerived.size() &&
                  smbiosInput != smbiosDerived &&
                  buildBlob(list) == smbiosInput,
              "smbios cache restore original exact");
        JournalRec cacheRec;
        cacheRec.kind = RecKind::Reg;
        cacheRec.a = kMssmbiosDataKey;
        cacheRec.b = kMssmbiosDataValue;
        cacheRec.c = L"3";
        cacheRec.data = smbiosInput;
        const JournalFile cacheJournal =
            JournalDecode(JournalEncode(L"test-seed", {cacheRec}));
        check(cacheJournal.recs.size() == 1 &&
                  cacheJournal.recs[0].a == kMssmbiosDataKey &&
                  cacheJournal.recs[0].data == smbiosInput,
              "smbios cache journal original roundtrip");
        check(DecideSmbiosCacheScrub(smbiosInput, smbiosDerived, smbiosInput) ==
                  SmbiosCacheScrubAction::WriteDerived &&
                  DecideSmbiosCacheScrub(smbiosInput, smbiosDerived, smbiosDerived) ==
                      SmbiosCacheScrubAction::AlreadyDerived,
              "smbios cache scrub rewrite and idempotent");
        Bytes unrelatedSmbios = smbiosDerived;
        unrelatedSmbios[0] ^= 0x01;
        check(DecideSmbiosCacheScrub(smbiosInput, smbiosDerived, unrelatedSmbios) ==
                  SmbiosCacheScrubAction::SkipUnrelated,
              "smbios cache scrub unrelated refresh preserved");
        Bytes chosen;
        std::string srcReason;
        check(ChooseSmbiosCacheSource(true, smbiosInput, true, true, smbiosDerived,
                                       chosen, srcReason) &&
                  chosen == smbiosDerived && srcReason == "cache_source",
              "smbios cache raw/cache mismatch prefers cache");
        check(ChooseSmbiosCacheSource(true, smbiosInput, true, true, smbiosInput,
                                      chosen, srcReason) &&
                  chosen == smbiosInput,
              "smbios cache source raw aligned");
        check(ChooseSmbiosCacheSource(false, Bytes{}, true, true, smbiosInput,
                                      chosen, srcReason) &&
                  chosen == smbiosInput,
              "smbios cache source cache fallback");
        // UEFI serialize_table shape: Type 127 stops the table; trailing
        // padding is dropped and the header Length is updated.
        {
            Bytes padded = smbiosInput;
            padded.push_back(0xEE);
            padded.push_back(0xDD);
            padded[4] = static_cast<uint8_t>(padded.size() - 8);
            padded[5] = static_cast<uint8_t>((padded.size() - 8) >> 8);
            padded[6] = static_cast<uint8_t>((padded.size() - 8) >> 16);
            padded[7] = static_cast<uint8_t>((padded.size() - 8) >> 24);
            Bytes trimmed;
            SmbiosTablePatchInfo padInfo;
            check(BuildDerivedSmbiosTable("test-seed", padded, trimmed, &padInfo) &&
                      trimmed.size() == smbiosDerived.size() &&
                      trimmed == smbiosDerived,
                  "smbios table trailing padding trimmed to UEFI shape");
        }
        // Malformed / unsupported tables are safe no-ops (out == input).
        Bytes malOut;
        SmbiosTablePatchInfo badInfo;
        const Bytes shortBlob{1, 2, 3};
        check(!BuildDerivedSmbiosTable("test-seed", shortBlob, malOut, &badInfo) &&
                  malOut == shortBlob && badInfo.reason == "smbios_blob_short",
              "smbios table malformed short no-op");
        Bytes badLen = smbiosInput;
        badLen[4] = 0xFF; badLen[5] = 0xFF; badLen[6] = 0x0F; badLen[7] = 0x00;
        check(!BuildDerivedSmbiosTable("test-seed", badLen, malOut, &badInfo) &&
                  malOut == badLen && badInfo.reason == "smbios_length_invalid",
              "smbios table unsupported length no-op");
        Bytes unterminated(8 + 6, 0);
        unterminated[1] = 3; unterminated[2] = 2;
        unterminated[4] = 6;
        unterminated[8] = 0; unterminated[9] = 4; // type 0 len 4
        unterminated[12] = 'A'; unterminated[13] = 0;
        check(!BuildDerivedSmbiosTable("test-seed", unterminated, malOut, &badInfo) &&
                  malOut == unterminated &&
                  badInfo.reason == "smbios_string_set_unterminated",
              "smbios table malformed string set no-op");
        Bytes missingEnd(8 + 6, 0);
        missingEnd[1] = 3; missingEnd[2] = 2;
        missingEnd[4] = 6;
        missingEnd[8] = 0; missingEnd[9] = 4;
        check(!BuildDerivedSmbiosTable("test-seed", missingEnd, malOut, &badInfo) &&
                  malOut == missingEnd && badInfo.reason == "smbios_end_structure_missing",
              "smbios table malformed missing end no-op");
        std::vector<SmbiosTestStruc> unkList;
        unkList.push_back(makeStruc(128, 0, 0x04, {}));
        unkList.push_back(makeStruc(127, 127, 0x04, {}));
        const Bytes unknownBlob = buildBlob(unkList);
        SmbiosTablePatchInfo unkInfo;
        Bytes unkOut;
        check(BuildDerivedSmbiosTable("test-seed", unknownBlob, unkOut, &unkInfo) &&
                  !unkInfo.changed && unkOut == unknownBlob,
              "smbios table unsupported structure no-op");
    }

    // Volume serial derivation and formatting.
    const Bytes s1 = DeriveSerial("seed-a", "C:");
    const Bytes s2 = DeriveSerial("seed-a", "D:");
    check(s1.size() == 8 && s1 == DeriveSerial("seed-a", "C:") && s1 != s2, "serial derive");
    bool lowNonZero = false;
    for (size_t i = 0; i < 4; ++i) {
        if (s1[i] != 0) lowNonZero = true;
    }
    check(lowNonZero, "serial low dword non-zero");
    check(FormatSerial64(Bytes{0x06, 0x41, 0xE6, 0xDA, 0x7A, 0xE6, 0xDA, 0xEC}) ==
              L"ECDAE67ADAE64106",
          "serial 64-bit little endian format");
    expectThrow([] { FormatSerial64(Bytes{1, 2, 3}); }, "serial length");

    // MountedDevices volume-GUID alias helpers and GPT derivation match with
    // OemCfgFilter.c OemCfgFilterDeriveGuid("disk-part", ...).
    {
        const std::wstring guidBrace = L"{00112233-4455-6677-8899-aabbccddeeff}";
        Uuid16 parsed{};
        check(ParseGuidCanonicalW(guidBrace.substr(1, 36), parsed), "guid struct parse");
        check(FormatGuidStructW(parsed, true, false) == guidBrace, "guid struct roundtrip");
        check(parsed[0] == 0x33 && parsed[1] == 0x22 && parsed[2] == 0x11 && parsed[3] == 0x00 &&
                  parsed[4] == 0x55 && parsed[5] == 0x44 && parsed[6] == 0x77 && parsed[7] == 0x66,
              "guid struct little-endian fields");
        MountedVolumeAlias alias;
        check(ParseMountedVolumeAliasName(L"\\??\\Volume{" + guidBrace.substr(1), alias) &&
                  alias.prefix == L"\\??\\Volume{" && alias.suffix.empty() &&
                  FormatGuidStructW(alias.guid, true, false) == guidBrace,
              "mounted volume alias parse");
        check(!ParseMountedVolumeAliasName(L"\\DosDevices\\C:", alias), "mounted volume alias rejects drive");
        check(!ParseMountedVolumeAliasName(L"\\??\\Volume{not-a-guid}", alias), "mounted volume alias rejects bad guid");
        const Uuid16 gptDerived = DeriveFilterDiskPartGuid("test-seed", parsed);
        check(FormatGuidStructW(gptDerived, true, false) == L"{4e90ce4c-89a6-47d4-ae00-d5e5b6d58462}",
              "mounted gpt alias derivation vector");
        const Uuid16 mbrDerived = DeriveUuidStruct("test-seed",
            "volume-guid:{00112233-4455-6677-8899-aabbccddeeff}");
        check(FormatGuidStructW(mbrDerived, true, false) == L"{4fed7cb5-9923-46b5-99d9-6afcb8a384cd}",
              "mounted mbr alias derivation vector");
        Bytes gpt(24, 0);
        std::memcpy(gpt.data(), "DMIO:ID:", 8);
        std::memcpy(gpt.data() + 8, parsed.data(), 16);
        check(MountedVolumeBlobIsGpt(gpt) && !MountedVolumeBlobIsMbr(gpt), "mounted gpt blob detect");
        const Bytes mbr{0x6e, 0xed, 0x82, 0xd3, 0x00, 0x00, 0x10, 0x00,
                        0x00, 0x00, 0x00, 0x00};
        check(MountedVolumeBlobIsMbr(mbr) && !MountedVolumeBlobIsGpt(mbr), "mounted mbr blob detect");
        const Bytes utf16{0x5c, 0x00, 0x3f, 0x00, 0x3f, 0x00,
                          0x5c, 0x00, 0x41, 0x00, 0x3a, 0x00};
        check(LooksLikeUtf16Ascii(utf16) && !MountedVolumeBlobIsMbr(utf16),
              "mounted device string is not mbr blob");
    }


    // Disk/volume layer helpers (v5 disk/volume full coverage): serial
    // mirror, mounted binary blob derivation, volume GUID rewriting, USB
    // storage path rewriting and log path sanitization.
    {
        check(DerivedStorageSerial("test-seed", "S3Z9N0X12345") == "S3Z9N0U89069",
              "storage serial pattern mirrors driver golden vector");
        check(DerivedStorageSerial("test-seed", "0025_38B9_81B0_39F8.") ==
                  DerivedStorageSerial("test-seed", "0025_38B9_81B0_39F8.") &&
                  DerivedStorageSerial("test-seed", "0025_38B9_81B0_39F8.") !=
                      "0025_38B9_81B0_39F8." &&
                  DerivedStorageSerial("test-seed", "0025_38B9_81B0_39F8.").rfind("0025_38B9_", 0) == 0,
              "storage serial nvme oui prefix preserved and derived");
        check(DerivedStorageSerial("test-seed", "UNKNOWN") != "UNKNOWN" &&
                  DerivedStorageSerial("other-seed", "S3Z9N0X12345") !=
                      DerivedStorageSerial("test-seed", "S3Z9N0X12345"),
              "storage serial placeholder derived and seed separated");

        const Bytes sig4{0x11, 0x22, 0x33, 0x44};
        const Bytes dsig = DerivedDiskSignatureBytes("test-seed", sig4);
        check(dsig.size() == 4 && dsig != sig4 &&
                  dsig == DerivedDiskSignatureBytes("test-seed", sig4) &&
                  dsig != DerivedDiskSignatureBytes("other-seed", sig4),
              "disk signature bbytes deterministic seed separated");
        const Uuid16 part{0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x43, 0x33,
                          0x84, 0x44, 0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC};
        Bytes gptBlob(24, 0);
        std::memcpy(gptBlob.data(), "DMIO:ID:", 8);
        std::memcpy(gptBlob.data() + 8, part.data(), 16);
        Bytes derivedBlob;
        check(DeriveMountedVolumeBlob("test-seed", nullptr, gptBlob, derivedBlob) &&
                  derivedBlob.size() == 24 &&
                  std::memcmp(derivedBlob.data(), "DMIO:ID:", 8) == 0 &&
                  std::memcmp(derivedBlob.data() + 8, DeriveFilterDiskPartGuid("test-seed", part).data(), 16) == 0 &&
                  derivedBlob != gptBlob,
              "mounted gpt binary volume id derived coherently");
        const Bytes mbrBlob{0x6e, 0xed, 0x82, 0xd3, 0x00, 0x00, 0x10, 0x00,
                            0x00, 0x00, 0x00, 0x00};
        Bytes derivedMbr;
        const Bytes mbrSig = DerivedDiskSignatureBytes(
            "test-seed", Bytes(mbrBlob.begin(), mbrBlob.begin() + 4));
        check(DeriveMountedVolumeBlob("test-seed", nullptr, mbrBlob, derivedMbr) &&
                  derivedMbr.size() == 12 &&
                  std::equal(derivedMbr.begin(), derivedMbr.begin() + 4, mbrSig.begin()) &&
                  std::equal(mbrBlob.begin() + 4, mbrBlob.end(), derivedMbr.begin() + 4) &&
                  derivedMbr != mbrBlob,
              "mounted mbr binary volume id derives signature and keeps offset");
    }

    {
        std::map<std::wstring, std::wstring> vmap;
        vmap[L"00112233-4455-6677-8899-aabbccddeeff"] = L"4e90ce4c-89a6-47d4-ae00-d5e5b6d58462";
        const std::wstring in = L"\\??\\Volume{00112233-4455-6677-8899-aabbccddeeff}\\";
        const std::wstring out = RewriteVolumeGuidsInText(in, "test-seed", vmap, false);
        check(out == L"\\??\\Volume{4e90ce4c-89a6-47d4-ae00-d5e5b6d58462}\\",
              "volume guid rewrite uses mounted alias map");
        const std::wstring lone = L"{00112233-4455-6677-8899-aabbccddeeff}";
        check(RewriteVolumeGuidsInText(lone, "test-seed", vmap, false, true) ==
                  L"{4e90ce4c-89a6-47d4-ae00-d5e5b6d58462}",
              "volume guid mountpoints2 key rewrite");
        const std::wstring iface = L"{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
        check(RewriteVolumeGuidsInText(iface, "test-seed", vmap, false) == iface,
              "non-volume interface guid untouched");
        Bytes pathBlob = WStringToBytes(in);
        Bytes pathDerived;
        check(DeriveMountedVolumeBlob("test-seed", &vmap, pathBlob, pathDerived) &&
                  pathDerived.size() == pathBlob.size() && pathDerived != pathBlob,
              "mounted path blob guid rewritten");

        DiskPnpIdentity usbIdn;
        std::string usbModel;
        check(BuildDiskIdentityFromPathText("test-seed",
                  "USBSTOR\\Disk&Ven_Samsung&Prod_SSD_970&Rev_1.00", usbIdn, usbModel) &&
                  !usbModel.empty() && usbIdn.revision.size() == 8,
              "usb storage identity from path");
        const std::string usbPath =
            RewriteUsbStoragePath("test-seed",
                "USBSTOR\\Disk&Ven_Samsung&Prod_SSD_970&Rev_1.00\\JR1000BNKPDMVE&0",
                nullptr);
        check(usbPath.find("JR1000BNKPDMVE") == std::string::npos &&
                  usbPath.find("&0") != std::string::npos &&
                  usbPath.find(DerivedStorageSerial("test-seed", "JR1000BNKPDMVE")) != std::string::npos,
              "usb storage path model/revision/serial derived");
        std::map<std::wstring, DiskPnpIdentity> dmap;
        dmap[LowerAscii(L"Disk&Ven_Samsung&Prod_SSD_970&Rev_1.00")] = usbIdn;
        const std::string svc = RewriteStorageIdentityString("test-seed",
            "SCSI\\Disk&Ven_Samsung&Prod_SSD_970&Rev_1.00\\4&1234&0&000000",
            dmap, vmap);
        check(svc.find("Ven_Samsung") == std::string::npos &&
                  svc.find("Prod_SSD_970") == std::string::npos &&
                  svc.rfind("SCSI\\", 0) == 0,
              "service enum scsi path identity rewritten");
        Bytes val;
        check(RewriteRegValueDataForDiskVolume("test-seed", REG_SZ,
                  RegStringBytes(L"\\??\\Volume{00112233-4455-6677-8899-aabbccddeeff}"),
                  dmap, vmap, false, false, val) &&
                  RegStringFromBytes(val) ==
                      L"\\??\\Volume{4e90ce4c-89a6-47d4-ae00-d5e5b6d58462}",
              "registry value volume guid rewrite helper");
        const std::wstring safeLog = RegLogSubkey(
            L"SYSTEM\\CurrentControlSet\\Enum\\SCSI\\Disk&Ven_Samsung&Prod_SSD_970&Rev_1.00\\4&1234&0&000000");
        check(safeLog.find(L"Samsung") == std::wstring::npos &&
                  safeLog.find(L"1234") == std::wstring::npos,
              "registry log path sanitized");
        // DeviceMap\Scsi identifier/serial plausibility helpers.
        check(DeriveDeviceMapValue("test-seed", L"SerialNumber", "JR1000BNKPDMVE",
                                   dmap, vmap) == DerivedStorageSerial("test-seed", "JR1000BNKPDMVE") &&
                  DeriveDeviceMapValue("test-seed", L"SerialNumber", "JR1000BNKPDMVE",
                                       dmap, vmap) != "JR1000BNKPDMVE",
              "devicemap scsi serial derived with shared serial rule");
        check(DeriveDeviceMapValue("test-seed", L"Identifier", "Disk", dmap, vmap) == "Disk",
              "devicemap generic identifier preserved");
        {
            const std::string dmModel = DeriveDeviceMapValue(
                "test-seed", L"Identifier", "Samsung SSD 970 EVO Plus 500GB", dmap, vmap);
            const std::string dmBlank = DeriveDeviceMapValue(
                "test-seed", L"SerialNumber", "        ", dmap, vmap);
            check(dmModel != "Samsung SSD 970 EVO Plus 500GB" && !dmModel.empty(),
                  "devicemap model identifier derived");
            check(!TrimAsciiWhitespace(dmBlank).empty() &&
                      TrimAsciiWhitespace(dmBlank) != "000000000000",
                  "devicemap blank serial fallback plausible");
        }
    }

    // Realistic globally administered unicast MAC (v4.5.24): OUI preservation,
    // curated real-OUI fallback, deterministic per seed/original, no orig==derived.
    const Mac6 gOrig = ParseMac(L"00-1B-21-AA-BB-CC");
    const Mac6 m1 = DeriveMacFromOriginal("seed-a", gOrig);
    check(IsGlobalUnicastMac(m1) && (m1[0] & 0x03) == 0x00, "mac derived globally administered unicast");
    check(m1[0] == gOrig[0] && m1[1] == gOrig[1] && m1[2] == gOrig[2], "mac preserves real OUI");
    check(FormatMac(m1) == L"00-1B-21-0B-DC-16", "mac OUI preservation vector");
    check(m1 == DeriveMacFromOriginal("seed-a", gOrig) &&
              FormatMac(DeriveMacFromOriginal("seed-b", gOrig)) == L"00-1B-21-E3-CF-43" &&
              m1 != DeriveMacFromOriginal("seed-b", gOrig) && m1 != gOrig,
          "mac derive deterministic and seed separated");
    const Mac6 webOrig = ParseMac(L"3C-52-82-12-34-56");
    check(FormatMac(DeriveMacFromOriginal("phase4-net-laptop", webOrig)) ==
              L"3C-52-82-7D-9F-4D",
          "mac web OUI preservation vector");
    const Mac6 laaOrig = ParseMac(L"02-00-00-00-00-99");
    const Mac6 fb1 = DeriveMacFromOriginal("seed-a", laaOrig);
    check(IsGlobalUnicastMac(fb1) && FormatMac(fb1) == L"00-E0-4C-68-26-ED" &&
              fb1 != laaOrig && (fb1[0] & 0x03) == 0x00,
          "mac LAA fallback vector");
    const Mac6 zeroOrig{};
    const Mac6 fbZero = DeriveMacFromOriginal("seed-a", zeroOrig);
    check(FormatMac(fbZero) == L"00-1B-21-EF-B3-A0" && IsGlobalUnicastMac(fbZero),
          "mac all-zero fallback vector");
    const Mac6 ffOrig = ParseMac(L"FF-FF-FF-FF-FF-FF");
    const Mac6 fbFF = DeriveMacFromOriginal("seed-a", ffOrig);
    check(FormatMac(fbFF) == L"50-EB-71-4F-24-FB" && IsGlobalUnicastMac(fbFF),
          "mac broadcast fallback vector");
    const Mac6 mcOrig = ParseMac(L"01-00-5E-00-00-01");
    const Mac6 fbMc = DeriveMacFromOriginal("seed-a", mcOrig);
    check(FormatMac(fbMc) == L"3C-52-82-24-47-C6" && IsGlobalUnicastMac(fbMc),
          "mac multicast fallback vector");
    const Mac6 gwSeed = DeriveMac("seed-a");
    check(IsGlobalUnicastMac(gwSeed) && FormatMac(gwSeed) == L"00-1B-21-31-D0-73",
          "mac seed-only gateway fallback vector");
    check(gwSeed == DeriveMac("seed-a") && gwSeed != DeriveMac("seed-b"),
          "mac gateway derive deterministic and seed separated");
    check(FormatMac(ParseMac(L"fe-b2-14-35-bf-64")) == L"FE-B2-14-35-BF-64", "mac parse/format");
    check(ParseMac(L"02:00:00:00:00:99") == (Mac6{0x02, 0, 0, 0, 0, 0x99}), "mac colon separator");
    expectThrow([] { ParseMac(L"FE-B2-14-35-BF"); }, "mac short");
    expectThrow([] { ParseMac(L"FE-B2-14-35-BF-GG"); }, "mac bad digit");

    // PermanentAddress / NDIS cached permanent MAC diagnostics (v4.5.28).
    // The cached NDIS surface is read-only here; summary/classification vectors
    // verify that the spoof/current/permanent relationship is reported honestly.
    {
        const Mac6 orig = ParseMac(L"00-1B-21-AA-BB-CC");
        const Mac6 spoof = DeriveAdapterMac("seed-a", orig, false);
        check(FormatMac(spoof) == L"00-1B-21-0B-DC-16", "nic adapter mac global vector");
        const Mac6 wifiSpoof = DeriveAdapterMac("seed-a", orig, true);
        check(FormatMac(wifiSpoof) == L"02-1B-21-0B-DC-16" &&
                  (wifiSpoof[0] & 0x03) == 0x02,
              "nic adapter mac wireless laa vector");

        std::vector<PermanentMacPair> rows;
        PermanentMacPair row;
        row.hasPermanent = false;
        row.current = orig;
        rows.push_back(row);
        PermanentMacSummary sum = SummarizePermanentMacs(rows, "seed-a", true);
        check(sum.adapters == 1 && sum.withPermanent == 0 && sum.residual == 0,
              "permanent mac summary absent permanent");

        rows.clear();
        row = PermanentMacPair();
        row.hasPermanent = true;
        row.current = orig;
        row.permanent = orig;
        rows.push_back(row);
        sum = SummarizePermanentMacs(rows, "seed-a", true);
        check(sum.adapters == 1 && sum.withPermanent == 1 && sum.currentEqualsPermanent == 1 &&
                  sum.spoofMatchesCurrent == 0 && sum.residual == 0,
              "permanent mac summary original state");

        rows.clear();
        row = PermanentMacPair();
        row.hasPermanent = true;
        row.current = spoof;
        row.permanent = orig;
        rows.push_back(row);
        sum = SummarizePermanentMacs(rows, "seed-a", true);
        check(sum.currentEqualsPermanent == 0 && sum.spoofMatchesCurrent == 1 &&
                  sum.residual == 1,
              "permanent mac summary residual");

        rows.clear();
        row = PermanentMacPair();
        row.hasPermanent = true;
        row.current = spoof;
        row.permanent = spoof;
        rows.push_back(row);
        sum = SummarizePermanentMacs(rows, "seed-a", true);
        check(sum.currentEqualsPermanent == 1 && sum.spoofMatchesCurrent == 0 &&
                  sum.residual == 0,
              "permanent mac summary permanent equals current");

        rows.clear();
        row = PermanentMacPair();
        row.hasPermanent = true;
        row.wireless = true;
        row.current = wifiSpoof;
        row.permanent = orig;
        rows.push_back(row);
        sum = SummarizePermanentMacs(rows, "seed-a", true);
        check(sum.spoofMatchesCurrent == 1 && sum.residual == 1,
              "permanent mac summary wireless laa residual");

        rows.clear();
        sum = SummarizePermanentMacs(rows, "seed-a", false);
        check(sum.adapters == 0 && sum.withPermanent == 0 && sum.residual == 0,
              "permanent mac summary empty");
    }

    // NIC PnP registry derivation helpers.
    {
        const std::string dn1 = DerivedNicName("seed-a", "Intel(R) Wi-Fi 6 AX201 160MHz");
        check(dn1.rfind("Wireless Network Adapter ", 0) == 0, "nic name kind wireless");
        check(IsDerivedNicName(dn1) && dn1 == DerivedNicName("seed-a", "Intel(R) Wi-Fi 6 AX201 160MHz"),
              "nic name deterministic/idempotent");
        check(dn1 != DerivedNicName("seed-b", "Intel(R) Wi-Fi 6 AX201 160MHz"), "nic name seed separated");
        check(dn1.find("Intel") == std::string::npos, "nic name vendor scrubbed");
        check(DerivedNicName("seed-a", "Realtek PCIe GbE Family Controller").rfind("Ethernet Adapter ", 0) == 0,
              "nic name kind ethernet");
        const std::string v1 = DerivedNicVendor("seed-a", "Intel");
        check(IsDerivedNicVendor(v1) && v1 != "Intel" && v1 == DerivedNicVendor("seed-a", "Intel") &&
                  DerivedNicVendor("seed-a", v1) == v1,
              "nic vendor deterministic/idempotent");
        check(v1 != DerivedNicVendor("seed-b", "Intel"), "nic vendor seed separated");
        const std::string rawPnp = "PCI\\VEN_8086&DEV_02F0&SUBSYS_00848086&REV_00";
        const std::string h1 = DerivePnpHardwareId("seed-a", rawPnp);
        check(h1.rfind("PCI\\VEN_", 0) == 0 && h1.find("8086") == std::string::npos &&
                  h1.find("02F0") == std::string::npos && h1.find("00848086") == std::string::npos &&
                  h1.find("&REV_00") == std::string::npos,
              "nic pnp id scrubbed");
        check(h1 == DerivePnpHardwareId("seed-a", rawPnp) &&
                  h1 != DerivePnpHardwareId("seed-b", rawPnp),
              "nic pnp id deterministic/seed separated");
        check(DerivePnpHardwareId("seed-a", "BTH\\MS_BTHPAN") == "BTH\\MS_BTHPAN",
              "nic pnp id generic preserved");
        check(DerivePnpHardwareId("seed-a", "pci\\ven_8086&cc_028000").find("028000") != std::string::npos,
              "nic pnp id keeps pci class");
        const std::string watOrig = "{ADB4A0B7-7D63-4399-A1C5-3033C8C12BEF}";
        const std::string wat1 = DerivedWatMachineId("seed-a", watOrig);
        check(LooksLikeGuidValueText(wat1) && wat1.size() == 38 && wat1 != watOrig &&
                  wat1 == DerivedWatMachineId("seed-a", watOrig) &&
                  wat1 != DerivedWatMachineId("seed-b", watOrig) &&
                  wat1[15] == '4' &&
                  (wat1[20] == '8' || wat1[20] == '9' || wat1[20] == 'A' || wat1[20] == 'B'),
              "wat machineid guid deterministic/v4");
        const std::string scsi1 = DerivedStoragePattern("seed-a", "devicemap-scsi-serial", "JR1000BNKPDMVE");
        const std::string scsi2 = DerivedStoragePattern("seed-a", "devicemap-scsi-identifier", "JR1000BNKPDMVE");
        check(scsi1.size() == 14 && scsi1 != "JR1000BNKPDMVE" && scsi1 != scsi2 &&
                  scsi2.size() == 14 && scsi2 != "JR1000BNKPDMVE",
              "devicemap scsi identifier/serial derived");
        const std::vector<std::wstring> ids = {L"PCI\\VEN_8086&DEV_02F0", L"PCI\\VEN_8086", L"GenNic"};
        const Bytes msz = BuildMultiSz(ids);
        std::vector<std::wstring> parsed;
        check(ParseMultiSz(msz, parsed) && parsed == ids, "nic multi-sz roundtrip");
        Bytes changed;
        check(TransformNicMultiSz("seed-a", msz, changed), "nic multi-sz transform");
        std::vector<std::wstring> parsed2;
        check(ParseMultiSz(changed, parsed2) && parsed2.size() == 3 && parsed2[0] != ids[0] &&
                  parsed2[2] == L"GenNic",
              "nic multi-sz transformed");
        Bytes genericChanged;
        check(!TransformNicMultiSz("seed-a", BuildMultiSz({L"GenNic"}), genericChanged),
              "nic multi-sz generic unchanged");
        const std::string cidRaw = "{12345678-1234-ABCD-EF01-23456789ABCD}";
        const std::string cid1 = DeriveNetGuidText("seed-a", "container-id", cidRaw);
        check(cid1.size() == 38 && cid1.front() == '{' && cid1.back() == '}' &&
                  cid1 != cidRaw && cid1 == DeriveNetGuidText("seed-a", "container-id", cidRaw) &&
                  cid1 != DeriveNetGuidText("seed-b", "container-id", cidRaw) &&
                  IsDerivedNetGuidText(cid1, "seed-a", "container-id"),
              "nic container-id guid deterministic/format v4");
        check(cid1[15] == '4' && (cid1[20] == '8' || cid1[20] == '9' || cid1[20] == 'A' || cid1[20] == 'B'),
              "nic container-id guid version/variant bits");
        const std::string pnpCopy = DerivePnpHardwareId("seed-a", "PCI\\VEN_8086&DEV_02F0&SUBSYS_00848086&REV_00\\3&1");
        check(pnpCopy.rfind("PCI\\VEN_", 0) == 0 && pnpCopy.size() == rawPnp.size() + 4,
              "nic pnp instance copy token rewrite");
    }

    // NetworkList derivation helpers + registry tree serialization.
    {
        const std::wstring pn1 = DeriveNetProfileName("seed-a", L"{11111111-2222-3333-4444-555555555555}");
        const std::wstring pn2 = DeriveNetProfileName("seed-b", L"{11111111-2222-3333-4444-555555555555}");
        check(pn1.rfind(L"Network-", 0) == 0 && pn1.size() == 14 && pn1 ==
                  DeriveNetProfileName("seed-a", L"{11111111-2222-3333-4444-555555555555}"),
              "net profile name deterministic");
        check(pn1 != pn2, "net profile name seed separated");
        const Mac6 og{0xFE, 0xB2, 0x14, 0x35, 0xBF, 0x64};
        const Mac6 gm1 = DeriveGatewayMac("seed-a", og);
        const Mac6 gm2 = DeriveGatewayMac("seed-b", og);
        check(IsGlobalUnicastMac(gm1) && FormatMac(gm1) == L"00-1B-21-E3-16-7C" &&
                  gm1 == DeriveGatewayMac("seed-a", og) && gm1 != gm2 && gm1 != og &&
                  IsGlobalUnicastMac(gm2),
              "net gateway mac LAA fallback derived globally administered");
        const Mac6 ggOrig{0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC};
        const Mac6 gg = DeriveGatewayMac("seed-a", ggOrig);
        check(FormatMac(gg) == L"00-1B-21-0B-DC-16" && gg == DeriveMacFromOriginal("seed-a", ggOrig),
              "net gateway mac preserves OUI and matches adapter derivation");
        const std::wstring suffix = DeriveDnsSuffix("seed-a", L"home");
        check(suffix.rfind(L"home-", 0) == 0 && suffix.size() == 15 &&
                  suffix == DeriveDnsSuffix("seed-a", L"home") &&
                  suffix != DeriveDnsSuffix("seed-b", L"home"),
              "net dns suffix derived");
        check(IsDerivedDnsSuffix(suffix) && !IsDerivedDnsSuffix(L"home") &&
                  !IsDerivedDnsSuffix(L"home-zzzzzz.lan") &&
                  ScrubDnsSuffix("seed-a", suffix) == suffix &&
                  ScrubDnsSuffix("seed-a", L"home") == suffix,
              "net dns suffix scrub idempotent");
        const Bytes duid1 = DeriveDhcpv6Duid("seed-a", 14);
        const Bytes duid2 = DeriveDhcpv6Duid("seed-b", 14);
        Mac6 duidLl{};
        std::copy(duid1.end() - 6, duid1.end(), duidLl.begin());
        check(duid1.size() == 14 && duid1[0] == 0x00 && duid1[1] == 0x01 && duid1[2] == 0 &&
                  duid1[3] == 0x01 && IsGlobalUnicastMac(duidLl) &&
                  FormatMac(duidLl) == L"2C-F0-5D-D8-45-08" &&
                  duid1 == DeriveDhcpv6Duid("seed-a", 14) && duid1 != duid2 &&
                  DeriveDhcpv6Duid("seed-a", 4).size() == 10,
              "dhcpv6 duid link-layer globally administered unicast");
        // Static DNS search-list suffix scrub: every token derived, separators
        // preserved, idempotent, seed separated.
        const std::wstring dnsList = L"corp.example, lab.local;home";
        const std::wstring dnsListScrubbed = ScrubDnsSuffixList("seed-a", dnsList);
        const std::wstring dnsOne = DeriveDnsSuffix("seed-a", L"corp.example");
        check(dnsListScrubbed.rfind(dnsOne + L", ", 0) == 0 &&
                  dnsListScrubbed.find(L";home-") != std::wstring::npos &&
                  dnsListScrubbed == ScrubDnsSuffixList("seed-a", dnsListScrubbed) &&
                  ScrubDnsSuffixList("seed-a", dnsList) !=
                      ScrubDnsSuffixList("seed-b", dnsList) &&
                  ScrubDnsSuffixList("seed-a", L"") == L"",
              "net dns suffix list scrub idempotent");
        check(IsOneSettingsDeviceIdName(L"deviceid") &&
                  IsOneSettingsDeviceIdName(L"DeviceId") &&
                  !IsOneSettingsDeviceIdName(L"deviceid2"),
              "one settings deviceid name match");
        const Mac6 arpOrig{0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC};
        const Bytes arpData = EncodeArpOriginal(true, NlnsReachable, arpOrig);
        bool arpFound = false;
        NL_NEIGHBOR_STATE arpState = NlnsUnreachable;
        Mac6 arpDecoded{};
        check(arpData.size() == 7 &&
                  DecodeArpOriginal(arpData, arpFound, arpState, arpDecoded) && arpFound &&
                  arpState == NlnsReachable && arpDecoded == arpOrig,
              "arp journal original state roundtrip");
        check(EncodeArpOriginal(false, NlnsUnreachable, Mac6{}).empty() &&
                  !DecodeArpOriginal(Bytes{}, arpFound, arpState, arpDecoded) && !arpFound &&
                  !DecodeArpOriginal(Bytes{1, 2}, arpFound, arpState, arpDecoded),
              "arp journal original absent/legacy safe");
        check(GatewayFamilyFromText(L"192.168.1.1") == AF_INET &&
                  GatewayFamilyFromText(L"2001:db8::1") == AF_INET6,
              "arp family inference ipv4/ipv6");
        check(ValidateGatewayAddress(AF_INET, L"192.168.1.1") &&
                  ValidateGatewayAddress(AF_INET6, L"2001:db8::1") &&
                  !ValidateGatewayAddress(AF_INET, L"2001:db8::1") &&
                  !ValidateGatewayAddress(AF_INET6, L"not-an-ip"),
              "arp gateway validation family aware");
        {
            ApplyOptions arpDef;
            check(!arpDef.arpSpoof && !arpDef.skipArp,
                  "arp live spoof default off opt-in");
        }
        JournalFile arpJournal;
        JournalRec arpRec;
        arpRec.kind = RecKind::Arp;
        arpRec.a = L"7";
        arpRec.b = L"192.168.64.1";
        arpRec.c = FormatMac(arpOrig);
        arpRec.data = arpData;
        arpJournal.recs.push_back(arpRec);
        JournalRec ktRec;
        ktRec.kind = RecKind::KeyTree;
        ktRec.a = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles\\{TEST}";
        ktRec.b = L"old";
        ktRec.c = L"PRESENT";
        arpJournal.recs.push_back(ktRec);
        check(JournalHasRegRecord(arpJournal, L"A", L"B") == false,
              "journal reg record lookup ignores arp/keytree");
        check(JournalHasKeyTreePath(arpJournal, ktRec.a) &&
                  JournalHasKeyTreePath(arpJournal, L"software\\microsoft\\windows nt\\currentversion\\networklist\\profiles\\{test}") &&
                  !JournalHasKeyTreePath(arpJournal, L"SOFTWARE\\Missing"),
              "journal keytree path lookup");

        // GPU VBIOS version/date derivation (format preserving).
        const std::string gpuVer = DeriveGpuBiosVersion("seed-a", "Version 86.06.3C.00.1B");
        check(gpuVer != "Version 86.06.3C.00.1B" && gpuVer.size() == 22 &&
                  gpuVer.compare(0, 8, "Version ") == 0 &&
                  gpuVer == DeriveGpuBiosVersion("seed-a", "Version 86.06.3C.00.1B") &&
                  gpuVer != DeriveGpuBiosVersion("seed-b", "Version 86.06.3C.00.1B"),
              "gpu vbios version derived deterministic");
        check(gpuVer.substr(8) == DeriveGpuBiosVersion("seed-a", "86.06.3C.00.1B"),
              "gpu vbios version token cross-view");
        bool sepsKept = true;
        for (size_t i = 0; i < gpuVer.size(); ++i) {
            const bool alnum = IsAsciiAlnumCh("Version 86.06.3C.00.1B"[i]);
            if (alnum != IsAsciiAlnumCh(gpuVer[i])) sepsKept = false;
        }
        check(sepsKept, "gpu vbios version shape preserved");
        check(DeriveGpuBiosVersion("seed-a", "AMDGPU-WDDM") == "AMDGPU-WDDM",
              "gpu vbios version no-digit unchanged");
        const std::string gpuDate = DeriveGpuBiosDate("seed-a", "03/26/09");
        check(gpuDate.size() == 8 && gpuDate[2] == '/' && gpuDate[5] == '/' &&
                  gpuDate != "03/26/09" && gpuDate == DeriveGpuBiosDate("seed-a", "03/26/09"),
              "gpu vbios date shape deterministic");
        const unsigned int gm = static_cast<unsigned int>((gpuDate[0] - '0') * 10 + (gpuDate[1] - '0'));
        const unsigned int gd = static_cast<unsigned int>((gpuDate[3] - '0') * 10 + (gpuDate[4] - '0'));
        const unsigned int gy = static_cast<unsigned int>((gpuDate[6] - '0') * 10 + (gpuDate[7] - '0'));
        check(gm >= 1 && gm <= 12 && gd >= 1 && gd <= 28 && gy >= 12 && gy <= 24,
              "gpu vbios date plausible");
        const std::string gpuDate4 = DeriveGpuBiosDate("seed-a", "10/07/2021");
        check(gpuDate4.size() == 10 && gpuDate4[2] == '/' && gpuDate4[5] == '/' &&
                  gpuDate4 != "10/07/2021" && gpuDate4 != DeriveGpuBiosDate("seed-b", "10/07/2021"),
              "gpu vbios 4-digit date derived");
        // Apply-plan and boot-scrub VBIOS derivation share BuildDerivedVbiosData
        // so journaled originals replay to identical bytes/types.
        RegValue vbOrig;
        DWORD vbType = REG_NONE;
        Bytes vbData;
        vbOrig.exists = true;
        vbOrig.type = REG_SZ;
        vbOrig.data = RegStringBytes(L"Version 86.06.3C.00.1B");
        check(BuildDerivedVbiosData("seed-a", L"HardwareInformation.BiosString", vbOrig, vbType, vbData) &&
                  vbType == REG_SZ && WideToUtf8(RegStringFromBytes(vbData)) == gpuVer,
              "gpu vbios plan/scrub parity biosstring");
        vbOrig.type = REG_MULTI_SZ;
        vbOrig.data = MultiSzToBytes({L"86.06.3C.00.1B", L"secondary"});
        check(BuildDerivedVbiosData("seed-a", L"VideoBiosVersion", vbOrig, vbType, vbData) &&
                  vbType == REG_MULTI_SZ,
              "gpu vbios plan/scrub parity multisz");
        const std::vector<std::wstring> vbParsed = ParseMultiSzBytes(vbData);
        check(vbParsed.size() == 2 &&
                  WideToUtf8(vbParsed[0]) == DeriveGpuBiosVersion("seed-a", "86.06.3C.00.1B") &&
                  vbParsed[1] == L"secondary",
              "gpu vbios multisz derived cross-view");
        vbOrig.type = REG_SZ;
        vbOrig.data = RegStringBytes(L"03/26/09");
        check(BuildDerivedVbiosData("seed-a", L"VideoBiosDate", vbOrig, vbType, vbData) &&
                  WideToUtf8(RegStringFromBytes(vbData)) == gpuDate,
              "gpu vbios plan/scrub parity date");
        vbOrig.data = RegStringBytes(L"AMDGPU-WDDM");
        check(!BuildDerivedVbiosData("seed-a", L"HardwareInformation.BiosString", vbOrig, vbType, vbData),
              "gpu vbios no-digit unchanged preserved");
        const std::vector<std::wstring> multiItems = {L"Version 86.06.3C.00.1B", L"secondary"};
        check(ParseMultiSzBytes(MultiSzToBytes(multiItems)) == multiItems,
              "multisz bytes roundtrip");

        // CPU registry/WMI cosmetic cache derivation.
        const std::string cpuOrig = "11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz";
        const std::string cpuSuffix = " @ 2.80GHz";
        const std::string cpu1 = DerivedCpuName("seed-a", cpuOrig);
        const std::string cpu2 = DerivedCpuName("other-seed", cpuOrig);
        check(cpu1 != cpuOrig && cpu1 == DerivedCpuName("seed-a", cpuOrig), "cpu brand derived stable");
        check(cpu1 != cpu2, "cpu brand seed separated");
        check(cpu1.size() > cpuSuffix.size() &&
                  cpu1.compare(cpu1.size() - cpuSuffix.size(), cpuSuffix.size(), cpuSuffix) == 0,
              "cpu brand preserves clock suffix");
        check(ContainsFold(cpu1, "intel"), "cpu brand keeps vendor class");
        const std::string ryzen = DerivedCpuName("seed-a", "AMD Ryzen 7 5800H with Radeon Graphics");
        check(ContainsFold(ryzen, "ryzen") || ContainsFold(ryzen, "amd"), "cpu amd class kept");
        const std::string arm = DerivedCpuName("seed-a", "ARMv8 (64-bit) Processor");
        check(arm != "ARMv8 (64-bit) Processor", "cpu arm brand derived");
        const Bytes ucodeOrig{0x4d, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        const Bytes ucode1 = DerivedCpuUcode("seed-a", cpuOrig, L"Update Revision", ucodeOrig);
        const Bytes ucode2 = DerivedCpuUcode("seed-b", cpuOrig, L"Update Revision", ucodeOrig);
        check(ucode1.size() == ucodeOrig.size() && ucode1 != ucodeOrig && ucode1 != ucode2,
              "cpu ucode cache derived");
        check(ucode1[4] == 0 && ucode1[5] == 0 && ucode1[6] == 0 && ucode1[7] == 0,
              "cpu ucode cache keeps zero high bytes");
        {
            const CpuProfile* prof = SelectCpuProfile("test-seed", cpuOrig, std::string());
            check(prof != nullptr && std::string(prof->brand) == "Intel(R) Core(TM) i9-13900K",
                  "cpu profile catalog golden selection");
            check(DerivedCpuName("test-seed", cpuOrig) ==
                      "Intel(R) Core(TM) i9-13900K @ 2.80GHz",
                  "cpu profile brand suffix golden");
            check(DerivedCpuName("other-seed", cpuOrig) ==
                      "Intel(R) Core(TM) i5-12400 @ 2.80GHz",
                  "cpu profile seed separated");
            check(DerivedCpuVendor("test-seed", cpuOrig) == "GenuineIntel" &&
                      DerivedCpuManufacturer("test-seed", cpuOrig) == "Intel(R) Corporation",
                  "cpu profile vendor/manufacturer golden");
            check(DerivedCpuIdentifier("test-seed", cpuOrig) ==
                      "Intel64 Family 6 Model 183 Stepping 1",
                  "cpu profile identifier golden");
            check(DerivedCpuProcessorId("test-seed", cpuOrig) == "BFEBFBFF000B0671",
                  "cpu profile processor id golden");
            check(DerivedCpuFeatureSet("test-seed", cpuOrig) == 0xBFEBFBFFu &&
                      DerivedCpuClockMhz("test-seed", cpuOrig) == 3000,
                  "cpu profile feature/clock golden");
            const CpuProfile* amd = SelectCpuProfile(
                "test-seed", "AMD Ryzen 7 5800H with Radeon Graphics", std::string());
            check(amd != nullptr &&
                      std::string(amd->brand) == "AMD Ryzen 7 5800X 8-Core Processor" &&
                      std::string(amd->vendor) == "AuthenticAMD" &&
                      amd->signature == 0x00A20F10u && amd->cores == 8,
                  "cpu profile amd golden");
            const CpuProfile* virt = SelectCpuProfile(
                "test-seed", "QEMU Virtual CPU version 2.5+", std::string());
            check(virt != nullptr &&
                      std::string(virt->brand) == "Intel(R) Xeon(R) Gold 6248R CPU" &&
                      virt->signature == 0x00050657u,
                  "cpu profile virtual golden");
            const CpuProfile* armP = SelectCpuProfile(
                "test-seed", "ARMv8 (64-bit) Processor", std::string());
            check(armP != nullptr && armP->family == 0xFE && armP->family2Enum == 0x0101u,
                  "cpu profile arm golden");
            const CpuProfile* genP = SelectCpuProfile(
                "test-seed", "Generic x86_64 Processor", std::string());
            check(genP != nullptr &&
                      std::string(genP->brand) == "Intel(R) Core(TM) i5-10400 CPU",
                  "cpu profile generic golden");
        }

        RegTree tree;
        RegTreeValue v;
        v.name = L"";
        v.type = REG_SZ;
        v.data = RegStringBytes(L"default-value");
        tree.values.push_back(v);
        v.name = L"Binary";
        v.type = REG_BINARY;
        v.data = Bytes{0x00, 0xff, 0x10};
        tree.values.push_back(v);
        RegTree child;
        v.name = L"ProfileGuid";
        v.type = REG_SZ;
        v.data = RegStringBytes(L"{22222222-3333-4444-8555-666666666666}");
        child.values.push_back(v);
        tree.subkeys.emplace_back(L"Connection", child);
        const Bytes blob = SerializeRegTree(tree);
        const RegTree back = DeserializeRegTree(blob);
        check(back.values.size() == 2 && back.values[0].name.empty() && back.values[1].data == Bytes({0x00, 0xff, 0x10}) &&
                  back.subkeys.size() == 1 && back.subkeys[0].first == L"Connection" &&
                  back.subkeys[0].second.values.size() == 1 &&
                  back.subkeys[0].second.values[0].name == L"ProfileGuid",
              "regtree serialize roundtrip");
        Bytes truncated(blob.begin(), blob.end() - 1);
        expectThrow([&] { DeserializeRegTree(truncated); }, "regtree truncated");
    }

    // Disk PnP / Enum\SCSI value rewrite helpers (v4.5.2, per-disk revision 4.5.25).
    {
        const std::string rev1 = DerivedDiskRevision("seed-a", "JB0OA3T0");
        const std::string rev2 = DerivedDiskRevision("seed-b", "JB0OA3T0");
        const std::string rev3 = DerivedDiskRevision("seed-a", "CXB73H1Q");
        const std::string rev4 = DerivedDiskRevision("seed-a", "1.0", "Disk A", "SER-A");
        const std::string rev5 = DerivedDiskRevision("seed-a", "1.0", "Disk B", "SER-B");
        check(rev1.size() == 8 && rev1 == DerivedDiskRevision("seed-a", "JB0OA3T0") &&
                  rev1 == DerivedDiskRevision("seed-a", "JB0O") &&
                  rev1 != rev2 && rev1 != rev3 && rev4 != rev5,
              "disk revision per-disk canonical derived");
        check(DerivedDiskRevision("test-seed", "JB0OA3T0",
                                  "Samsung SSD 970 EVO Plus 500GB", "S3Z9N0X12345") == "VAAG05FH",
              "disk revision v2 golden");
        check(DerivedDiskRevision("seed-a", "10.0.12", "Disk A", "") !=
                  DerivedDiskRevision("seed-a", "10.0.12", "Disk B", ""),
              "disk revision placeholder model context");
        check(EncodeDiskHardwareToken("WDC WD10EZEX-08WN4A0") == "WDC_WD10EZEX-08WN4A0",
              "disk hardware token encode");
        check(DerivedDiskVendorId("Samsung SSD 970 EVO Plus 500GB") == "SAMSUNG" &&
                  DerivedDiskVendorId("WDC PC SN730 SDBQNTY-256G-1001") == "WDC" &&
                  DerivedDiskVendorId("SK hynix PC601 HFS512GD9TNG-L2A0A") == "SK_HYNIX",
              "disk vendor id derived from model");
        DiskPnpIdentity idn;
        idn.modelEnc = EncodeDiskHardwareToken("WDC PC SN730 SDBQNTY-256G-1001");
        idn.vendorEnc = DerivedDiskVendorId("WDC PC SN730 SDBQNTY-256G-1001");
        idn.vendorPad8 = FitDiskHardwareWidth(idn.vendorEnc, 8);
        idn.revision = "AB12";
        idn.oldVendorPad8 = "SAMSUNG_";
        idn.oldProductEnc = "MZVLB256HAHQ-000L7";
        idn.oldFriendlyEnc = "SAMSUNG_MZVLB256HAHQ-000L7";
        idn.oldRev = "CXB73H1Q";
        const std::string structured =
            RewriteDiskHardwareId("SCSI\\Disk&Ven_SAMSUNG&Prod_MZVLB256HAHQ-000L7&Rev_CXB73H1Q", idn);
        check(structured == "SCSI\\Disk&Ven_WDC&Prod_WDC_PC_SN730_SDBQNTY-256G-1001&Rev_AB12",
              "disk pnp structured id rewrite");
        const std::string concat =
            RewriteDiskHardwareId("SCSI\\DiskSAMSUNG_MZVLB256HAHQ-000L7", idn);
        check(concat == "SCSI\\DiskWDC_____WDC_PC_SN730_SDBQN" &&
                  concat.find("SAMSUNG") == std::string::npos &&
                  concat.find("MZVLB") == std::string::npos,
              "disk pnp concatenated id rewrite");
        check(RewriteDiskHardwareId("SCSI\\GenDisk", idn) == "SCSI\\GenDisk" &&
                  RewriteDiskHardwareId("GenDisk", idn) == "GenDisk",
              "disk pnp generic ids preserved");
        check(RewriteDiskIdentityText(
                  "@disk.inf,%disk_device%;SCSI\\Disk&Ven_SAMSUNG&Prod_MZVLB256HAHQ-000L7&Rev_CXB73H1Q",
                  idn) == "@disk.inf,%disk_device%;SCSI\\Disk&Ven_WDC&Prod_WDC_PC_SN730_SDBQNTY-256G-1001&Rev_AB12",
              "disk pnp DeviceDesc prefix preserved");
        const auto items = ParseMultiSzList(EncodeMultiSzList({L"SCSI\\GenDisk", L"x"}));
        check(items.size() == 2 && items[0] == L"SCSI\\GenDisk" && items[1] == L"x",
              "multi-sz list roundtrip");
    }

    // EAC-facing copies: WAT AdminObject Store MachineId, DeviceMap\Scsi
    // Identifier/SerialNumber, and shared derivation parity.
    {
        const std::string wat1 = DeriveFixedAsciiToken("seed-a", "wat-machine-id", "A1B2-C3D4-E5F6");
        const std::string wat2 = DeriveFixedAsciiToken("seed-a", "wat-machine-id", "A1B2-C3D4-E5F6");
        const std::string wat3 = DeriveFixedAsciiToken("seed-b", "wat-machine-id", "A1B2-C3D4-E5F6");
        check(wat1.size() == 14 && wat1 != "A1B2-C3D4-E5F6" && wat1 == wat2 && wat1 != wat3,
              "wat machine id derived format preserving");
        const std::string ds1 = DerivedDiskSerial("seed-a", "JR1000BNKPDMVE");
        const std::string ds2 = DerivedDiskSerial("seed-b", "JR1000BNKPDMVE");
        const std::string dsHex = DerivedDiskSerial("seed-a", "0025_38B9_81B0_39F8.");
        const std::string dsShort = DerivedDiskSerial("seed-a", "ABC123");
        check(ds1.size() == 14 && ds1 != "JR1000BNKPDMVE" && ds1.substr(0, 6) == "JR1000" &&
                  ds1 == DerivedDiskSerial("seed-a", "JR1000BNKPDMVE") && ds1 != ds2,
              "devicemap scsi disk serial derived prefix");
        check(dsHex.size() == 20 && dsHex.substr(0, 10) == "0025_38B9_" &&
                  dsHex != "0025_38B9_81B0_39F8." && dsShort != "ABC123" &&
                  dsShort.size() == 6,
              "devicemap scsi serial nvme/hex/short vectors");
        const std::string dmModel = DiskProductToken("seed-a", "WDC WD10EZEX-08WN4A0");
        check(!dmModel.empty() && dmModel != "WDC WD10EZEX-08WN4A0" &&
                  dmModel.size() == 20 &&
                  dmModel == DiskProductToken("seed-a", "WDC WD10EZEX-08WN4A0"),
              "devicemap scsi identifier shares disk model token");
    }

    // Storage controller derivation (mirror of OemCfgFilterDerivePattern).
    {
        const std::string p = DerivedStorageControllerValue("test-seed", "ADAPTER123");
        check(p == "ZBZEGHM968", "storage controller pattern golden");
        check(DerivedStorageControllerValue("test-seed", "ADAPTER123") == p &&
                  DerivedStorageControllerValue("other-seed", "ADAPTER123") != p,
              "storage controller pattern deterministic/seed separated");
        check(IsStorageControllerClassGuid(kScsiAdapterClassGuid) &&
                  IsStorageControllerClassGuid(kHdcClassGuid) &&
                  !IsStorageControllerClassGuid(kDiskClassGuid),
              "storage controller class guid match");
        check(IsStorageControllerIdentifierValue(L"SerialNumber") &&
                  IsStorageControllerIdentifierValue(L"fruid") &&
                  !IsStorageControllerIdentifierValue(L"HardwareID") &&
                  !IsStorageControllerIdentifierValue(L"FriendlyName"),
              "storage controller identifier value names");
    }

    // Curated GPU catalog, real-ID selection and consistency (v4.5.27).
    {
        const size_t catalogCount = sizeof(kGpuCatalog) / sizeof(kGpuCatalog[0]);
        check(catalogCount >= 12, "gpu catalog entries");
        auto hexFieldValid = [](const std::string& s, size_t n) {
            if (s.size() != n) return false;
            for (char c : s) {
                if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) return false;
            }
            return true;
        };
        bool catalogValid = true;
        bool hasNv = false, hasAmd = false, hasIntel = false;
        bool hasAmdIntegrated = false, hasIntelIntegrated = false, hasIntelDiscrete = false;
        for (const GpuCatalogEntry& e : kGpuCatalog) {
            const std::string ven(e.ven), dev(e.dev), subsys(e.subsys), rev(e.rev);
            if (!hexFieldValid(ven, 4) || !hexFieldValid(dev, 4) ||
                !hexFieldValid(subsys, 8) || !hexFieldValid(rev, 2) ||
                !PciIdFieldValid(ven, 2) || !PciIdFieldValid(dev, 2) ||
                !PciIdFieldValid(subsys, 4) || !e.vendor || !e.type || !e.model ||
                !*e.vendor || !*e.type || !*e.model) {
                catalogValid = false;
            }
            if (AsciiEqualsFold(e.vendor, "NVIDIA") && AsciiEqualsFold(e.type, "discrete")) hasNv = true;
            if (AsciiEqualsFold(e.vendor, "AMD")) {
                hasAmd = true;
                if (AsciiEqualsFold(e.type, "integrated")) hasAmdIntegrated = true;
            }
            if (AsciiEqualsFold(e.vendor, "Intel")) {
                hasIntel = true;
                if (AsciiEqualsFold(e.type, "integrated")) hasIntelIntegrated = true;
                if (AsciiEqualsFold(e.type, "discrete")) hasIntelDiscrete = true;
            }
        }
        check(catalogValid, "gpu catalog format valid");
        check(hasNv && hasAmd && hasIntel && hasAmdIntegrated && hasIntelIntegrated && hasIntelDiscrete,
              "gpu catalog vendor/type coverage");

        const std::wstring pciText = L"PCI\\VEN_10DE&DEV_1C20&SUBSYS_84DB103C&REV_A1";
        const GpuPciId orig = ParseGpuPciIdentity(pciText);
        check(orig.valid && orig.hasSubsys && orig.hasRev && orig.ven == "10DE" &&
                  orig.dev == "1C20" && orig.subsys == "84DB103C" && orig.rev == "A1",
              "gpu pci parse");
        const std::string origDesc = "NVIDIA GeForce GTX 1060";
        const std::string origMfg = "NVIDIA";
        const GpuDisplaySelection gpuSel1 = SelectGpuDisplay("seed-a", orig, origMfg, origDesc);
        const GpuDisplaySelection gpuSel2 = SelectGpuDisplay("seed-a", orig, origMfg, origDesc);
        const GpuDisplaySelection gpuSel3 = SelectGpuDisplay("seed-b", orig, origMfg, origDesc);
        check(gpuSel1.valid && gpuSel1.entry != nullptr && gpuSel1.derived.valid,
              "gpu catalog selection known");
        check(GpuPciIdentityInCatalog(gpuSel1.derived), "gpu catalog identity member");
        check(gpuSel1.derived.ven == orig.ven, "gpu catalog preserves known vendor ven");
        check(GpuPciIdentityDiffersEffective(orig, gpuSel1.derived) &&
                  gpuSel1.derived.dev != orig.dev && gpuSel1.derived.subsys != orig.subsys,
              "gpu catalog identity differs from original");
        check(PciIdFieldValid(gpuSel1.derived.ven, 2) && PciIdFieldValid(gpuSel1.derived.dev, 2) &&
                  PciIdFieldValid(gpuSel1.derived.subsys, 4) &&
                  hexFieldValid(gpuSel1.derived.ven, 4) && hexFieldValid(gpuSel1.derived.dev, 4) &&
                  hexFieldValid(gpuSel1.derived.subsys, 8) && hexFieldValid(gpuSel1.derived.rev, 2),
              "gpu catalog derived format valid");
        check(gpuSel1.derived.ven == gpuSel2.derived.ven && gpuSel1.derived.dev == gpuSel2.derived.dev &&
                  gpuSel1.derived.subsys == gpuSel2.derived.subsys && gpuSel1.derived.rev == gpuSel2.derived.rev &&
                  gpuSel1.model == gpuSel2.model && gpuSel1.vendor == gpuSel2.vendor,
              "gpu catalog deterministic same seed");
        check(gpuSel1.derived.dev != gpuSel3.derived.dev && gpuSel1.model != gpuSel3.model,
              "gpu catalog seed separated");
        check(gpuSel1.model == gpuSel1.entry->model && gpuSel1.vendor == gpuSel1.entry->vendor &&
                  gpuSel1.model != origDesc && !gpuSel1.model.empty(),
              "gpu catalog display matches identity and differs original");
        check(gpuSel1.vendor == "NVIDIA", "gpu catalog vendor consistent");
        const std::string lowerModel = gpuSel1.model;
        check(AsciiEqualsFold(lowerModel, gpuSel1.entry->model), "gpu catalog model exact");
        // Two-argument compatibility API still returns a catalog identity.
        const GpuPciId gd1 = DeriveGpuPciIdentity("seed-a", orig);
        const GpuPciId gd2 = DeriveGpuPciIdentity("seed-a", orig);
        const GpuPciId gd3 = DeriveGpuPciIdentity("seed-b", orig);
        check(gd1.valid && GpuPciIdentityInCatalog(gd1) && gd1.ven == orig.ven &&
                  GpuPciIdentityDiffersEffective(orig, gd1),
              "gpu pci derive catalog");
        check(gd1.ven == gd2.ven && gd1.dev == gd2.dev && gd1.subsys == gd2.subsys &&
                  gd1.rev == gd2.rev,
              "gpu pci deterministic");
        check(gd1.dev != gd3.dev && gd1.subsys != gd3.subsys,
              "gpu pci seed separated");
        // Unknown vendor + placeholder description: deterministic catalog fallback.
        const GpuPciId virt = ParseGpuPciIdentity(L"PCI\\VEN_1AF4&DEV_1050&SUBSYS_11001AF4&REV_01");
        const GpuDisplaySelection sp = SelectGpuDisplay("seed-a", virt, "Microsoft", "Microsoft Basic Display Adapter");
        const GpuDisplaySelection sp2 = SelectGpuDisplay("seed-a", virt, "Microsoft", "Microsoft Basic Display Adapter");
        check(virt.valid && sp.valid && sp.entry != nullptr &&
                  GpuPciIdentityInCatalog(sp.derived) &&
                  GpuPciIdentityDiffersEffective(virt, sp.derived) &&
                  sp.derived.ven == sp2.derived.ven && sp.derived.dev == sp2.derived.dev &&
                  sp.model == sp2.model && !sp.model.empty() &&
                  WideToUtf8(RegStringFromBytes(RegStringBytes(Utf8ToWide(sp.model)))) == sp.model,
              "gpu catalog placeholder unknown safe");
        check(PciIdFieldValid(sp.derived.ven, 2) && PciIdFieldValid(sp.derived.dev, 2) &&
                  PciIdFieldValid(sp.derived.subsys, 4),
              "gpu catalog placeholder format valid");
        const GpuDisplaySelection unk = SelectGpuDisplay("seed-a", virt, "", "");
        check(unk.valid && unk.entry != nullptr && GpuPciIdentityInCatalog(unk.derived),
              "gpu catalog unknown empty desc fallback");
        GpuPciId badId;
        const GpuDisplaySelection badSel = SelectGpuDisplay("seed-a", badId, "", "");
        check(!badSel.valid && !DeriveGpuPciIdentity("seed-a", badId).valid,
              "gpu catalog malformed empty no-op");
        check(!ParseGpuPciIdentity(L"PCI\\CC_030000").valid, "gpu pci parse rejects no-ven");

        // Surface consistency: Enum HWID/CompatibleIDs/class MatchingDeviceId
        // all rewrite to the same catalog VEN/DEV/SUBSYS/REV.
        const std::wstring expected = L"PCI\\VEN_" + AsciiToWide(gpuSel1.derived.ven) + L"&DEV_" +
                                      AsciiToWide(gpuSel1.derived.dev) + L"&SUBSYS_" +
                                      AsciiToWide(gpuSel1.derived.subsys) + L"&REV_" +
                                      AsciiToWide(gpuSel1.derived.rev);
        check(RewritePciIdentityText(pciText, orig, gpuSel1.derived) == expected,
              "gpu pci token rewrite");
        check(RewritePciIdentityText(L"PCI\\VEN_10DE&DEV_1C20", orig, gpuSel1.derived) ==
                  L"PCI\\VEN_" + AsciiToWide(gpuSel1.derived.ven) + L"&DEV_" +
                      AsciiToWide(gpuSel1.derived.dev),
              "gpu pci class id matches enum identity");
        check(RewritePciIdentityText(L"PCI\\CC_030000", orig, gpuSel1.derived) == L"PCI\\CC_030000",
              "gpu pci class-only id unchanged");
        check(RewritePciIdentityText(L"pci\\ven_10de&dev_1c20", orig, gpuSel1.derived) ==
                  L"pci\\ven_" + StyleHexWide(gpuSel1.derived.ven, true) + L"&dev_" +
                      StyleHexWide(gpuSel1.derived.dev, true),
              "gpu pci lower-case preserve");
        RegValue origHw;
        origHw.exists = true;
        origHw.type = REG_MULTI_SZ;
        origHw.data = RegMultiStringBytes(std::vector<std::wstring>{pciText, L"PCI\\CC_030000"});
        Bytes wantHw;
        check(BuildDerivedPciMulti(origHw, gpuSel1, wantHw) && wantHw != origHw.data,
              "gpu pci multi derived");
        const std::vector<std::wstring> derivedHw = RegMultiStringFromBytes(wantHw);
        check(derivedHw.size() == 2 && derivedHw[0] == expected && derivedHw[1] == L"PCI\\CC_030000",
              "gpu pci multi consistent class-only kept");
        // Journal/restore parity: plan record keeps exact original bytes.
        Plan gpuPlan;
        RegChange hwChange;
        hwChange.subkey = L"SYSTEM\\CurrentControlSet\\Enum\\PCI\\VEN_10DE&DEV_1C20";
        hwChange.name = L"HardwareID";
        hwChange.old = origHw;
        hwChange.type = REG_MULTI_SZ;
        hwChange.newData = wantHw;
        gpuPlan.regs.push_back(hwChange);
        const std::vector<JournalRec> gpuRecs = PlanToRecords(gpuPlan);
        check(gpuRecs.size() == 1 && gpuRecs[0].kind == RecKind::Reg &&
                  gpuRecs[0].a == hwChange.subkey && gpuRecs[0].b == L"HardwareID" &&
                  gpuRecs[0].c == L"7" && gpuRecs[0].data == origHw.data &&
                  hwChange.newData != hwChange.old.data,
              "gpu pci journal restore parity");
        RegValue binStr;
        binStr.exists = true;
        binStr.type = REG_BINARY;
        binStr.data = WStringToBytes(L"orig");
        binStr.data.push_back(0);
        binStr.data.push_back(0);
        DWORD encType = REG_NONE;
        Bytes encData;
        check(EncodeStringLikeBytes(binStr, Utf8ToWide(gpuSel1.model), encType, encData) &&
                  encType == REG_BINARY && RegStringFromBytes(encData) == Utf8ToWide(gpuSel1.model),
              "gpu string-like binary utf16 preserved");
        const std::vector<std::wstring> msItems = {L"PCI\\VEN_10DE&DEV_1C20", L"PCI\\CC_030000"};
        check(RegMultiStringFromBytes(RegMultiStringBytes(msItems)) == msItems,
              "reg multi-sz roundtrip");
        check(RegMultiStringFromBytes(RegMultiStringBytes(std::vector<std::wstring>{})) ==
                  std::vector<std::wstring>{},
              "reg multi-sz empty");
    }

    // GPU UUID cache layer: NVIDIA-style GPU-<uuid>, display GUIDs and vendor
    // cached device identifiers are derived deterministically from the seed.
    {
        const std::string gpuUuidOrig = "GPU-4f91f58f-f3ea-d414-d4ce-faf587c5c4d4";
        const std::string gpuUuid1 = DeriveGpuIdentifierText("seed-a", L"GpuUuid", gpuUuidOrig);
        const std::string gpuUuidOtherName =
            DeriveGpuIdentifierText("seed-a", L"VendorCachedUnknownName", gpuUuidOrig);
        const std::string gpuUuidSeedB = DeriveGpuIdentifierText("seed-b", L"GpuUuid", gpuUuidOrig);
        const std::string gpuUuidOtherOrig = DeriveGpuIdentifierText(
            "seed-a", L"GpuUuid", "GPU-12345678-1234-4234-8234-123456789abc");
        check(gpuUuid1 == "GPU-1269e37d-4e29-5320-859b-88e39ac45b43",
              "gpu uuid canonical vector");
        check(IsCanonicalUuidText("4f91f58f-f3ea-d414-d4ce-faf587c5c4d4") &&
                  !IsCanonicalUuidText("4f91f58f-f3ea-d414-d4ce-faf587c5c4d") &&
                  !IsCanonicalUuidText("zz91f58f-f3ea-d414-d4ce-faf587c5c4d4") &&
                  !IsCanonicalUuidText("4f91f58ff3ead414d4cefaf587c5c4d4"),
              "gpu uuid canonical shape validation");
        check(gpuUuid1.rfind("GPU-", 0) == 0 && gpuUuid1.size() == 40 &&
                  gpuUuid1[4 + 14] == '5' &&
                  (gpuUuid1[4 + 19] == '8' || gpuUuid1[4 + 19] == '9' ||
                   gpuUuid1[4 + 19] == 'a' || gpuUuid1[4 + 19] == 'b') &&
                  gpuUuid1.find_first_of("ABCDEF") == std::string::npos,
              "gpu uuid canonical derived format");
        {
            const uint64_t pdi = DeriveNvidiaPdi("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4");
            check(pdi == 0xbd347a60da186563ULL &&
                      DeriveNvidiaGpuUuidCanonical("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4",
                                                   0x0136u, false) ==
                          "1269e37d-4e29-5320-859b-88e39ac45b43" &&
                      DeriveNvidiaGpuUuidCanonical("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4",
                                                   0x0137u, false) !=
                          DeriveNvidiaGpuUuidCanonical("seed-a", "4f91f58f-f3ea-d414-d4ce-faf587c5c4d4",
                                                       0x0136u, false),
                  "gpu uuid nvidia v5 pdi chip consistent");
        }
        check(gpuUuid1 == DeriveGpuIdentifierText("seed-a", L"GpuUuid", gpuUuidOrig),
              "gpu uuid deterministic");
        check(gpuUuid1 != gpuUuidSeedB, "gpu uuid seed separated");
        check(gpuUuid1 == gpuUuidOtherName,
              "gpu uuid token rewrite independent of value name");
        check(gpuUuid1 != gpuUuidOtherOrig && gpuUuidOtherOrig != gpuUuidOrig,
              "gpu uuid distinct originals distinct");
        const std::string gpuGuidOrig = "{9A516B97-E7C1-451B-9165-C5035994A3F5}";
        const std::string gpuGuid =
            DeriveGpuIdentifierText("seed-a", L"UserModeDriverGUID", gpuGuidOrig);
        check(gpuGuid == "{0F7CC4B5-4820-44AA-B7D9-90C4A9289A92}",
              "gpu uuid display guid vector");
        check(gpuGuid.size() == 38 && gpuGuid.front() == '{' && gpuGuid.back() == '}' &&
                  gpuGuid.find_first_of("abcdef") == std::string::npos,
              "gpu uuid display guid braces/case preserved");
        const std::string nvClientOrig = "3568-3549-29636-2603926327";
        const std::string nvClient =
            DeriveGpuIdentifierText("seed-a", L"ClientUUID", nvClientOrig);
        check(nvClient != nvClientOrig && nvClient.size() == nvClientOrig.size() &&
                  nvClient == DeriveGpuIdentifierText("seed-a", L"PersistenceIdentifier", nvClientOrig),
              "gpu uuid vendor numeric id format preserved");
        check(DeriveGpuIdentifierText("seed-a", L"DriverDesc", "NVIDIA GeForce GTX 1060") ==
                  "NVIDIA GeForce GTX 1060",
              "gpu uuid unrelated value unchanged");
        check(DeriveGpuIdentifierText("seed-a", L"GpuUuid", "N/A") == "N/A" &&
                  DeriveGpuIdentifierText("seed-a", L"GpuUuid", "AMDGPU-WDDM") == "AMDGPU-WDDM" &&
                  DeriveGpuIdentifierText("seed-a", L"GpuUuid", "") == "" &&
                  DeriveGpuIdentifierText("seed-a", L"GpuUuid", "GPU-not-a-uuid") == "GPU-not-a-uuid",
              "gpu uuid placeholder/empty/malformed no-op");
        check(IsGpuUuidValueName(L"GpuUuid") && IsGpuUuidValueName(L"GPU UUID") &&
                  IsGpuUuidValueName(L"UserModeDriverGUID") && IsGpuUuidValueName(L"ClientUUID") &&
                  IsGpuUuidValueName(L"PersistenceIdentifier") &&
                  IsGpuUuidValueName(L"ChipsetMatchID") && !IsGpuUuidValueName(L"ContainerID") &&
                  !IsGpuUuidValueName(L"DriverDesc") && !IsGpuUuidValueName(L"ParentIdPrefix") &&
                  IsGpuUuidProtectedValueName(L"ContainerID") &&
                  IsGpuUuidProtectedValueName(L"NetCfgInstanceId"),
              "gpu uuid value name and protected binding policy");
        check(IsGpuUuidScrubKey(L"SYSTEM\\CurrentControlSet\\Control\\Class\\" +
                                kDisplayClassGuid + L"\\0000") &&
                  IsGpuUuidScrubKey(L"SYSTEM\\CurrentControlSet\\Control\\Video\\{GUID}\\0000") &&
                  IsGpuUuidScrubKey(L"SOFTWARE\\NVIDIA Corporation\\Global") &&
                  IsGpuUuidScrubKey(L"SOFTWARE\\NVIDIA Corporation\\Global\\CoProcManager") &&
                  !IsGpuUuidScrubKey(L"SYSTEM\\CurrentControlSet\\Control\\Class\\"
                                     L"{4d36e972-e325-11ce-bfc1-08002be10318}\\0000") &&
                  !IsGpuUuidScrubKey(L"SOFTWARE\\Microsoft\\Cryptography"),
              "gpu uuid scrub key scope");
        RegValue guOrig;
        guOrig.exists = true;
        guOrig.type = REG_SZ;
        guOrig.data = RegStringBytes(Utf8ToWide(gpuUuidOrig));
        DWORD guType = REG_NONE;
        Bytes guData;
        check(BuildDerivedGpuUuidData("seed-a", L"GpuUuid", guOrig, GpuUuidContext(), guType, guData) &&
                  guType == REG_SZ && WideToUtf8(RegStringFromBytes(guData)) == gpuUuid1,
              "gpu uuid plan/scrub parity sz");
        guOrig.type = REG_MULTI_SZ;
        guOrig.data = RegMultiStringBytes({Utf8ToWide(gpuUuidOrig), L"secondary"});
        check(BuildDerivedGpuUuidData("seed-a", L"GpuUuid", guOrig, GpuUuidContext(), guType, guData) &&
                  guType == REG_MULTI_SZ &&
                  RegMultiStringFromBytes(guData).size() == 2 &&
                  WideToUtf8(RegMultiStringFromBytes(guData)[0]) == gpuUuid1 &&
                  RegMultiStringFromBytes(guData)[1] == L"secondary",
              "gpu uuid plan/scrub parity multisz");
        guOrig.type = REG_BINARY;
        guOrig.data = WStringToBytes(Utf8ToWide(gpuUuidOrig));
        guOrig.data.push_back(0);
        guOrig.data.push_back(0);
        check(BuildDerivedGpuUuidData("seed-a", L"GpuUuid", guOrig, GpuUuidContext(), guType, guData) &&
                  guType == REG_BINARY && WideToUtf8(RegStringFromBytes(guData)) == gpuUuid1 &&
                  guData.size() == guOrig.data.size(),
              "gpu uuid plan/scrub parity binary utf16");
        {
            GpuUuidContext amdCtx;
            amdCtx.isAmd = true;
            check(DeriveGpuIdentifierText("seed-a", L"unique_id", "a1b2c3d4e5f60718", amdCtx) ==
                      "d4c0c8c3b3f01958" &&
                      DeriveGpuIdentifierText("seed-a", L"unique_id", "a1b2c3d4e5f60718", amdCtx) ==
                          DeriveGpuIdentifierText("seed-a", L"unique_id", "a1b2c3d4e5f60718", amdCtx) &&
                      DeriveGpuIdentifierText("seed-b", L"unique_id", "a1b2c3d4e5f60718", amdCtx) !=
                          "d4c0c8c3b3f01958" &&
                      DeriveGpuIdentifierText("seed-a", L"unique_id", "N/A", amdCtx) == "N/A" &&
                      IsGpuAmdUniqueIdValueName(L"unique_id"),
                  "gpu amd unique_id golden shape");
            check(IsGpuBoardSerialPlaceholder("N/A") && IsGpuBoardSerialPlaceholder("not available") &&
                      IsGpuBoardSerialPlaceholder("0") && !IsGpuBoardSerialPlaceholder("N1234567890"),
                  "gpu board serial placeholder policy");
            RegValue ph;
            ph.exists = true;
            ph.type = REG_SZ;
            ph.data = RegStringBytes(L"N/A");
            DWORD pht = REG_NONE;
            Bytes phd;
            check(!BuildDerivedGpuMetadataData("seed-a", L"BoardSerialNumber", ph, pht, phd),
                  "gpu board serial placeholder skipped");
        }
        Plan guPlan;
        RegChange guChange;
        guChange.subkey = L"SYSTEM\\CurrentControlSet\\Control\\Class\\" +
                          std::wstring(kDisplayClassGuid) + L"\\0000";
        guChange.name = L"GpuUuid";
        guChange.old.exists = true;
        guChange.old.type = REG_SZ;
        guChange.old.data = RegStringBytes(Utf8ToWide(gpuUuidOrig));
        guChange.type = REG_SZ;
        guChange.newData = RegStringBytes(Utf8ToWide(gpuUuid1));
        guPlan.regs.push_back(guChange);
        const std::vector<JournalRec> guRecs = PlanToRecords(guPlan);
        check(guRecs.size() == 1 && guRecs[0].kind == RecKind::Reg &&
                  guRecs[0].a == guChange.subkey && guRecs[0].b == L"GpuUuid" &&
                  guRecs[0].c == L"1" && guRecs[0].data == guChange.old.data &&
                  guChange.newData != guChange.old.data,
              "gpu uuid journal restore parity");
    }

    // Live GPU metadata + map layer (v5.1): board serial, driver version/date,
    // map pair collection and journal/restore parity.
    {
        check(DeriveGpuBoardSerial("seed-a", "N1234567890") == "V9878606555" &&
                  DeriveGpuBoardSerial("seed-a", "N1234567890") ==
                      DeriveGpuBoardSerial("seed-a", "N1234567890") &&
                  DeriveGpuBoardSerial("seed-b", "N1234567890") != "V9878606555" &&
                  DeriveGpuBoardSerial("seed-a", "") == "",
              "gpu board serial golden deterministic");
        check(DeriveGpuBoardSerial("seed-a", "ABC-12345") == "ABC-14152" &&
                  DeriveGpuBoardSerial("seed-a", "ABC-12345").size() == 9 &&
                  DeriveGpuBoardSerial("seed-a", "ABC-12345")[3] == '-',
              "gpu board serial format preserved");
        check(DeriveGpuDriverVersion("seed-a", "32.0.15.8180") == "21.9.28.1747" &&
                  DeriveGpuDriverVersion("seed-a", "32.0.15.8180") ==
                      DeriveGpuDriverVersion("seed-a", "32.0.15.8180") &&
                  DeriveGpuDriverVersion("seed-b", "32.0.15.8180") == "30.5.83.7547" &&
                  DeriveGpuDriverVersion("seed-a", "31.0.15.3699") == "37.3.72.1465" &&
                  DeriveGpuDriverVersion("seed-a", "32.0.15.8180").size() == 12,
              "gpu driver version golden deterministic");
        check(DeriveGpuDriverDate("seed-a", "6-21-2024") == "3-05-2019" &&
                  DeriveGpuDriverDate("seed-a", "06/21/2024") == "05/11/2020" &&
                  DeriveGpuDriverDate("seed-a", "2024-06-21") == "2019-01-23" &&
                  DeriveGpuDriverDate("seed-b", "6-21-2024") == "2-19-2021" &&
                  DeriveGpuDriverDate("seed-a", "6-21-2024") != "6-21-2024",
              "gpu driver date golden deterministic");
        {
            int gy = 0, gm = 0, gd = 0;
            uint64_t gft1 = 0, gft2 = 0, gftBad = 0;
            check(ParseGpuDateParts("3-05-2019", gy, gm, gd) && gy == 2019 && gm == 3 && gd == 5 &&
                      ParseGpuDateParts("05/11/2020", gy, gm, gd) && gy == 2020 && gm == 5 && gd == 11 &&
                      ParseGpuDateParts("2019-01-23", gy, gm, gd) && gy == 2019 && gm == 1 && gd == 23 &&
                      !ParseGpuDateParts("not-a-date", gy, gm, gd) &&
                      GpuDateTextToUtcMidnightFileTime("3-05-2019", gft1) && gft1 != 0 &&
                      GpuDateTextToUtcMidnightFileTime("3-05-2019", gft2) && gft1 == gft2 &&
                      !GpuDateTextToUtcMidnightFileTime("2019-99-99", gftBad),
                  "gpu date filetime parser deterministic");
        }
        check(IsGpuBoardSerialValueName(L"BoardSerialNumber") &&
                  IsGpuBoardSerialValueName(L"HardwareInformation.BoardSerialNumber") &&
                  IsGpuBoardSerialValueName(L"SerialNumber") &&
                  IsGpuDriverVersionValueName(kGpuDriverVersionValueName) &&
                  IsGpuDriverVersionValueName(kGpuDriverDateValueName) &&
                  IsGpuDriverVersionValueName(L"DriverDateData") &&
                  !IsGpuMetadataValueName(L"ContainerID") &&
                  !IsGpuMetadataValueName(L"VideoBiosVersion") &&
                  !IsGpuMetadataValueName(L"ClassGUID"),
              "gpu metadata value names policy");
        RegValue mv;
        mv.exists = true;
        mv.type = REG_SZ;
        mv.data = RegStringBytes(L"N1234567890");
        DWORD mt = REG_NONE;
        Bytes md;
        check(BuildDerivedGpuMetadataData("seed-a", L"BoardSerialNumber", mv, mt, md) &&
                  mt == REG_SZ && WideToUtf8(RegStringFromBytes(md)) == "V9878606555",
              "gpu metadata serial plan/scrub parity");
        mv.data = RegStringBytes(L"32.0.15.8180");
        check(BuildDerivedGpuMetadataData("seed-a", kGpuDriverVersionValueName, mv, mt, md) &&
                  WideToUtf8(RegStringFromBytes(md)) == "21.9.28.1747",
              "gpu metadata driver version plan parity");
        mv.data = RegStringBytes(L"6-21-2024");
        check(BuildDerivedGpuMetadataData("seed-a", kGpuDriverDateValueName, mv, mt, md) &&
                  WideToUtf8(RegStringFromBytes(md)) == "3-05-2019",
              "gpu metadata driver date plan parity");
        mv.type = REG_BINARY;
        mv.data = WStringToBytes(L"N1234567890");
        check(BuildDerivedGpuMetadataData("seed-a", L"SerialNumber", mv, mt, md) &&
                  mt == REG_BINARY && RegStringFromBytes(md) == L"V9878606555",
              "gpu metadata binary utf16 preserved");
        Plan mapPlan;
        RegChange mc;
        mc.subkey = L"SYSTEM\\CurrentControlSet\\Control\\Class\\" +
                    std::wstring(kDisplayClassGuid) + L"\\0000";
        mc.name = L"UserModeDriverGUID";
        mc.old.exists = true;
        mc.old.type = REG_SZ;
        mc.old.data = RegStringBytes(L"{9A516B97-E7C1-451B-9165-C5035994A3F5}");
        mc.type = REG_SZ;
        mc.newData = RegStringBytes(L"{0F7CC4B5-4820-44AA-B7D9-90C4A9289A92}");
        mapPlan.regs.push_back(mc);
        RegChange pci;
        pci.subkey = L"SYSTEM\\CurrentControlSet\\Enum\\PCI\\VEN_10DE&DEV_1C03&SUBSYS_000010DE&REV_A1\\0000";
        pci.name = L"HardwareID";
        pci.old.exists = true;
        pci.old.type = REG_MULTI_SZ;
        pci.old.data = RegMultiStringBytes({L"PCI\\VEN_10DE&DEV_1C03&SUBSYS_000010DE&REV_A1"});
        pci.type = REG_MULTI_SZ;
        pci.newData = RegMultiStringBytes({L"PCI\\VEN_10DE&DEV_1F08&SUBSYS_1F0810DE&REV_A1"});
        mapPlan.regs.push_back(pci);
        CollectGpuLiveMapPairs(mapPlan);
        bool hasText = false, hasUuid = false, hasPci = false;
        for (const GpuLiveMapPair& gp : mapPlan.gpuLivePairs) {
            if (gp.kind == 1u && gp.orig.find("GPU-") == std::string::npos) hasText = true;
            if (gp.kind == 2u && gp.orig.size() == 16 && gp.derived.size() == 16) hasUuid = true;
            if (gp.kind == 3u && gp.orig.find("VEN_") != std::string::npos) hasPci = true;
        }
        check(!mapPlan.gpuLivePairs.empty() && hasUuid && hasPci,
              "gpu live map collects uuid binary and pci pairs");
        (void)hasText;
        const std::vector<JournalRec> mapRecs = PlanToRecords(mapPlan);
        check(mapRecs.size() == 2 && mapRecs[0].kind == RecKind::Reg &&
                  mapRecs[0].a == mc.subkey && mapRecs[0].data == mc.old.data &&
                  mapRecs[1].b == L"HardwareID" && mapRecs[1].data == pci.old.data,
              "gpu live map journal restore parity");
        check(GpuLiveMapKeyRelevant(L"SYSTEM\\CurrentControlSet\\Enum\\PCI\\VEN_10DE&DEV_1C03\\0000") &&
                  GpuLiveMapKeyRelevant(L"SYSTEM\\CurrentControlSet\\Control\\Video\\{GUID}\\0000") &&
                  IsGpuLiveMaskedValueName(L"UserModeDriverGUID") &&
                  IsGpuLiveMaskedValueName(kGpuDriverVersionValueName) &&
                  IsGpuLiveMaskedValueName(L"BoardSerialNumber") &&
                  !IsGpuLiveMaskedValueName(L"FriendlyNameTestOnly"),
              "gpu live map key scope and log masking");
    }

    // Activation/licensing registry caches (v4.5.28): CRC32, format-preserving
    // tokens/GUIDs, DPID v2/v3/v4 transforms, SPP values and ClientHWID.
    {
        check(Crc32Ieee(reinterpret_cast<const uint8_t*>("123456789"), 9) == 0x340BC6D9u,
              "activation crc32 vector");
        auto readUtf16Ascii = [](const Bytes& b, size_t off, size_t maxChars) {
            std::string s;
            for (size_t i = 0; i < maxChars && off + i * 2 + 1 < b.size(); ++i) {
                const uint16_t ch = static_cast<uint16_t>(b[off + i * 2]) |
                                    (static_cast<uint16_t>(b[off + i * 2 + 1]) << 8);
                if (ch == 0) break;
                s.push_back(static_cast<char>(ch));
            }
            return s;
        };
        auto putUtf16 = [](Bytes& b, size_t off, size_t width, const std::string& s) {
            std::fill(b.begin() + static_cast<std::ptrdiff_t>(off),
                      b.begin() + static_cast<std::ptrdiff_t>(off + width), static_cast<uint8_t>(0));
            for (size_t i = 0; i < s.size() && i * 2 + 1 < width; ++i) {
                b[off + i * 2] = static_cast<uint8_t>(s[i]);
                b[off + i * 2 + 1] = static_cast<uint8_t>(0);
            }
        };
        auto putAsciiField = [](Bytes& b, size_t off, size_t width, const char* s) {
            std::fill(b.begin() + static_cast<std::ptrdiff_t>(off),
                      b.begin() + static_cast<std::ptrdiff_t>(off + width), static_cast<uint8_t>(0));
            const size_t n = std::min<size_t>(width, std::strlen(s));
            std::memcpy(b.data() + off, s, n);
        };

        const std::string tok1 =
            DeriveFixedAsciiToken("test-seed", kActivationHardwareIdDomain, "AB12CD34");
        check(tok1 == "AA83BB31" && tok1.size() == 8, "activation fixed token golden");
        check(DeriveFixedAsciiToken("test-seed", kActivationHardwareIdDomain, "AB12CD34") == tok1 &&
                  DeriveFixedAsciiToken("other-seed", kActivationHardwareIdDomain, "AB12CD34") ==
                      "BE00BB17",
              "activation fixed token deterministic seed separated");
        check(DeriveFixedAsciiToken("test-seed", kActivationHardwareIdDomain, "12345678") ==
                  "31787129",
              "activation fixed token digits");
        check(DeriveFixedAsciiToken("test-seed", kActivationHardwareIdDomain, "a1b2c3d4e5f6") ==
                  "d1c0d5e4e0e4",
              "activation fixed token hex lower");

        std::string guidOut, guidLower, guidOther, badGuid;
        check(DeriveActivationGuidText("test-seed", kActivationGuidDomain,
                                       "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}", guidOut) &&
                  guidOut == "{4E6FA111-69DA-4264-8538-8BBD5B9F688F}",
              "activation guid braces upper golden");
        check(DeriveActivationGuidText("test-seed", kActivationGuidDomain,
                                       "df96023b-dcd9-4be2-afa0-c6c871159ebe", guidLower) &&
                  guidLower == "4e6fa111-69da-4264-8538-8bbd5b9f688f",
              "activation guid lower plain golden");
        check(DeriveActivationGuidText("other-seed", kActivationGuidDomain,
                                       "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}", guidOther) &&
                  guidOther == "{D7648B40-B31C-451B-B646-989AB23E6E7C}",
              "activation guid seed separated");
        check(!DeriveActivationGuidText("test-seed", kActivationGuidDomain, "not-a-guid", badGuid),
              "activation guid malformed skipped");
        check(DeriveActivationU32("test-seed", "dpid3-bios-checksum-static", 0x11223344u) ==
                      0x8e8babf8u &&
                  DeriveActivationU32("test-seed", "dpid3-bios-checksum-static", 0u) == 0u &&
                  DeriveActivationU32("other-seed", "dpid3-bios-checksum-static", 0x11223344u) !=
                      0x8e8babf8u,
              "activation u32 golden zero and seed separated");

        Bytes blob3(164, 0);
        WriteLe32At(blob3, 0, 164);
        blob3[4] = static_cast<uint8_t>(3);
        putAsciiField(blob3, 8, 24, "00330-12345-67890-AA111");
        putAsciiField(blob3, 36, 16, "Professional");
        for (size_t i = 0; i < 15; ++i) blob3[52 + i] = static_cast<uint8_t>(i);
        blob3[67] = static_cast<uint8_t>(0);
        WriteLe32At(blob3, 72, 0x55667788u);
        WriteLe32At(blob3, 76, 0x12345678u);
        WriteLe32At(blob3, 80, 3u);
        putAsciiField(blob3, 92, 8, "12345678");
        WriteLe32At(blob3, 100, 0xAABBCCDDu);
        putAsciiField(blob3, 104, 8, "AB12CD34");
        WriteLe32At(blob3, 112, 1u);
        WriteLe32At(blob3, 116, 0x11223344u);
        WriteLe32At(blob3, 120, 0x55667788u);
        WriteLe32At(blob3, 124, 0x80000000u);
        WriteLe32At(blob3, 128, 0x99AABBCCu);
        putAsciiField(blob3, 132, 8, "EF56GH78");
        WriteLe32At(blob3, 140, 2u);
        WriteLe32At(blob3, 144, 0x10203040u);
        WriteLe32At(blob3, 148, 0x50607080u);
        WriteLe32At(blob3, 152, 0x80000000u);
        WriteLe32At(blob3, 156, 0xA1B2C3D4u);
        WriteLe32At(blob3, 160, Crc32Ieee(blob3.data(), 160));
        Bytes derived3, derived3Again, derived3Other;
        check(BuildDerivedDpid3("test-seed", blob3, derived3), "activation dpid3 valid");
        check(ReadFixedAsciiField(derived3, 8, 24) == "00330-07145-32580-AA055" &&
                  ReadFixedAsciiField(derived3, 104, 8) == "AA83BB31" &&
                  ReadFixedAsciiField(derived3, 132, 8) == "AQ89UC85",
              "activation dpid3 pid/hardware id golden");
        check(ReadLe32At(derived3, 116) == 0x8e8babf8u && ReadLe32At(derived3, 120) == 0x163a9ce8u &&
                  ReadLe32At(derived3, 124) == 0x3cb4e08fu && ReadLe32At(derived3, 128) == 0xf986c8f4u &&
                  ReadLe32At(derived3, 144) == 0x69eea6a7u && ReadLe32At(derived3, 148) == 0x5c19613au &&
                  ReadLe32At(derived3, 152) == 0x26835099u && ReadLe32At(derived3, 156) == 0x0a37f968u,
              "activation dpid3 hash fields golden");
        check(ReadLe32At(derived3, 160) == 0xdcff58b0u &&
                  Crc32Ieee(derived3.data(), 160) == ReadLe32At(derived3, 160) &&
                  ReadLe32At(derived3, 112) == 1u && ReadLe32At(derived3, 140) == 2u &&
                  std::equal(blob3.begin() + 52, blob3.begin() + 68, derived3.begin() + 52),
              "activation dpid3 crc valid and key/type preserved");
        check(BuildDerivedDpid3("test-seed", blob3, derived3Again) && derived3Again == derived3 &&
                  BuildDerivedDpid3("other-seed", blob3, derived3Other) && derived3Other != derived3 &&
                  ReadFixedAsciiField(derived3Other, 8, 24) == "00330-23729-42533-AA133" &&
                  ReadFixedAsciiField(derived3Other, 104, 8) == "BE00BB17",
              "activation dpid3 deterministic and seed separated");
        Bytes blob3Drift = blob3;
        putAsciiField(blob3Drift, 8, 24, "00330-99999-88888-AA777");
        Bytes derived3Aligned;
        check(BuildDerivedDpid3("test-seed", blob3Drift, derived3Aligned,
                                "00330-12345-67890-AA111") &&
                  derived3Aligned == derived3 &&
                  ReadFixedAsciiField(derived3Aligned, 8, 24) == "00330-07145-32580-AA055",
              "activation dpid3 productid aligned to shared source");

        Bytes blob2(50, 0);
        const std::string pid2 = "00330-12345-67890-AA111";
        for (size_t i = 0; i < pid2.size(); ++i) blob2[i * 2] = static_cast<uint8_t>(pid2[i]);
        Bytes derived2;
        check(BuildDerivedDpid2("test-seed", blob2, derived2) && derived2.size() == 50 &&
                  readUtf16Ascii(derived2, 0, 25) == "00330-07145-32580-AA055",
              "activation dpid2 productid golden");
        check(!BuildDerivedDpid2("test-seed", Bytes(12, 0), derived2), "activation dpid2 malformed skipped");

        Bytes blob4(1272, 0);
        WriteLe32At(blob4, 0, 1272);
        blob4[4] = static_cast<uint8_t>(4);
        putUtf16(blob4, 8, 128, "00330-12345-67890-AA111");
        putUtf16(blob4, 136, 128, "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}");
        for (size_t i = 0; i < 15; ++i) blob4[808 + i] = static_cast<uint8_t>(i);
        blob4[823] = static_cast<uint8_t>(0);
        const Hash32 cdHash =
            Sha256(std::string(reinterpret_cast<const char*>(blob4.data() + 808), 16));
        std::copy(cdHash.begin(), cdHash.end(), blob4.begin() + 824);
        for (size_t i = 856; i < 888; ++i) blob4[i] = static_cast<uint8_t>(0);
        const Hash32 blobHash =
            Sha256(std::string(reinterpret_cast<const char*>(blob4.data()), 1272));
        std::copy(blobHash.begin(), blobHash.end(), blob4.begin() + 856);
        Bytes derived4, derived4Other;
        check(BuildDerivedDpid4("test-seed", blob4, derived4), "activation dpid4 valid");
        check(readUtf16Ascii(derived4, 136, 64) == "{4E6FA111-69DA-4264-8538-8BBD5B9F688F}",
              "activation dpid4 activationid golden");
        check(readUtf16Ascii(derived4, 8, 64) == "41027-75106-33720-EE658" &&
                  readUtf16Ascii(derived4, 8, 64) != readUtf16Ascii(blob4, 8, 64),
              "activation dpid4 advancedpid golden");
        Bytes derived4Zero = derived4;
        for (size_t i = 856; i < 888; ++i) derived4Zero[i] = static_cast<uint8_t>(0);
        const Hash32 derived4Hash =
            Sha256(std::string(reinterpret_cast<const char*>(derived4Zero.data()), 1272));
        check(std::equal(derived4Hash.begin(), derived4Hash.end(), derived4.begin() + 856) &&
                  std::equal(blob4.begin() + 808, blob4.begin() + 824, derived4.begin() + 808) &&
                  std::equal(blob4.begin() + 824, blob4.begin() + 856, derived4.begin() + 824),
              "activation dpid4 hash valid and key preserved");
        check(BuildDerivedDpid4("test-seed", blob4, derived4Other) && derived4Other == derived4 &&
                  BuildDerivedDpid4("other-seed", blob4, derived4Other) && derived4Other != derived4 &&
                  readUtf16Ascii(derived4Other, 136, 64) ==
                      "{D7648B40-B31C-451B-B646-989AB23E6E7C}" &&
                  readUtf16Ascii(derived4Other, 8, 64) == "50116-67610-58211-XB593",
              "activation dpid4 deterministic and seed separated");
        Bytes derived4Bad;
        check(!BuildDerivedDpid4("test-seed", Bytes(12, 0), derived4Bad) &&
                  !BuildDerivedDpid4("test-seed", blob3, derived4Bad),
              "activation dpid4 malformed skipped");

        Bytes ch(20, 0);
        ch[0] = static_cast<uint8_t>(1);
        for (size_t i = 0; i < 16; ++i) ch[4 + i] = static_cast<uint8_t>(i);
        Bytes rch, rchOther;
        check(BuildDerivedClientHwid("test-seed", ch, rch) &&
                  HexEncode(rch) == "010000008a7143491e0888813ec5af6f87813c7f" &&
                  rch.size() == ch.size() &&
                  std::equal(ch.begin(), ch.begin() + 4, rch.begin()),
              "activation mslicensing clienthwid golden prefix");
        check(BuildDerivedClientHwid("test-seed", ch, rchOther) && rchOther == rch &&
                  BuildDerivedClientHwid("other-seed", ch, rchOther) &&
                  HexEncode(rchOther) == "010000002e58d9e89f9108756b3679e9e3fb0f9e",
              "activation mslicensing clienthwid deterministic seed separated");
        const Bytes chFallback = DerivedActivationBinaryFallback(ch, 4);
        check(HexEncode(chFallback) == "010000005a0102030405060708090a0b0c0d0e0f" &&
                  chFallback.size() == ch.size() &&
                  std::equal(ch.begin(), ch.begin() + 4, chFallback.begin()) &&
                  chFallback[4] != ch[4],
              "activation binary fallback preserves prefix");

        Bytes spp(16, 0);
        for (size_t i = 0; i < 16; ++i) spp[i] = static_cast<uint8_t>(i);
        DWORD sppType = REG_NONE;
        Bytes sppOut;
        check(IsSppIdentifierValueName(L"HardwareHash") &&
                  IsSppIdentifierValueName(L"hardwareid") &&
                  IsSppIdentifierValueName(L"ActivationID") &&
                  IsSppIdentifierValueName(L"InstallationID") &&
                  !IsSppIdentifierValueName(L"BackupProductKeyDefault") &&
                  !IsSppIdentifierValueName(L"TokenStore"),
              "activation spp identifier value names");
        check(BuildDerivedSppIdentifierValue("test-seed", L"HardwareHash", REG_BINARY, spp,
                                             sppType, sppOut) &&
                  sppType == REG_BINARY &&
                  HexEncode(sppOut) == "cac9c90f5b8ad0d7d96677f1186e889e",
              "activation spp binary golden");
        DWORD sppType2 = REG_NONE;
        Bytes sppOut2;
        check(BuildDerivedSppIdentifierValue("test-seed", L"HardwareHash", REG_BINARY, spp,
                                             sppType2, sppOut2) &&
                  sppOut2 == sppOut &&
                  BuildDerivedSppIdentifierValue("other-seed", L"HardwareHash", REG_BINARY, spp,
                                                 sppType2, sppOut2) &&
                  HexEncode(sppOut2) == "33574c846b74a8ca433fd88b74ec486a",
              "activation spp binary deterministic seed separated");
        DWORD sppTextType = REG_NONE;
        Bytes sppTextOut;
        check(BuildDerivedSppIdentifierValue(
                  "test-seed", L"ActivationID", REG_SZ,
                  RegStringBytes(L"{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}"), sppTextType,
                  sppTextOut) &&
                  sppTextType == REG_SZ &&
                  RegStringFromBytes(sppTextOut).front() == L'{' &&
                  WideToUtf8(RegStringFromBytes(sppTextOut)) ==
                      readUtf16Ascii(derived4, 136, 64),
              "activation spp guid text derived");
        check(!BuildDerivedSppIdentifierValue("test-seed", L"HardwareHash", REG_BINARY, Bytes{},
                                              sppType, sppOut),
              "activation spp empty binary skipped");

        Bytes sppHwText;
        DWORD sppHwType = REG_NONE;
        check(BuildDerivedSppIdentifierValue("test-seed", L"HardwareID", REG_SZ,
                                             RegStringBytes(L"AB12CD34"), sppHwType, sppHwText) &&
                  WideToUtf8(RegStringFromBytes(sppHwText)) ==
                      ReadFixedAsciiField(derived3, 104, 8),
              "activation hardwareid coherence dpid3/spp");
        DWORD sppHashType = REG_NONE;
        Bytes sppHashOut;
        check(BuildDerivedSppIdentifierValue("test-seed", L"HardwareID", REG_BINARY, spp,
                                             sppHwType, sppHwText) &&
                  BuildDerivedSppIdentifierValue("test-seed", L"HardwareHash", REG_BINARY, spp,
                                                 sppHashType, sppHashOut) &&
                  sppHwText == sppHashOut,
              "activation hardwareid coherence binary shared domain");
        Bytes sppFresh(16, 0xEE);
        check(IsSppLiveIdentifierWriteAllowed(REG_BINARY, spp, REG_BINARY, spp, REG_BINARY,
                                              sppOut) &&
                  !IsSppLiveIdentifierWriteAllowed(REG_BINARY, sppOut, REG_BINARY, spp,
                                                   REG_BINARY, sppOut) &&
                  !IsSppLiveIdentifierWriteAllowed(REG_BINARY, sppFresh, REG_BINARY, spp,
                                                   REG_BINARY, sppOut) &&
                  !IsSppLiveIdentifierWriteAllowed(REG_SZ, spp, REG_BINARY, spp, REG_BINARY,
                                                   sppOut),
              "activation spp write guard original/derived/refreshed");
        check(!SppLiveIdentifiersOptIn(false, false) && SppLiveIdentifiersOptIn(true, false) &&
                  !SppLiveIdentifiersOptIn(true, true) && !SppLiveIdentifiersOptIn(false, true),
              "activation spp live identifiers default-safe opt-in");

        Plan actPlan;
        RegChange d4Change;
        d4Change.subkey = kActivationCurrentVersionKey;
        d4Change.name = L"DigitalProductId4";
        d4Change.old.exists = true;
        d4Change.old.type = REG_BINARY;
        d4Change.old.data = blob4;
        d4Change.type = REG_BINARY;
        d4Change.newData = derived4;
        actPlan.regs.push_back(d4Change);
        const std::vector<JournalRec> actRecs = PlanToRecords(actPlan);
        check(actRecs.size() == 1 && actRecs[0].kind == RecKind::Reg &&
                  actRecs[0].c == L"3" && actRecs[0].data == blob4 &&
                  d4Change.newData != blob4,
              "activation journal restore parity");
    }

    // Activation extension (product keys / token store / MSA telemetry).
    {
        Bytes pkCd;
        check(EncodeCdKeyBytes("VK7JG-NPHTM-C97JM-9MPGT-3V66T", pkCd) &&
                  HexEncode(pkCd) == "ec0c00000000a8d27b6e89814f6d0900",
              "activation product key encode golden");
        std::string pkDec;
        check(DecodeCdKeyBytes(pkCd, pkDec) && pkDec == "VK7JGNPHTMC97JM9MPGT3V66T",
              "activation product key decode golden");
        Bytes pkCd2;
        check(EncodeCdKeyBytes("NJCF7-PW8QT-3324D-688JX-2YV66", pkCd2) &&
                  HexEncode(pkCd2) == "340f100000006ceac229387e92100800",
              "activation product key encode N prefix golden");
        check(DeriveProductKeyCompact("test-seed", "VK7JGNPHTMC97JM9MPGT3V66T") ==
                      "RJK6VNXV8PPMJ792DQV2WQ7P6" &&
                  DeriveProductKeyCompact("other-seed", "VK7JGNPHTMC97JM9MPGT3V66T") ==
                      "J6HCVN92DPPGHMKTCQYFPWQ9K",
              "activation product key derive deterministic seed separated");
        std::string pkText;
        check(BuildDerivedProductKeyText("test-seed", "VK7JG-NPHTM-C97JM-9MPGT-3V66T", pkText) &&
                  pkText == "RJK6V-NXV8P-PMJ79-2DQV2-WQ7P6",
              "activation product key text golden");
        check(DeriveProductKeyCompact("test-seed", "BCDFGHJKMPQRTVWXY2346789B") ==
                      "7MMVHQYHKBTKVPXYCPJM383PT",
              "activation product key no-N golden");
        Bytes pkBlob3(164, 0);
        WriteLe32At(pkBlob3, 0, 164);
        pkBlob3[4] = 3;
        pkBlob3[8] = static_cast<uint8_t>('0');
        std::copy(pkCd.begin(), pkCd.end(), pkBlob3.begin() + 52);
        WriteLe32At(pkBlob3, 160, Crc32Ieee(pkBlob3.data(), 160));
        Bytes pkOut3;
        check(BuildDerivedDpid3ProductKey("test-seed", pkBlob3, pkOut3) &&
                  HexEncode(Bytes(pkOut3.begin() + 52, pkOut3.begin() + 68)) ==
                      "2cac2ee4f008749ffe72721ea7670900" &&
                  ReadLe32At(pkOut3, 160) == 0x1202d698u &&
                  DecodeCdKeyBytes(Bytes(pkOut3.begin() + 52, pkOut3.begin() + 68), pkDec) &&
                  pkDec == "RJK6VNXV8PPMJ792DQV2WQ7P6",
              "activation product key dpid3 bytes crc golden");
        Bytes pkBlob4(1272, 0);
        WriteLe32At(pkBlob4, 0, 1272);
        pkBlob4[4] = 4;
        std::copy(pkCd.begin(), pkCd.end(), pkBlob4.begin() + 808);
        const Hash32 cd0 = Sha256(std::string(reinterpret_cast<const char*>(pkCd.data()), 16));
        std::copy(cd0.begin(), cd0.end(), pkBlob4.begin() + 824);
        for (size_t i = 856; i < 888; ++i) pkBlob4[i] = 0;
        const Hash32 bh0 = Sha256(std::string(reinterpret_cast<const char*>(pkBlob4.data()), 1272));
        std::copy(bh0.begin(), bh0.end(), pkBlob4.begin() + 856);
        Bytes pkOut4;
        check(BuildDerivedDpid4ProductKey("test-seed", pkBlob4, pkOut4) &&
                  HexEncode(Bytes(pkOut4.begin() + 808, pkOut4.begin() + 824)) ==
                      "2cac2ee4f008749ffe72721ea7670900" &&
                  ReadLe32At(pkOut4, 0) == 1272,
              "activation product key dpid4 bytes golden");
        // Verify CDKey256Hash and self-zero Hash256 explicitly.
        Bytes pkOut4Zero = pkOut4;
        for (size_t i = 856; i < 888; ++i) pkOut4Zero[i] = 0;
        const Hash32 bh1 = Sha256(std::string(reinterpret_cast<const char*>(pkOut4Zero.data()), 1272));
        const Hash32 cdh1 = Sha256(
            std::string(reinterpret_cast<const char*>(pkOut4.data() + 808), 16));
        check(std::equal(bh1.begin(), bh1.end(), pkOut4.begin() + 856) &&
                  std::equal(cdh1.begin(), cdh1.end(), pkOut4.begin() + 824),
              "activation product key dpid4 hashes valid");
        // Minimal synthetic v3 token store + same-length replacement + hash recompute.
        Bytes tokenStore(0x24 + 0x4020, 0);
        WriteLe32At(tokenStore, 0, 3);
        const size_t block = 0x24;
        WriteLe32At(tokenStore, block, static_cast<uint32_t>(block));
        WriteLe32At(tokenStore, block + 4, 0);
        const Bytes tokenXml = [&]() {
            const std::string xml = "<HardwareID>AB12CD34</HardwareID>";
            return Bytes(xml.begin(), xml.end());
        }();
        const size_t content = block + 0x4020;
        tokenStore.resize(content + 0x44 + tokenXml.size() + 0x20, 0);
        const size_t meta = block + 8;
        WriteLe32At(tokenStore, meta, static_cast<uint32_t>(meta));
        WriteLe32At(tokenStore, meta + 4, 1);
        WriteLe32At(tokenStore, meta + 8, static_cast<uint32_t>(content));
        WriteLe32At(tokenStore, meta + 12, static_cast<uint32_t>(tokenXml.size()));
        WriteLe32At(tokenStore, meta + 16, static_cast<uint32_t>(tokenXml.size()));
        for (size_t i = 0; i < 0x20; ++i) tokenStore[content + i] = 0x55;
        WriteLe32At(tokenStore, content + 0x20, static_cast<uint32_t>(tokenXml.size()));
        const Hash32 xmlHash = Sha256(std::string(tokenXml.begin(), tokenXml.end()));
        std::copy(xmlHash.begin(), xmlHash.end(), tokenStore.begin() + content + 0x24);
        std::copy(tokenXml.begin(), tokenXml.end(), tokenStore.begin() + content + 0x44);
        for (size_t i = 0; i < 0x20; ++i) {
            tokenStore[content + 0x44 + tokenXml.size() + i] = 0xAA;
        }
        const Hash32 bHash = Sha256(std::string(reinterpret_cast<const char*>(tokenStore.data() + block), 0x4000));
        std::copy(bHash.begin(), bHash.end(), tokenStore.begin() + block + 0x4000);
        std::string globalMat;
        globalMat.append(reinterpret_cast<const char*>(tokenStore.data()), 4);
        globalMat.append(reinterpret_cast<const char*>(tokenStore.data() + 0x24), tokenStore.size() - 0x24);
        const Hash32 gHash = Sha256(globalMat);
        std::copy(gHash.begin(), gHash.end(), tokenStore.begin() + 4);
        std::vector<TokenStoreV3Entry> tokenEntries;
        check(ParseTokenStoreV3(tokenStore, tokenEntries) && tokenEntries.size() == 1,
              "activation token store v3 parse");
        std::vector<SppTokenReplacement> tokenReps;
        AppendTokenTextReplacement(tokenReps, "AB12CD34", "AA83BB31");
        Bytes tokenOut;
        int tokenChanged = 0;
        check(RewriteTokenStoreV3(tokenStore, tokenReps, tokenOut, &tokenChanged) &&
                  tokenChanged == 1 && tokenOut != tokenStore &&
                  std::search(tokenOut.begin(), tokenOut.end(), tokenReps[0].repl.begin(),
                              tokenReps[0].repl.end()) != tokenOut.end(),
              "activation token store v3 rewrite golden");
        std::vector<TokenStoreV3Entry> tokenEntries2;
        check(ParseTokenStoreV3(tokenOut, tokenEntries2) && tokenEntries2.size() == 1,
              "activation token store v3 rewrite hashes valid");
        check(IsHexText("0018A1B2C3D4E5F6", 16) && !IsHexText("0018A1B2C3D4E5F", 16) &&
                  !IsHexText("nothex", 0),
              "activation msa hex shape");
        std::string sidDerived, sidOther, watDerived, watGuid;
        check(DeriveSid21Text("test-seed", "S-1-5-21-111111111-222222222-333333333-1001",
                              sidDerived) &&
                  sidDerived == "S-1-5-21-4287480064-1541173385-3131267367-1001" &&
                  DeriveSid21Text("other-seed", "S-1-5-21-111111111-222222222-333333333-1001",
                                  sidOther) &&
                  sidOther == "S-1-5-21-2945084882-1154519904-3667948595-1001",
              "activation machine sid derive golden");
        check(DeriveWatMachineIdText("test-seed", "0123456789ABCDEF0123456789ABCDEF") ==
                      "2547176857CCBBFC7346701604EBEEEC" &&
                  DeriveWatMachineIdText("test-seed", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}") ==
                      "{6E8F8347-39DB-4786-81DA-3E7FFCCA9827}",
              "activation wat machineid derive golden");
        Bytes sidBin(24, 0);
        sidBin[0] = 1;
        sidBin[1] = 4;
        sidBin[7] = 5;
        WriteLe32At(sidBin, 8, 21);
        WriteLe32At(sidBin, 12, 111111111u);
        WriteLe32At(sidBin, 16, 222222222u);
        WriteLe32At(sidBin, 20, 333333333u);
        Bytes sidBinOut;
        check(DeriveSidBinary("test-seed", sidBin, sidBinOut) &&
                  ReadLe32At(sidBinOut, 12) == 4287480064u &&
                  ReadLe32At(sidBinOut, 16) == 1541173385u &&
                  ReadLe32At(sidBinOut, 20) == 3131267367u,
              "activation machine sid binary golden");
        Bytes samV(32, 0);
        WriteLe32At(samV, 20, 111111111u);
        WriteLe32At(samV, 24, 222222222u);
        WriteLe32At(samV, 28, 333333333u);
        Bytes samOut;
        check(DeriveSamVLast12("test-seed", samV, samOut) &&
                  ReadLe32At(samOut, 20) == 4287480064u &&
                  ReadLe32At(samOut, 24) == 1541173385u &&
                  ReadLe32At(samOut, 28) == 3131267367u,
              "activation machine sid sam v golden");
        check(DeriveMsaIdentityText("test-seed", "0018A1B2C3D4E5F6") == "2032A2E8E4A8B8E4" &&
                  DeriveMsaIdentityText("other-seed", "0018A1B2C3D4E5F6") == "1909B4A7A0C4D0B8",
              "activation msa gdid derive golden");
        check(DeriveTelemetryDeviceIdText("test-seed", "00112233445566778899AABBCCDDEEFF") ==
                      "48072428981818183210BBBBDCEBBFCA" &&
                  DeriveTelemetryDeviceIdText("test-seed", "{DF96023B-DCD9-4BE2-AFA0-C6C871159EBE}") ==
                      "{49B61CF1-2E07-4035-A102-63B838C82019}",
              "activation telemetry device id derive golden");
        check(SppTokenRewriteOptIn(true, false) && !SppTokenRewriteOptIn(true, true) &&
                  ProductKeyLayerOptIn(true, false) && !ProductKeyLayerOptIn(false, false),
              "activation extended opt-in policy");
        std::vector<JournalRec> markerRecs(1);
        markerRecs[0].kind = RecKind::Reg;
        markerRecs[0].a = L"TEST";
        markerRecs[0].b = L"V";
        markerRecs[0].c = L"ABSENT";
        const JournalFile jf =
            JournalDecode(JournalEncode(L"seed", markerRecs, -1, true, true, true));
        check(jf.productKeysActive && jf.sppTokensActive && jf.machineSidActive,
              "activation journal markers");
        JournalRec fileRec;
        fileRec.kind = RecKind::File;
        fileRec.a = L"C:\\Windows\\System32\\spp\\store\\2.0\\tokens.dat";
        fileRec.b = L"PRESENT";
        fileRec.c = L"4";
        fileRec.data = Bytes{1, 2, 3, 4};
        const JournalFile fileJ =
            JournalDecode(JournalEncode(L"seed", std::vector<JournalRec>{fileRec}, -1, false, true));
        check(fileJ.recs.size() == 1 && fileJ.recs[0].kind == RecKind::File &&
                  fileJ.recs[0].b == L"PRESENT" && fileJ.recs[0].data == fileRec.data,
              "activation file journal roundtrip");
    }

    // TPM EK cache plan/journal helpers (opaque keytree removal).
    {
        check(IsTpmSensitivePath(kTpmEndorsementKey), "tpm path sensitive");
        check(IsTpmSensitivePath(std::wstring(kTpmEndorsementKey) + L"\\EKCertStore\\Certificates\\X"),
              "tpm cache path sensitive");
        check(!IsTpmSensitivePath(L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList"),
              "non-tpm path not sensitive");
        check(IsTpmIdentityCacheValueName(L"EKPub"), "tpm ekpub value name");
        check(!IsTpmIdentityCacheValueName(L"OwnerAuth") &&
                  !IsTpmIdentityCacheValueName(L"SRKPub") &&
                  !IsTpmIdentityCacheValueName(L"WindowsAIKPub"),
              "tpm non-cache keys not scrubbed");
        check(TpmCertCachePath(L"EKCertStoreECC") ==
                  std::wstring(kTpmEndorsementKey) + L"\\EKCertStoreECC\\Certificates",
              "tpm cert cache path");
        Plan tpmPlan;
        KeyOp rm;
        rm.oldPath = std::wstring(kTpmEndorsementKey) + L"\\EKCertStore\\Certificates\\TEST";
        rm.newPath = rm.oldPath;
        rm.oldExists = true;
        rm.remove = true;
        RegTreeValue tv;
        tv.name = L"Blob";
        tv.type = REG_BINARY;
        tv.data = Bytes{0x30, 0x82, 0x00, 0x01};
        rm.oldTree.values.push_back(tv);
        tpmPlan.keyOps.push_back(rm);
        const std::vector<JournalRec> tpmRecs = PlanToRecords(tpmPlan);
        check(tpmRecs.size() == 1 && tpmRecs[0].kind == RecKind::KeyTree &&
                  tpmRecs[0].c == L"PRESENT" && !tpmRecs[0].data.empty(),
              "tpm keytree removal journaled");
        tpmPlan.keyOps[0].oldExists = false;
        check(PlanToRecords(tpmPlan).empty(), "tpm remove absent skipped");
        // EKPub value removal is journaled as a Reg record with the original
        // bytes so restore can recreate it; absent values produce no record.
        Plan ekPubPlan;
        RegChange ekPubChange;
        ekPubChange.subkey = kTpmEndorsementKey;
        ekPubChange.name = L"EKPub";
        ekPubChange.old.exists = true;
        ekPubChange.old.type = REG_BINARY;
        ekPubChange.old.data = Bytes{0xAA, 0xBB, 0xCC};
        ekPubChange.remove = true;
        ekPubPlan.regs.push_back(ekPubChange);
        const std::vector<JournalRec> ekPubRecs = PlanToRecords(ekPubPlan);
        check(ekPubRecs.size() == 1 && ekPubRecs[0].kind == RecKind::Reg &&
                  ekPubRecs[0].a == kTpmEndorsementKey && ekPubRecs[0].b == L"EKPub" &&
                  ekPubRecs[0].c == L"3" &&
                  ekPubRecs[0].data == (Bytes{0xAA, 0xBB, 0xCC}),
              "tpm ekpub removal journaled");
        // TPM layer marker / --skip-tpm semantics and legacy journal inference.
        ApplyOptions defaultOpts;
        check(TpmJournalMarker(defaultOpts) == 1, "tpm marker default active");
        ApplyOptions skipTpmOpts;
        skipTpmOpts.skipTpm = true;
        check(TpmJournalMarker(skipTpmOpts) == 0, "tpm marker --skip-tpm");
        ApplyOptions skipRegOpts;
        skipRegOpts.skipRegistry = true;
        check(TpmJournalMarker(skipRegOpts) == 0, "tpm marker --skip-registry");
        const JournalFile activeJournal = JournalDecode(JournalEncode(L"tpm-seed", ekPubRecs, 1));
        check(activeJournal.tpmLayerKnown && activeJournal.tpmLayerActive &&
                  JournalTpmLayerActive(activeJournal),
              "tpm journal marker active roundtrip");
        const JournalFile skippedJournal = JournalDecode(JournalEncode(L"tpm-seed", ekPubRecs, 0));
        check(skippedJournal.tpmLayerKnown && !skippedJournal.tpmLayerActive &&
                  !JournalTpmLayerActive(skippedJournal),
              "tpm journal marker skipped roundtrip");
        JournalFile legacyTpmJournal;
        legacyTpmJournal.recs = tpmRecs;
        check(!legacyTpmJournal.tpmLayerKnown && JournalTpmLayerActive(legacyTpmJournal),
              "tpm legacy journal inference active");
        JournalFile legacyPlainJournal;
        legacyPlainJournal.recs = ekPubRecs;
        legacyPlainJournal.recs[0].a = L"SOFTWARE\\Microsoft\\Cryptography";
        check(!JournalTpmLayerActive(legacyPlainJournal),
              "tpm legacy journal inference inactive");
        // v5 TPM attestation cache expansion: Admin caches + measured-boot logs.
        check(IsTpmSensitivePath(kTpmAdminKey), "tpm admin path sensitive");
        check(IsTpmSensitivePath(std::wstring(kTpmAdminKey) + L"\\PlatformQuoteKeys\\K"),
              "tpm admin cache path sensitive");
        check(!IsTpmSensitivePath(L"SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI2"),
              "tpm sibling prefix not sensitive");
        check(IsTpmAdminCacheValueName(L"SRKPub") &&
                  IsTpmAdminCacheValueName(L"WindowsAIKPub") &&
                  IsTpmAdminCacheValueName(L"PlatformQuoteKeys") &&
                  !IsTpmAdminCacheValueName(L"OwnerAuth"),
              "tpm admin cache values listed");
        check(IsTpmAdminCacheTreeName(L"PlatformQuoteKeys") &&
                  !IsTpmAdminCacheTreeName(L"OwnerAuth"),
              "tpm admin cache trees listed");
        check(IsTpmSensitiveFilePath(L"C:\\Windows\\Logs\\MeasuredBoot\\20260101-000000.log") &&
                  !IsTpmSensitiveFilePath(L"C:\\Windows\\Logs\\MeasuredBoot\\..\\other.log") &&
                  !IsTpmSensitiveFilePath(L"C:\\Windows\\Logs\\Other\\x.log"),
              "tpm measured log path allowlist");
        Plan tpmFilePlan;
        FileChange logFc;
        logFc.path = L"C:\\Windows\\Logs\\MeasuredBoot\\20260101-000000.log";
        logFc.oldExists = true;
        logFc.oldData = Bytes{0x45, 0x76, 0x74, 0x78};
        logFc.remove = true;
        tpmFilePlan.files.push_back(logFc);
        const std::vector<JournalRec> tpmFileRecs = PlanToRecords(tpmFilePlan);
        check(tpmFileRecs.size() == 1 && tpmFileRecs[0].kind == RecKind::File &&
                  tpmFileRecs[0].c == L"PRESENT" &&
                  tpmFileRecs[0].data == logFc.oldData,
              "tpm measured log file journaled");
        const JournalFile tpmFileJournal = JournalDecode(JournalEncode(L"tpm-seed", tpmFileRecs, 1));
        check(tpmFileJournal.recs.size() == 1 &&
                  tpmFileJournal.recs[0].kind == RecKind::File &&
                  tpmFileJournal.recs[0].a == logFc.path,
              "tpm measured log file journal roundtrip");
        JournalFile legacyFileJournal;
        legacyFileJournal.recs = tpmFileRecs;
        check(!legacyFileJournal.tpmLayerKnown && JournalTpmLayerActive(legacyFileJournal),
              "tpm legacy file journal inference active");
    }

    // v4.5.20 placeholder parity (UEFI is_placeholder identical list) and seed contract.
    for (const char* ph : {"System Asset Tag", "Asset-1234567890", "OEM Asset Tag",
                           "Not Applicable", "Not Present", "Not Known"}) {
        check(IsSmbiosPlaceholder(ph), "smbios placeholder parity extra");
    }
    check(IsSmbiosPlaceholder("asset-1234567890") && IsSmbiosPlaceholder("not present"),
          "smbios placeholder parity case-insensitive");
    check(!IsSmbiosPlaceholder("UNIQUE-ASSET-42"), "smbios placeholder parity real asset");
    check(IsValidSeedText(L"phase3-lab07-vm") && IsValidSeedText(L"master-a224fdb72c0f9719") &&
              IsValidSeedText(std::wstring(63, L'a')),
          "seed validation valid 15/23/63");
    check(!IsValidSeedText(L"") && !IsValidSeedText(std::wstring(64, L'a')) &&
              !IsValidSeedText(L"bad\nseed") && !IsValidSeedText(L"bad seed\t") &&
              !IsValidSeedText(L"bad\u00e9seed"),
          "seed validation rejects empty/long/control/non-ascii");

    // Journal encode/decode round trip, including binary data with NULs.
    std::vector<JournalRec> recs;
    JournalRec reg;
    reg.kind = RecKind::Reg;
    reg.a = L"SOFTWARE\\Microsoft\\Cryptography";
    reg.b = L"MachineGuid";
    reg.c = L"1";
    reg.data = Bytes{0x00, 0x01, 0x02, 0x09, 0x0a, 0x0d, 0xff, 0x00};
    recs.push_back(reg);
    JournalRec vol;
    vol.kind = RecKind::Volume;
    vol.a = L"C:";
    vol.b = L"72";
    vol.c = L"8";
    vol.data = Bytes{1, 2, 3, 4, 5, 6, 7, 8};
    vol.d = L"\\\\?\\Volume{11111111-2222-3333-4444-555555555555}\\";
    recs.push_back(vol);
    JournalRec volBackup;
    volBackup.kind = RecKind::VolumeBackup;
    volBackup.a = L"C:";
    volBackup.b = L"511488";
    volBackup.c = L"8";
    volBackup.data = Bytes{9, 10, 11, 12, 13, 14, 15, 16};
    volBackup.d = vol.d;
    recs.push_back(volBackup);
    JournalRec arp;
    arp.kind = RecKind::Arp;
    arp.a = L"4";
    arp.b = L"192.168.64.1";
    arp.c = L"02-00-00-00-00-99";
    recs.push_back(arp);
    JournalRec keyrec;
    keyrec.kind = RecKind::KeyTree;
    keyrec.a = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles\\{TEST}";
    keyrec.b = L"old";
    keyrec.c = L"PRESENT";
    keyrec.data = SerializeRegTree(RegTree{});
    recs.push_back(keyrec);
    const std::wstring journalSeed = L"OEMCFG-A4C1E7A9";  // Master seed that looks like real OEM catalog code
    const std::string encoded = JournalEncode(journalSeed, recs);
    check(encoded.rfind("# win-state journal v3\n", 0) == 0, "journal v3 magic (DPAPI)");
    check(encoded.find("192.168") == std::string::npos && encoded.find("02-00-00") == std::string::npos,
          "journal v3 opaque");
    const JournalFile decoded = JournalDecode(encoded);
    check(decoded.seed == journalSeed && decoded.recs.size() == recs.size(), "journal roundtrip header");
    check(VolumeGuidMatches(decoded.recs[1].d, vol.d) &&
              VolumeGuidMatches(L"\\\\?\\Volume{ABCDEF01-2222-3333-4444-555555555555}\\",
                                L"\\\\?\\volume{abcdef01-2222-3333-4444-555555555555}\\") &&
              !VolumeGuidMatches(vol.d, L"\\\\?\\Volume{99999999-2222-3333-4444-555555555555}\\") &&
              !VolumeGuidMatches(L"", vol.d),
          "journal volume identity validation");
    bool recordsEqual = true;
    for (size_t i = 0; i < recs.size(); ++i) {
        const JournalRec& x = recs[i];
        const JournalRec& y = decoded.recs[i];
        if (x.kind != y.kind || x.a != y.a || x.b != y.b || x.c != y.c || x.data != y.data ||
            x.d != y.d) {
            recordsEqual = false;
        }
    }
    check(recordsEqual, "journal roundtrip records");
    {
        // DPAPI ciphertext is randomized per call: stability means decode(re-encode) == records.
        const JournalFile again = JournalDecode(JournalEncode(decoded.seed, decoded.recs));
        bool same = again.seed == decoded.seed && again.recs.size() == decoded.recs.size();
        for (size_t i = 0; same && i < again.recs.size(); ++i) {
            same = again.recs[i].kind == decoded.recs[i].kind && again.recs[i].a == decoded.recs[i].a &&
                   again.recs[i].b == decoded.recs[i].b && again.recs[i].c == decoded.recs[i].c &&
                   again.recs[i].data == decoded.recs[i].data;
        }
        check(same, "journal re-encode stable");
    }
    {
        // legacy v2 text (pre-rename magic) must still decode
        std::string v2 = "# hwidctl journal v2\n# seed " + HexEncode(StringToBytes(WideToUtf8(journalSeed))) + "\n" +
                         JournalBase64(JournalXor(WideToUtf8(journalSeed), "reg\tA\tB\tC\t0102\n")) + "\n";
        const JournalFile leg = JournalDecode(v2);
        check(leg.seed == journalSeed && leg.recs.size() == 1, "journal v2 legacy decode");
    }
    {
        // old journals contain only the primary "volume" record; new code must
        // keep decoding/restoring it unchanged (backup record is absent there).
        const std::string oldV1 = std::string(kJournalMagic) + "\n" +
                                  "# seed " + HexEncode(StringToBytes(WideToUtf8(journalSeed))) + "\n" +
                                  "volume\tC:\t72\t8\t0102030405060708\n";
        const JournalFile leg = JournalDecode(oldV1);
        check(leg.recs.size() == 1 && leg.recs[0].kind == RecKind::Volume &&
                  leg.recs[0].a == L"C:" && leg.recs[0].b == L"72" && leg.recs[0].c == L"8" &&
                  leg.recs[0].data == (Bytes{1, 2, 3, 4, 5, 6, 7, 8}),
              "journal old primary volume decode");
    }
    {
        // legacy v3 container (pre-rename outer + inner v2 magic, same DPAPI entropy) must still decode
        const std::string inner = "# hwidctl journal v2\n# seed " + HexEncode(StringToBytes(WideToUtf8(journalSeed))) + "\n" +
                                  JournalBase64(JournalXor(WideToUtf8(journalSeed), "reg\tA\tB\tC\t0102\n")) + "\n";
        bool okLeg = false;
        const std::string prot = JournalProtect(inner, &okLeg);
        check(okLeg && !prot.empty(), "legacy v3 protect");
        const std::string legV3 = std::string("# hwidctl journal v3\n") + JournalBase64(prot) + "\n";
        const JournalFile leg = JournalDecode(legV3);
        check(leg.seed == journalSeed && leg.recs.size() == 1, "journal v3 legacy decode");
    }
    expectThrow([] { JournalDecode("not a journal\n"); }, "journal bad magic");
    expectThrow([] { JournalDecode(std::string(kJournalMagic) + "\nreg\ta\tb\tc\n"); },
                "journal field count");
    expectThrow([] { JournalDecode(std::string(kJournalMagic) + "\nreg\ta\tb\tc\tzz\n"); },
                "journal bad hex");
    expectThrow([] {
        JournalDecode(std::string(kJournalMagic) + "\nbogus\ta\tb\tc\t\n");
    }, "journal kind");
    expectThrow([] {
        JournalRec bad;
        bad.kind = RecKind::Reg;
        bad.a = L"bad\tkey";
        JournalEncode(L"s", {bad});
    }, "journal tab in field");

    // Registry string encoding (REG_SZ with NUL terminator).
    const Bytes regBytes = RegStringBytes(L"abc");
    check(regBytes.size() == 8 && regBytes[6] == 0 && regBytes[7] == 0, "reg string terminator");
    check(RegStringFromBytes(regBytes) == L"abc", "reg string roundtrip");
    check(RegStringFromBytes(WStringToBytes(L"no-nul")) == L"no-nul", "reg string unterminated");
    expectThrow([] { BytesToWString(Bytes{1, 2, 3}); }, "utf16 odd length");

    // Decimal parsing for journal numeric fields.
    check(ParseUint64(L"72") == 72, "parse decimal");
    check(ParseUint64(L"0") == 0, "parse zero");
    expectThrow([] { ParseUint64(L""); }, "parse empty");
    expectThrow([] { ParseUint64(L"7a"); }, "parse non-decimal");
    expectThrow([] { ParseUint64(L"99999999999999999999999"); }, "parse overflow");

    // NTFS boot-sector geometry: backup sector = total_sectors * bytes_per_sector
    // (final partition sector, one sector past the BPB total-sector count).
    {
        auto makeBoot = [](uint16_t bps, uint8_t spc, uint64_t total) {
            Bytes boot(512, 0);
            std::memcpy(boot.data() + 3, "NTFS    ", 8);
            boot[0x0B] = static_cast<uint8_t>(bps & 0xFF);
            boot[0x0C] = static_cast<uint8_t>((bps >> 8) & 0xFF);
            boot[0x0D] = spc;
            for (size_t i = 0; i < 8; ++i) {
                boot[0x28 + i] = static_cast<uint8_t>((total >> (8 * i)) & 0xFF);
            }
            boot[510] = 0x55;
            boot[511] = 0xAA;
            return boot;
        };
        const Bytes boot512 = makeBoot(512, 8, 1000);
        const NtfsBootGeometry geo512 = ParseNtfsBootGeometry(boot512, L"C:");
        check(geo512.bytesPerSector == 512 && geo512.totalSectors == 1000 &&
                  geo512.backupSectorOffset == 1000ULL * 512ULL,
              "ntfs geometry 512 backup offset");
        const Bytes boot4k = makeBoot(4096, 1, 12345);
        const NtfsBootGeometry geo4k = ParseNtfsBootGeometry(boot4k, L"C:");
        check(geo4k.bytesPerSector == 4096 && geo4k.totalSectors == 12345 &&
                  geo4k.backupSectorOffset == 12345ULL * 4096ULL,
              "ntfs geometry 4k backup offset");
        Bytes badBps = makeBoot(777, 8, 1000);
        expectThrow([&] { ParseNtfsBootGeometry(badBps, L"C:"); }, "ntfs geometry bad bytes-per-sector");
        Bytes badSpc = makeBoot(512, 0, 1000);
        expectThrow([&] { ParseNtfsBootGeometry(badSpc, L"C:"); }, "ntfs geometry bad sectors-per-cluster");
        Bytes oneSector = makeBoot(512, 8, 1);
        expectThrow([&] { ParseNtfsBootGeometry(oneSector, L"C:"); }, "ntfs geometry one sector");
        Bytes overflow = makeBoot(512, 8, UINT64_MAX);
        expectThrow([&] { ParseNtfsBootGeometry(overflow, L"C:"); }, "ntfs geometry overflow");
        Bytes badSig = makeBoot(512, 8, 1000);
        badSig[510] = 0;
        expectThrow([&] { ParseNtfsBootGeometry(badSig, L"C:"); }, "ntfs geometry end signature");
    }

    // Sector patch helper: replaces exactly the requested slice.
    Bytes sector(512, 0xAA);
    const Bytes replacement{1, 2, 3, 4, 5, 6, 7, 8};
    ApplySectorPatch(sector, 0x48, replacement);
    check(std::equal(replacement.begin(), replacement.end(),
                     sector.begin() + static_cast<std::ptrdiff_t>(0x48)),
          "sector patch bytes");
    check(sector[0] == 0xAA && sector[0x47] == 0xAA && sector[0x50] == 0xAA, "sector patch neighbors");
    expectThrow([&] { ApplySectorPatch(sector, 510, replacement); }, "sector patch bounds");

    Print(L"PASS: " + std::to_wstring(passed) +
          L" checks (hex, utf8, uuid, derive, smbios, serial, mac, gpu catalog/vbios/uuid, activation/licensing, tpm attestation, journal, registry strings, decimal, ntfs geometry, sector patch)");
    return 0;
}

void PrintHelp() {
    Print(L"StateCtl " + std::wstring(kVersion) + L" - user-mode configuration state layer");
    Print(L"");
    Print(L"usage:");
    Print(L"  CfgCtl.exe apply [--seed TEXT | --seed-stdin] [--skip-registry] [--skip-volume] [--skip-gpu] [--skip-diskpnp] [--skip-storagectrl] [--skip-nicpnp] [--skip-arp] [--arp-spoof] [--skip-netprof] [--skip-spp] [--spp-identifiers] [--product-keys] [--spp-tokens] [--skip-msa] [--machine-sid] [--skip-tpm]");
    Print(L"      Journal original values, then set MachineGuid, hardware profile GUID(s),");
    Print(L"      SQMClient MachineId, NetworkList profile/signature GUIDs/names/dates/");
    Print(L"      gateway MAC/DNS suffix, display consistency (catalog model/vendor for DeviceDesc/Mfg/DriverDesc/ChipType),");
    Print(L"      CPU registry/WMI identity caches (ProcessorNameString, Identifier, VendorIdentifier,");
    Print(L"      ProcessorId, FeatureSet, ~MHz, microcode revisions) + PROCESSOR_* env copies and");
    Print(L"      live SMBIOS Type 4 CPUID/family/clocks/cores + Type 7 cache sizes (profile-aligned);");
    Print(L"      Windows activation/licensing registry copies (DigitalProductId v2/v3");
    Print(L"      ProductId aligned to CurrentVersion ProductId + shared hardware-id");
    Print(L"      fields + hash fields + CRC32; DigitalProductId4 AdvancedPid + shared");
    Print(L"      ActivationId GUID copy + Hash256; SoftwareProtectionPlatform live");
    Print(L"      identifier values (HardwareHash/HardwareID/ActivationID/InstallationID)");
    Print(L"      are SKIPPED by default-safe policy: opt in with --spp-identifiers");
    Print(L"      (--skip-spp forces skip; scrub guard never overwrites a refreshed value);");
    Print(L"      MSLicensing ClientHWID; MSA/GDID LID/DeviceId/Property copies and");
    Print(L"      OneSettings/DiagTrack/telemetry caches are default-on unless --skip-msa;");
    Print(L"      product key bytes (DPID3/DPID4 CDKeyBytes + SPP BackupProductKeyDefault)");
    Print(L"      are default-safe skipped: opt in with --product-keys; tokens.dat v3");
    Print(L"      metadata rewrite + exact journaled SPP store backup/restore (tokens.dat, ");
    Print(L"      WAT AdminObject Store MachineId + Windows Update SusClientId/");
    Print(L"      ClientId/AccountDomainSid and SusClientIdValidation drop are journaled;");
    Print(L"      --machine-sid opts into SECURITY/SAM machine SID + local ProfileList SID");
    Print(L"      key derivation (high risk, exact backup/restore; default-safe skipped);");
    Print(L"      data.dat, cache.dat; data.dat/cache.dat never rewritten) is default-safe");
    Print(L"      skipped: opt in with --spp-tokens; live WMI activation state is derived");
    Print(L"      from the signed/encrypted SPP physical store and cannot be changed safely");
    Print(L"      locally; online/server-side identities are impossible to change locally),");
    Print(L"      display registry PCI identity copies from a curated real-GPU catalog (Enum");
    Print(L"      HardwareID/CompatibleIDs and class MatchingDeviceId VEN/DEV/SUBSYS/REV; kernel PNPDeviceID stays),");
    Print(L"      GPU VBIOS registry strings/dates, reachable GPU UUID cache copies");
    Print(L"      (NVIDIA-style GPU-<uuid> tokens, display UUID/UserModeDriverGUID,");
    Print(L"      NVIDIA Global ClientUUID/PersistenceIdentifier/ChipsetMatchID;");
    Print(L"      live vendor-driver GPU UUID remains residual),");
    Print(L"      network adapter class/Enum PnP display/vendor/ID strings (DriverDesc/ProviderName/");
    Print(L"      ComponentId/MatchingDeviceId/DeviceDesc/FriendlyName/Mfg/HardwareID/CompatibleIDs),");
    Print(L"      Control\\Network Connection PnpInstanceID and network Enum ContainerID");
    Print(L"      (derived v4 GUID + journaled DeviceContainers keytree move when safe),");
    Print(L"      disk PnP FriendlyName/DeviceDesc/HardwareID/CompatibleIDs and model-bearing");
    Print(L"      disk class values (generic SCSI\\GenDisk preserved; PNPDeviceID/instance");
    Print(L"      key path stays original), storage-controller serial/FRU registry values,");
    Print(L"      disk/volume service Enum paths (Services\\disk|partmgr|EhStorClass|volsnap|");
    Print(L"      volmgr|USBSTOR...\\Enum), Enum\\STORAGE\\Volume(+Snapshot), DeviceClasses/");
    Print(L"      volume-class value copies, ContainerID + DeviceContainers keys, per-user");
    Print(L"      MountPoints2 keys/values, USBSTOR serial path copies and journaled");
    Print(L"      MountedDevices volume-GUID aliases for fixed");
    Print(L"      volumes (binary volume IDs and drive letters stay intact for boot safety), every fixed");
    Print(L"      NTFS volume's primary + backup boot-sector serial and the default");
    Print(L"      gateway's ARP neighbor to values derived from the seed. Without --seed");
    Print(L"      a random 16-byte hex seed is generated. Volume serial and GUID aliases show after reboot.");
    Print(L"      Also scrubs cached TPM EK leaf certificates (EKCertStore/EKCertStoreECC)");
    Print(L"      and EKPub in Endorsement, Admin SRKPub/WindowsAIKPub/PlatformQuoteKeys and");
    Print(L"      IntermediateCACertStore certificate entries, plus measured-boot log files");
    Print(L"      (all journaled/restored; hardware EK/TPM2/Hello/BitLocker untouched;");
    Print(L"      --skip-tpm opts out; TPM absent/disabled in firmware is a clean no-op).");
    Print(L"  CfgCtl.exe restore");
    Print(L"      Undo values recorded in the journal (no-op when no journal exists).");
    Print(L"  CfgCtl.exe status [--json]");
    Print(L"      Read-only report of current identifiers, journal, gateway neighbor and");
    Print(L"      NDIS cached PermanentAddress residual counts/booleans (never raw MACs).");
    Print(L"  CfgCtl.exe scrub-net [--quiet]");
    Print(L"      Idempotently align IPv4/IPv6 ARP gateway neighbors (route-matched), DHCP gateway");
    Print(L"      MAC/DNS cache, static DNS Domain/SearchList, OneSettings deviceid,");
    Print(L"      NDI NetworkAddress default, DHCPv6 DUID, NetworkList signature MAC/");
    Print(L"      DNS suffix, NIC PnP, GPU VBIOS/registry, CPU, activation/licensing");
    Print(L"      registry caches, disk/volume registry copies/MountedDevices aliases/");
    Print(L"      MountPoints2 and TPM EK/Admin registry caches plus measured-boot");
    Print(L"      logs with the active seed/journal (persistent discovered values");
    Print(L"      write-ahead journaled before mutation; TPM re-scrub only when the");
    Print(L"      journal layer was active; no TPM commands).");
    Print(L"  CfgCtl.exe scrub-oem [--quiet]");
    Print(L"      Idempotently align cached OEM/SMBIOS registry copies and stale UUID keys.");
    Print(L"  CfgCtl.exe selftest");
    Print(L"  CfgCtl.exe version | help");
    Print(L"");
    Print(L"journal: " + std::wstring(kJournalPath));
    Print(L"exit codes: 0 ok, 1 failure, 2 usage, 3 state conflict (journal already present)");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    WSADATA wsa{};
    const bool wsaOk = WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    int exitCode = 0;
    try {
        std::vector<std::wstring> args;
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        if (args.empty() || args[0] == L"help" || args[0] == L"--help" || args[0] == L"-h") {
            PrintHelp();
        } else if (args[0] == L"version" || args[0] == L"--version") {
            Print(L"CfgCtl " + std::wstring(kVersion));
        } else if (args[0] == L"selftest") {
            if (args.size() != 1) throw AppError("selftest takes no arguments", 2);
            exitCode = CmdSelftest();
        } else if (args[0] == L"status") {
            bool asJson = false;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--json") asJson = true;
                else throw AppError("unknown status argument: " + WideToUtf8(args[i]), 2);
            }
            exitCode = CmdStatus(asJson);
        } else if (args[0] == L"apply") {
            ApplyOptions options;
            for (size_t i = 1; i < args.size(); ++i) {
                const std::wstring& arg = args[i];
                if (arg == L"--seed") {
                    if (i + 1 >= args.size()) throw AppError("--seed needs a value", 2);
                    options.seed = args[++i];
                    options.seedGiven = true;
                } else if (arg == L"--seed-stdin") {
                    options.seed = ReadStdinLineWide();
                    options.seedGiven = true;
                } else if (arg == L"--skip-registry") {
                    options.skipRegistry = true;
                } else if (arg == L"--skip-volume") {
                    options.skipVolume = true;
                } else if (arg == L"--skip-gpu") {
                    options.skipGpu = true;
                } else if (arg == L"--skip-diskpnp") {
                    options.skipDiskPnp = true;
                } else if (arg == L"--skip-storagectrl") {
                    options.skipStorageCtrl = true;
                } else if (arg == L"--skip-nicpnp") {
                    options.skipNicPnp = true;
                } else if (arg == L"--skip-arp") {
                    options.skipArp = true;
                } else if (arg == L"--arp-spoof") {
                    options.arpSpoof = true;
                } else if (arg == L"--skip-netprof") {
                    options.skipNetProf = true;
                } else if (arg == L"--skip-tpm") {
                    options.skipTpm = true;
                } else if (arg == L"--skip-spp") {
                    options.skipSpp = true;
                } else if (arg == L"--spp-identifiers") {
                    options.sppIdentifiers = true;
                } else if (arg == L"--product-keys") {
                    options.productKeys = true;
                } else if (arg == L"--spp-tokens") {
                    options.sppTokens = true;
                } else if (arg == L"--skip-msa") {
                    options.skipMsa = true;
                } else if (arg == L"--machine-sid") {
                    options.machineSid = true;
                } else {
                    throw AppError("unknown apply argument: " + WideToUtf8(arg), 2);
                }
            }
            exitCode = CmdApply(options);
        } else if (args[0] == L"restore") {
            if (args.size() != 1) throw AppError("restore takes no arguments", 2);
            exitCode = CmdRestore();
        } else if (args[0] == L"scrub-net") {
            bool quiet = false;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--quiet") quiet = true;
                else throw AppError("unknown scrub-net argument: " + WideToUtf8(args[i]), 2);
            }
            exitCode = CmdScrubNet(quiet);
        } else if (args[0] == L"scrub-oem") {
            bool quiet = false;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--quiet") quiet = true;
                else throw AppError("unknown scrub-oem argument: " + WideToUtf8(args[i]), 2);
            }
            exitCode = CmdScrubOem(quiet);
        } else {
            throw AppError("unknown command: " + WideToUtf8(args[0]) + " (run CfgCtl.exe help)", 2);
        }
    } catch (const AppError& exc) {
        PrintErr(L"error: " + Utf8ToWide(exc.what()));
        exitCode = exc.exitCode;
    } catch (const std::exception& exc) {
        PrintErr(L"error: " + Utf8ToWide(exc.what()));
        exitCode = 1;
    }
    if (wsaOk) WSACleanup();
    return exitCode;
}

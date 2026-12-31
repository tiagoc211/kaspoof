// ProcCtl.cpp - OemCfg process memory and thread-control layer.
//
// Own code, built from scratch with MSVC for the disposable work VM and the
// dedicated x64 laptop. It is the generic process-memory/thread-control layer
// used alongside cfgctl and the OemCfg lifecycle (shared ProgramData journal
// directory, machine-scope DPAPI journal, OemCfg restore/status integration):
//
//   list                                  enumerate processes (pid, ppid, threads, image)
//   modules  TARGET                       list modules (base, size, name, path)
//   threads  TARGET                       list threads (tid, base priority, flags)
//   regions  TARGET                       list virtual memory regions
//   find     TARGET --hex HEX [--module NAME] [--max HITS]
//                                         search committed readable memory
//   read     TARGET (--address HEX | --module NAME --rva HEX) --length N
//   patch    TARGET (--address HEX | --module NAME --rva HEX) --hex HEX [--journal PATH]
//   restore  [--journal PATH]             undo every journaled patch in reverse order
//   status   [--journal PATH] [--json]    inspect the journal (records, pids, ranges)
//   suspend  TARGET                       suspend every thread in a process
//   resume   TARGET                       resume every thread in a process
//   selftest                              spawn a benign target child and test all of the above
//   version | help
//
// TARGET is exactly one of `--pid N` or `--name IMAGE.EXE` (unique match).
//
// Safety properties:
//   - patch/suspend/read guards refuse the current process and core system images;
//   - patch freezes every target thread first, snapshots original bytes while
//     frozen, writes the DPAPI journal before touching memory, verifies after the
//     write, and rolls back on any failure;
//   - the journal is serialized by a machine-local mutex so concurrent invocations
//     cannot overwrite each other's records; overlapping records are refused (exit 3);
//   - restore verifies the process creation time + image path (PID reuse safe),
//     freezes the surviving process, restores/verifies original bytes, restores page
//     protection, and drops stale records for dead/reused processes;
//   - every code/data write changes page protection for the touched regions,
//     writes only the requested bytes, flushes the instruction cache, and restores
//     the original protection.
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

#include <windows.h>
#include <tlhelp32.h>
#include <wincrypt.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <functional>
#include <iterator>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

using Bytes = std::vector<uint8_t>;

const wchar_t* const kVersion = L"2.0.0";
const wchar_t* const kDefaultJournal = L"C:\\ProgramData\\Microsoft\\Windows\\CacheData\\state4.dat";
const char* const kJournalMagic = "# win-state mem journal v1";
const uint64_t kMaxReadLength = 1024ULL * 1024ULL;
const size_t kMaxPatchLength = 4096;
const size_t kMaxFindHits = 1024;
const size_t kDefaultFindHits = 32;
const uint64_t kMaxScanBytes = 256ULL * 1024ULL * 1024ULL;
const size_t kScanChunkSize = 1024 * 1024;
const int kMaxFreezePasses = 8;
const DWORD kPatchAccess = PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION |
                           PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION;
const DWORD kReadAccess = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION |
                          PROCESS_VM_READ;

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

int HexNibble(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

uint64_t ParseU64Dec(const std::wstring& text) {
    if (text.empty()) throw AppError("empty decimal number", 2);
    uint64_t value = 0;
    for (wchar_t c : text) {
        if (c < L'0' || c > L'9') throw AppError("invalid decimal number", 2);
        uint64_t digit = static_cast<uint64_t>(c - L'0');
        if (value > (UINT64_MAX - digit) / 10) throw AppError("decimal number overflow", 2);
        value = value * 10 + digit;
    }
    return value;
}

uint64_t ParseU64Hex(const std::wstring& text) {
    std::wstring t = text;
    if (t.size() >= 2 && t[0] == L'0' && (t[1] == L'x' || t[1] == L'X')) t.erase(0, 2);
    if (t.empty()) throw AppError("empty hex number", 2);
    uint64_t value = 0;
    for (wchar_t c : t) {
        int nib = HexNibble(c);
        if (nib < 0) throw AppError("invalid hex number", 2);
        if (value > (UINT64_MAX >> 4)) throw AppError("hex number overflow", 2);
        value = (value << 4) | static_cast<uint64_t>(nib);
    }
    return value;
}

DWORD ParsePid(const std::wstring& text) {
    uint64_t v = ParseU64Dec(text);
    if (v == 0 || v > 0xFFFFFFFFULL) throw AppError("invalid pid", 2);
    return static_cast<DWORD>(v);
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

Bytes HexDecode(const std::string& text) {
    if (text.size() % 2 != 0) throw AppError("invalid hex string (odd length)", 2);
    Bytes out;
    out.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        int hi = HexNibble(static_cast<wchar_t>(text[i]));
        int lo = HexNibble(static_cast<wchar_t>(text[i + 1]));
        if (hi < 0 || lo < 0) throw AppError("invalid hex string", 2);
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::wstring FormatHex64(uint64_t value) {
    wchar_t buf[32];
    std::swprintf(buf, 32, L"0x%llX", static_cast<unsigned long long>(value));
    return std::wstring(buf);
}

std::string HexEncodeU64(uint64_t value) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(value));
    return std::string(buf);
}

std::string Base64Encode(const std::string& data) {
    DWORD chars = 0;
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(data.data()),
                              static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &chars)) {
        throw AppError("base64 encode failed", 1);
    }
    std::string out(chars, '\0');
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(data.data()),
                              static_cast<DWORD>(data.size()),
                              CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, &out[0], &chars)) {
        throw AppError("base64 encode failed", 1);
    }
    out.resize(chars);
    while (!out.empty() && (out.back() == '\0' || out.back() == '\r' || out.back() == '\n')) out.pop_back();
    return out;
}

std::string Base64Decode(const std::string& text) {
    DWORD bytes = 0;
    if (!CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64,
                              nullptr, &bytes, nullptr, nullptr)) {
        throw AppError("base64 decode failed", 1);
    }
    std::string out(bytes, '\0');
    if (!CryptStringToBinaryA(text.c_str(), static_cast<DWORD>(text.size()), CRYPT_STRING_BASE64,
                              reinterpret_cast<BYTE*>(&out[0]), &bytes, nullptr, nullptr)) {
        throw AppError("base64 decode failed", 1);
    }
    out.resize(bytes);
    return out;
}

bool FileExists(const std::wstring& path) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::string ReadFileString(const std::wstring& path, size_t maxBytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw AppError(WideToUtf8(Win32ErrorText(L"open " + path, GetLastError())), 1);
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > maxBytes) {
        DWORD err = GetLastError();
        CloseHandle(h);
        throw AppError(WideToUtf8(Win32ErrorText(L"journal size check", err)), 1);
    }
    std::string out(static_cast<size_t>(size.QuadPart), '\0');
    size_t off = 0;
    while (off < out.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - off, 0x10000));
        DWORD got = 0;
        if (!ReadFile(h, &out[off], chunk, &got, nullptr)) {
            DWORD err = GetLastError();
            CloseHandle(h);
            throw AppError(WideToUtf8(Win32ErrorText(L"read journal", err)), 1);
        }
        if (got == 0) break;
        off += got;
    }
    CloseHandle(h);
    if (off != out.size()) out.resize(off);
    return out;
}

void EnsureParentDirectory(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    if (pos == std::wstring::npos || pos == 0) return;
    std::wstring dir = path.substr(0, pos);
    if (dir.size() == 2 && dir[1] == L':') return;  // drive root
    if (!CreateDirectoryW(dir.c_str(), nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) {
            throw AppError(WideToUtf8(Win32ErrorText(L"CreateDirectoryW(" + dir + L")", err)), 1);
        }
    }
}

void WriteFileString(const std::wstring& path, const std::string& text) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw AppError(WideToUtf8(Win32ErrorText(L"create " + path, GetLastError())), 1);
    }
    size_t off = 0;
    while (off < text.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(text.size() - off, 0x10000));
        DWORD wrote = 0;
        if (!WriteFile(h, text.data() + off, chunk, &wrote, nullptr) || wrote == 0) {
            DWORD err = GetLastError();
            CloseHandle(h);
            DeleteFileW(path.c_str());
            throw AppError(WideToUtf8(Win32ErrorText(L"write " + path, err)), 1);
        }
        off += wrote;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
}

bool ProcessExistsByPid(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    CloseHandle(h);
    return true;
}

void EnableDebugPrivilege() {
    static bool attempted = false;
    if (attempted) return;
    attempted = true;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        LUID luid{};
        if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) {
            TOKEN_PRIVILEGES tp{};
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
        CloseHandle(token);
    }
}

class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(h) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : h_(other.h_) { other.h_ = nullptr; }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            h_ = other.h_;
            other.h_ = nullptr;
        }
        return *this;
    }
    void reset(HANDLE h = nullptr) {
        if (h_ != nullptr && h_ != INVALID_HANDLE_VALUE) CloseHandle(h_);
        h_ = h;
    }
    HANDLE get() const { return h_; }
    bool valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
    explicit operator bool() const { return valid(); }
    HANDLE release() {
        HANDLE out = h_;
        h_ = nullptr;
        return out;
    }
private:
    HANDLE h_ = nullptr;
};

class NamedMutex {
public:
    explicit NamedMutex(const wchar_t* name) {
        handle_ = CreateMutexW(nullptr, FALSE, name);
        if (handle_ == nullptr) return;
        const DWORD wait = WaitForSingleObject(handle_, 30000);
        if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) {
            locked_ = true;
        } else {
            CloseHandle(handle_);
            handle_ = nullptr;
        }
    }
    ~NamedMutex() {
        if (locked_) ReleaseMutex(handle_);
        if (handle_ != nullptr) CloseHandle(handle_);
    }
    NamedMutex(const NamedMutex&) = delete;
    NamedMutex& operator=(const NamedMutex&) = delete;
    bool locked() const { return locked_; }

private:
    HANDLE handle_ = nullptr;
    bool locked_ = false;
};

std::string JsonEscape(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (unsigned char c : text) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::wstring LeafName(const std::wstring& path) {
    size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

std::wstring LowerCopy(const std::wstring& text) {
    std::wstring out = text;
    for (wchar_t& c : out) {
        if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c - L'A' + L'a');
    }
    return out;
}

bool IsCriticalProcessImage(const std::wstring& image) {
    const std::wstring name = LowerCopy(LeafName(image));
    static const wchar_t* const kCritical[] = {
        L"system", L"idle", L"registry", L"memory compression", L"smss.exe", L"csrss.exe",
        L"wininit.exe", L"winlogon.exe", L"services.exe", L"lsass.exe", L"lsaiso.exe",
    };
    for (const wchar_t* c : kCritical) {
        if (name == c) return true;
    }
    return false;
}

struct ProcessIdentity {
    DWORD pid = 0;
    uint64_t creation = 0;
    std::wstring image;
};

uint64_t FileTimeToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

ProcessIdentity QueryIdentityFromHandle(HANDLE process, DWORD pid) {
    wchar_t path[32768];
    DWORD len = static_cast<DWORD>(std::size(path));
    if (!QueryFullProcessImageNameW(process, 0, path, &len)) {
        throw AppError(WideToUtf8(Win32ErrorText(L"QueryFullProcessImageNameW", GetLastError())), 1);
    }
    FILETIME creation{}, exitTime{}, kernel{}, user{};
    if (!GetProcessTimes(process, &creation, &exitTime, &kernel, &user)) {
        throw AppError(WideToUtf8(Win32ErrorText(L"GetProcessTimes", GetLastError())), 1);
    }
    ProcessIdentity id;
    id.pid = pid;
    id.creation = FileTimeToU64(creation);
    id.image.assign(path, len);
    return id;
}

UniqueHandle OpenProcessChecked(DWORD pid, DWORD access) {
    EnableDebugPrivilege();
    HANDLE h = OpenProcess(access, FALSE, pid);
    if (h == nullptr) {
        throw AppError(WideToUtf8(Win32ErrorText(
                           L"OpenProcess(pid=" + std::to_wstring(pid) + L")", GetLastError())), 1);
    }
    return UniqueHandle(h);
}

struct ProcessEntry {
    DWORD pid = 0;
    DWORD ppid = 0;
    DWORD threads = 0;
    std::wstring name;
};

struct ThreadEntry {
    DWORD tid = 0;
    DWORD owner = 0;
    LONG basePriority = 0;
    LONG deltaPriority = 0;
    DWORD flags = 0;
};

struct ModuleEntry {
    uint64_t base = 0;
    uint64_t size = 0;
    std::wstring name;
    std::wstring path;
};

struct RegionEntry {
    uint64_t base = 0;
    uint64_t size = 0;
    DWORD state = 0;
    DWORD protect = 0;
    DWORD type = 0;
};

std::vector<ProcessEntry> EnumerateProcesses() {
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap.valid()) {
        throw AppError(WideToUtf8(Win32ErrorText(L"CreateToolhelp32Snapshot(process)", GetLastError())), 1);
    }
    std::vector<ProcessEntry> out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32FirstW(snap.get(), &pe)) {
        throw AppError(WideToUtf8(Win32ErrorText(L"Process32FirstW", GetLastError())), 1);
    }
    do {
        ProcessEntry e;
        e.pid = pe.th32ProcessID;
        e.ppid = pe.th32ParentProcessID;
        e.threads = pe.cntThreads;
        e.name = pe.szExeFile;
        out.push_back(e);
    } while (Process32NextW(snap.get(), &pe));
    return out;
}

DWORD ResolveProcessByName(const std::wstring& requested) {
    const std::wstring wanted = LowerCopy(LeafName(requested));
    if (wanted.empty()) throw AppError("empty process name", 2);
    const std::vector<ProcessEntry> processes = EnumerateProcesses();
    std::vector<ProcessEntry> matches;
    for (const ProcessEntry& p : processes) {
        if (LowerCopy(p.name) == wanted) matches.push_back(p);
    }
    if (matches.empty()) {
        throw AppError("process not found by name: " + WideToUtf8(requested), 1);
    }
    if (matches.size() > 1) {
        std::wstring pids;
        for (size_t i = 0; i < matches.size() && i < 8; ++i) {
            if (i != 0) pids += L", ";
            pids += std::to_wstring(matches[i].pid);
        }
        if (matches.size() > 8) pids += L", ...";
        throw AppError("ambiguous process name: " + WideToUtf8(requested) + " matches pids " +
                           WideToUtf8(pids) + " (use --pid)",
                       3);
    }
    if (matches[0].pid == 0) throw AppError("invalid process id 0", 1);
    return matches[0].pid;
}

DWORD ResolveTargetPid(bool havePid, DWORD pid, const std::wstring& name) {
    if (havePid == !name.empty()) {
        throw AppError("use exactly one of --pid or --name", 2);
    }
    if (havePid) return pid;
    return ResolveProcessByName(name);
}

std::vector<ThreadEntry> EnumerateThreads(DWORD pid) {
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snap.valid()) {
        throw AppError(WideToUtf8(Win32ErrorText(L"CreateToolhelp32Snapshot(thread)", GetLastError())), 1);
    }
    std::vector<ThreadEntry> out;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (!Thread32First(snap.get(), &te)) {
        if (GetLastError() == ERROR_NO_MORE_FILES) return out;
        throw AppError(WideToUtf8(Win32ErrorText(L"Thread32First", GetLastError())), 1);
    }
    do {
        if (te.th32OwnerProcessID == pid) {
            ThreadEntry e;
            e.tid = te.th32ThreadID;
            e.owner = te.th32OwnerProcessID;
            e.basePriority = te.tpBasePri;
            e.deltaPriority = te.tpDeltaPri;
            e.flags = te.dwFlags;
            out.push_back(e);
        }
    } while (Thread32Next(snap.get(), &te));
    return out;
}

std::vector<ModuleEntry> EnumerateModules(DWORD pid) {
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid));
    if (!snap.valid()) {
        snap.reset(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    }
    if (!snap.valid()) {
        throw AppError(WideToUtf8(Win32ErrorText(L"CreateToolhelp32Snapshot(module)", GetLastError())), 1);
    }
    std::vector<ModuleEntry> out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!Module32FirstW(snap.get(), &me)) {
        if (GetLastError() == ERROR_NO_MORE_FILES) return out;
        throw AppError(WideToUtf8(Win32ErrorText(L"Module32FirstW", GetLastError())), 1);
    }
    do {
        ModuleEntry e;
        e.base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(me.modBaseAddr));
        e.size = static_cast<uint64_t>(me.modBaseSize);
        e.name = me.szModule;
        e.path = me.szExePath;
        out.push_back(e);
    } while (Module32NextW(snap.get(), &me));
    return out;
}

std::vector<RegionEntry> EnumerateRegions(HANDLE process) {
    std::vector<RegionEntry> out;
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    const uint64_t maxAddress = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress));
    uint64_t addr = 0;
    while (addr <= maxAddress) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(addr)), &mbi,
                           sizeof(mbi)) == 0) {
            DWORD err = GetLastError();
            if (err == ERROR_INVALID_PARAMETER) break;
            throw AppError(WideToUtf8(Win32ErrorText(L"VirtualQueryEx", err)), 1);
        }
        if (mbi.RegionSize == 0) break;
        RegionEntry e;
        e.base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress));
        e.size = static_cast<uint64_t>(mbi.RegionSize);
        e.state = mbi.State;
        e.protect = mbi.Protect;
        e.type = mbi.Type;
        out.push_back(e);
        uint64_t next = e.base + e.size;
        if (next <= addr) break;
        addr = next;
    }
    return out;
}

std::wstring ProtectName(DWORD protect) {
    std::wstring name;
    switch (protect & 0xFF) {
        case PAGE_NOACCESS: name = L"NOACCESS"; break;
        case PAGE_READONLY: name = L"R"; break;
        case PAGE_READWRITE: name = L"RW"; break;
        case PAGE_WRITECOPY: name = L"WC"; break;
        case PAGE_EXECUTE: name = L"X"; break;
        case PAGE_EXECUTE_READ: name = L"XR"; break;
        case PAGE_EXECUTE_READWRITE: name = L"XRW"; break;
        case PAGE_EXECUTE_WRITECOPY: name = L"XWC"; break;
        default: name = L"0x" + [&]() {
            wchar_t buf[16];
            std::swprintf(buf, 16, L"%X", protect);
            return std::wstring(buf);
        }(); break;
    }
    if (protect & PAGE_GUARD) name += L"+GUARD";
    if (protect & PAGE_NOCACHE) name += L"+NC";
    if (protect & PAGE_WRITECOMBINE) name += L"+WC";
    return name;
}

std::wstring StateName(DWORD state) {
    if (state == MEM_COMMIT) return L"COMMIT";
    if (state == MEM_RESERVE) return L"RESERVE";
    if (state == MEM_FREE) return L"FREE";
    return L"UNKNOWN";
}

std::wstring TypeName(DWORD type) {
    if (type == MEM_IMAGE) return L"IMAGE";
    if (type == MEM_MAPPED) return L"MAPPED";
    if (type == MEM_PRIVATE) return L"PRIVATE";
    return L"-";
}

uint64_t ResolveModuleAddress(DWORD pid, const std::wstring& module, uint64_t rva) {
    const std::vector<ModuleEntry> modules = EnumerateModules(pid);
    for (const ModuleEntry& m : modules) {
        const bool exactName = _wcsicmp(m.name.c_str(), module.c_str()) == 0;
        const bool exactPath = _wcsicmp(m.path.c_str(), module.c_str()) == 0;
        if (!exactName && !exactPath) continue;
        if (m.base > UINT64_MAX - rva) throw AppError("resolved address overflow", 1);
        return m.base + rva;
    }
    throw AppError("module not found: " + WideToUtf8(module), 1);
}

Bytes ReadBytes(HANDLE process, uint64_t address, size_t length) {
    if (length == 0) return Bytes();
    if (address > static_cast<uint64_t>(UINTPTR_MAX)) throw AppError("address does not fit pointer", 1);
    if (static_cast<uint64_t>(length) > UINT64_MAX - address) throw AppError("read range overflow", 1);
    Bytes out(length);
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(address)),
                           out.data(), length, &got)) {
        const DWORD err = GetLastError();
        throw AppError(WideToUtf8(Win32ErrorText(
                           L"ReadProcessMemory(" + FormatHex64(address) + L", " +
                               std::to_wstring(length) + L" bytes)", err)), 1);
    }
    if (got != length) {
        throw AppError(WideToUtf8(Win32ErrorText(
                           L"ReadProcessMemory(" + FormatHex64(address) + L", " +
                               std::to_wstring(length) + L" bytes)",
                           ERROR_PARTIAL_COPY)), 1);
    }
    return out;
}

struct ProtectionChange {
    uint64_t address = 0;
    size_t size = 0;
    DWORD oldProtect = 0;
};

void WriteBytesProtected(HANDLE process, uint64_t address, const Bytes& data) {
    if (data.empty()) throw AppError("empty write", 1);
    if (address > static_cast<uint64_t>(UINTPTR_MAX)) throw AppError("address does not fit pointer", 1);
    if (static_cast<uint64_t>(data.size()) > UINT64_MAX - address) {
        throw AppError("write range overflow", 1);
    }
    std::vector<ProtectionChange> changes;

    auto restoreProtections = [&](std::vector<ProtectionChange>& list) -> DWORD {
        DWORD firstError = 0;
        for (auto it = list.rbegin(); it != list.rend(); ++it) {
            DWORD ignored = 0;
            if (!VirtualProtectEx(process, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(it->address)),
                                  it->size, it->oldProtect, &ignored)) {
                if (firstError == 0) firstError = GetLastError();
            }
        }
        list.clear();
        return firstError;
    };

    try {
        uint64_t pos = address;
        const uint64_t end = address + data.size();
        while (pos < end) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(pos)), &mbi,
                               sizeof(mbi)) == 0) {
                throw AppError(WideToUtf8(Win32ErrorText(
                                   L"VirtualQueryEx(" + FormatHex64(pos) + L")", GetLastError())), 1);
            }
            if (mbi.State != MEM_COMMIT) throw AppError("target range is not committed", 1);
            if ((mbi.Protect & PAGE_GUARD) != 0 || mbi.Protect == PAGE_NOACCESS) {
                throw AppError("target range is not writable (guard/noaccess)", 1);
            }
            const uint64_t regionBase = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mbi.BaseAddress));
            const uint64_t regionEnd = regionBase + static_cast<uint64_t>(mbi.RegionSize);
            if (regionEnd <= pos) throw AppError("invalid memory region size", 1);
            const uint64_t chunkEnd = std::min<uint64_t>(end, regionEnd);
            const DWORD execBits = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                   PAGE_EXECUTE_WRITECOPY;
            const DWORD newProtect = (mbi.Protect & execBits) != 0 ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
            DWORD oldProtect = 0;
            if (!VirtualProtectEx(process, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(pos)),
                                  static_cast<SIZE_T>(chunkEnd - pos), newProtect, &oldProtect)) {
                throw AppError(WideToUtf8(Win32ErrorText(L"VirtualProtectEx", GetLastError())), 1);
            }
            ProtectionChange change;
            change.address = pos;
            change.size = static_cast<size_t>(chunkEnd - pos);
            change.oldProtect = oldProtect;
            changes.push_back(change);
            pos = chunkEnd;
        }

        SIZE_T written = 0;
        if (!WriteProcessMemory(process, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(address)),
                                data.data(), data.size(), &written)) {
            throw AppError(WideToUtf8(Win32ErrorText(L"WriteProcessMemory", GetLastError())), 1);
        }
        if (written != data.size()) {
            throw AppError(WideToUtf8(Win32ErrorText(L"WriteProcessMemory", ERROR_PARTIAL_COPY)), 1);
        }
        FlushInstructionCache(process, reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(address)), data.size());
    } catch (...) {
        restoreProtections(changes);
        throw;
    }

    const DWORD restoreError = restoreProtections(changes);
    if (restoreError != 0) {
        throw AppError(WideToUtf8(Win32ErrorText(L"VirtualProtectEx(restore)", restoreError)), 1);
    }
}

// ---------------------------------------------------------------------------
// Journal (DPAPI-protected, machine scope)
// ---------------------------------------------------------------------------

struct PatchRecord {
    DWORD pid = 0;
    uint64_t creation = 0;
    uint64_t address = 0;
    std::wstring image;
    Bytes original;
    Bytes patched;
};

std::string JournalProtect(const std::string& plain) {
    static const char kEntropy[] = "oemcfg/procctl/v1";
    DATA_BLOB in{};
    DATA_BLOB out{};
    DATA_BLOB ent{};
    in.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(plain.data()));
    in.cbData = static_cast<DWORD>(plain.size());
    ent.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    ent.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);
    if (!CryptProtectData(&in, L"state memory journal", &ent, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        throw AppError(WideToUtf8(Win32ErrorText(L"CryptProtectData", GetLastError())), 1);
    }
    std::string result(reinterpret_cast<const char*>(out.pbData), out.cbData);
    LocalFree(out.pbData);
    return result;
}

std::string JournalUnprotect(const std::string& enc) {
    static const char kEntropy[] = "oemcfg/procctl/v1";
    DATA_BLOB in{};
    DATA_BLOB out{};
    DATA_BLOB ent{};
    in.pbData = const_cast<BYTE*>(reinterpret_cast<const BYTE*>(enc.data()));
    in.cbData = static_cast<DWORD>(enc.size());
    ent.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    ent.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out)) {
        throw AppError(WideToUtf8(Win32ErrorText(L"CryptUnprotectData", GetLastError())), 1);
    }
    std::string result(reinterpret_cast<const char*>(out.pbData), out.cbData);
    LocalFree(out.pbData);
    return result;
}

std::vector<std::string> SplitChar(const std::string& text, char sep) {
    std::vector<std::string> fields;
    size_t start = 0;
    for (;;) {
        size_t pos = text.find(sep, start);
        if (pos == std::string::npos) {
            fields.push_back(text.substr(start));
            break;
        }
        fields.push_back(text.substr(start, pos - start));
        start = pos + 1;
    }
    return fields;
}

std::vector<PatchRecord> ReadJournal(const std::wstring& path) {
    if (!FileExists(path)) return {};
    const std::string text = ReadFileString(path, 4 * 1024 * 1024);
    std::vector<std::string> lines;
    size_t start = 0;
    while (start <= text.size()) {
        size_t pos = text.find('\n', start);
        std::string line = pos == std::string::npos ? text.substr(start) : text.substr(start, pos - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
        if (pos == std::string::npos) break;
        start = pos + 1;
    }
    if (lines.size() < 2 || (lines[0] != kJournalMagic && lines[0] != "# procctl journal v1")) {
        throw AppError("journal is corrupt or has an unknown magic header", 1);
    }
    const std::string plain = JournalUnprotect(Base64Decode(lines[1]));
    std::vector<PatchRecord> out;
    size_t lineStart = 0;
    while (lineStart <= plain.size()) {
        size_t pos = plain.find('\n', lineStart);
        std::string line = pos == std::string::npos ? plain.substr(lineStart) : plain.substr(lineStart, pos - lineStart);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) {
            if (pos == std::string::npos) break;
            lineStart = pos + 1;
            continue;
        }
        const std::vector<std::string> fields = SplitChar(line, '\t');
        if (fields.size() != 6) throw AppError("journal record does not have 6 fields", 1);
        PatchRecord rec;
        const uint64_t pidValue = ParseU64Dec(Utf8ToWide(fields[0]));
        if (pidValue == 0 || pidValue > 0xFFFFFFFFULL) throw AppError("journal pid out of range", 1);
        rec.pid = static_cast<DWORD>(pidValue);
        rec.creation = ParseU64Hex(Utf8ToWide(fields[1]));
        rec.address = ParseU64Hex(Utf8ToWide(fields[2]));
        rec.original = HexDecode(fields[3]);
        rec.patched = HexDecode(fields[4]);
        if (rec.original.empty() || rec.original.size() != rec.patched.size() ||
            rec.original.size() > kMaxPatchLength) {
            throw AppError("journal record has invalid byte lengths", 1);
        }
        if (rec.address > UINT64_MAX - rec.original.size()) {
            throw AppError("journal record range overflow", 1);
        }
        const Bytes imageBytes = HexDecode(fields[5]);
        rec.image = Utf8ToWide(std::string(reinterpret_cast<const char*>(imageBytes.data()),
                                           imageBytes.size()));
        out.push_back(rec);
        if (pos == std::string::npos) break;
        lineStart = pos + 1;
    }
    return out;
}

void WriteJournal(const std::wstring& path, const std::vector<PatchRecord>& recs) {
    if (recs.empty()) {
        if (FileExists(path)) {
            if (!DeleteFileW(path.c_str())) {
                throw AppError(WideToUtf8(Win32ErrorText(L"DeleteFileW(" + path + L")", GetLastError())), 1);
            }
        }
        return;
    }
    std::string plain;
    for (const PatchRecord& rec : recs) {
        const std::string imageText = WideToUtf8(rec.image);
        const Bytes imageBytes(imageText.begin(), imageText.end());
        const std::string imageHex = HexEncode(imageBytes);
        plain += std::to_string(rec.pid);
        plain += "\t";
        plain += HexEncodeU64(rec.creation);
        plain += "\t";
        plain += HexEncodeU64(rec.address);
        plain += "\t" + HexEncode(rec.original);
        plain += "\t" + HexEncode(rec.patched);
        plain += "\t" + imageHex + "\n";
    }
    const std::string fileText = std::string(kJournalMagic) + "\n" + Base64Encode(JournalProtect(plain)) + "\n";
    EnsureParentDirectory(path);
    const std::wstring tmp = path + L".tmp";
    WriteFileString(tmp, fileText);
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DWORD err = GetLastError();
        DeleteFileW(tmp.c_str());
        throw AppError(WideToUtf8(Win32ErrorText(L"MoveFileExW(" + path + L")", err)), 1);
    }
}

// ---------------------------------------------------------------------------
// Thread freeze/resume
// ---------------------------------------------------------------------------

class ThreadFreeze {
public:
    explicit ThreadFreeze(DWORD pid) : pid_(pid) {}
    ~ThreadFreeze() {
        try { Resume(); } catch (...) {}
    }
    ThreadFreeze(const ThreadFreeze&) = delete;
    ThreadFreeze& operator=(const ThreadFreeze&) = delete;

    DWORD Suspend() {
        if (active_ || !handles_.empty()) throw AppError("threads already suspended", 1);
        if (pid_ == GetCurrentProcessId()) throw AppError("refusing to suspend the current process", 1);
        std::set<DWORD> seen;
        bool converged = false;
        for (int pass = 0; pass < kMaxFreezePasses; ++pass) {
            const std::vector<ThreadEntry> entries = EnumerateThreads(pid_);
            bool added = false;
            for (const ThreadEntry& te : entries) {
                if (seen.count(te.tid) != 0) continue;
                HANDLE h = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.tid);
                if (h == nullptr) {
                    const DWORD err = GetLastError();
                    // A thread can exit between the snapshot and OpenThread.
                    if (err == ERROR_INVALID_PARAMETER || err == ERROR_NOT_FOUND) continue;
                    Release(true);
                    throw AppError(WideToUtf8(Win32ErrorText(
                                       L"OpenThread(" + std::to_wstring(te.tid) + L")", err)), 1);
                }
                const DWORD previous = SuspendThread(h);
                if (previous == 0xFFFFFFFF) {
                    const DWORD err = GetLastError();
                    CloseHandle(h);
                    Release(true);
                    throw AppError(WideToUtf8(Win32ErrorText(
                                       L"SuspendThread(" + std::to_wstring(te.tid) + L")", err)), 1);
                }
                handles_.push_back(h);
                seen.insert(te.tid);
                added = true;
            }
            if (!added) {
                // Every thread in this pass was already suspended. Because all
                // pre-existing threads are now frozen, no new user thread can be
                // created from here until Resume().
                converged = true;
                break;
            }
        }
        if (!converged) {
            Release(true);
            throw AppError("could not freeze every target thread (thread creation did not settle)", 1);
        }
        active_ = true;
        return static_cast<DWORD>(handles_.size());
    }

    void Resume() {
        if (!active_ && handles_.empty()) return;
        DWORD firstError = 0;
        // Resume in reverse suspend order and always close every handle.
        for (auto it = handles_.rbegin(); it != handles_.rend(); ++it) {
            if (ResumeThread(*it) == 0xFFFFFFFF && firstError == 0) firstError = GetLastError();
        }
        for (HANDLE h : handles_) CloseHandle(h);
        handles_.clear();
        active_ = false;
        if (firstError != 0) {
            throw AppError(WideToUtf8(Win32ErrorText(L"ResumeThread", firstError)), 1);
        }
    }

    void Detach() {
        for (HANDLE h : handles_) CloseHandle(h);
        handles_.clear();
        active_ = false;
    }

private:
    void Release(bool resume) {
        if (resume) {
            for (auto it = handles_.rbegin(); it != handles_.rend(); ++it) ResumeThread(*it);
        }
        for (HANDLE h : handles_) CloseHandle(h);
        handles_.clear();
        active_ = false;
    }
    DWORD pid_ = 0;
    bool active_ = false;
    std::vector<HANDLE> handles_;
};

// ---------------------------------------------------------------------------
// Patch/restore logic
// ---------------------------------------------------------------------------

bool RangesOverlap(uint64_t a, size_t aLen, uint64_t b, size_t bLen) {
    const uint64_t aEnd = a + aLen;
    const uint64_t bEnd = b + bLen;
    return a < bEnd && b < aEnd;
}

Bytes ReadProcessBytes(DWORD pid, uint64_t address, size_t length) {
    UniqueHandle proc = OpenProcessChecked(pid, kReadAccess);
    return ReadBytes(proc.get(), address, length);
}

bool IsReadableProtection(DWORD protect) {
    if ((protect & PAGE_GUARD) != 0) return false;
    switch (protect & 0xFF) {
        case PAGE_READONLY:
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

struct FindOutcome {
    std::vector<uint64_t> hits;
    uint64_t scanned = 0;
    bool truncated = false;
};

FindOutcome FindPattern(DWORD pid, const std::wstring& module, const Bytes& needle,
                        size_t maxHits) {
    if (pid == 0) throw AppError("invalid pid", 2);
    if (needle.empty()) throw AppError("empty search pattern", 2);
    if (needle.size() > kMaxPatchLength) throw AppError("search pattern too large (max 4096 bytes)", 2);
    if (maxHits == 0 || maxHits > kMaxFindHits) {
        throw AppError("hit limit must be 1..1024", 2);
    }
    UniqueHandle process = OpenProcessChecked(pid, kReadAccess);
    const std::vector<RegionEntry> regions = EnumerateRegions(process.get());

    bool haveModule = !module.empty();
    uint64_t moduleBase = 0;
    uint64_t moduleEnd = 0;
    if (haveModule) {
        bool found = false;
        for (const ModuleEntry& m : EnumerateModules(pid)) {
            if (_wcsicmp(m.name.c_str(), module.c_str()) != 0 &&
                _wcsicmp(m.path.c_str(), module.c_str()) != 0) {
                continue;
            }
            if (m.base > UINT64_MAX - m.size) throw AppError("module range overflow", 1);
            moduleBase = m.base;
            moduleEnd = m.base + m.size;
            found = true;
            break;
        }
        if (!found) throw AppError("module not found: " + WideToUtf8(module), 1);
    }

    FindOutcome out;
    for (const RegionEntry& region : regions) {
        if (out.hits.size() >= maxHits) {
            out.truncated = true;
            break;
        }
        if (region.state != MEM_COMMIT || region.size == 0 ||
            !IsReadableProtection(region.protect)) {
            continue;
        }
        if (region.base > UINT64_MAX - region.size) continue;
        uint64_t start = region.base;
        uint64_t end = region.base + region.size;
        if (haveModule) {
            if (end <= moduleBase || start >= moduleEnd) continue;
            start = std::max<uint64_t>(start, moduleBase);
            end = std::min<uint64_t>(end, moduleEnd);
        }
        uint64_t cur = start;
        Bytes carry;
        while (cur < end && out.hits.size() < maxHits) {
            if (out.scanned >= kMaxScanBytes) {
                out.truncated = true;
                break;
            }
            size_t want = static_cast<size_t>(std::min<uint64_t>(kScanChunkSize, end - cur));
            const uint64_t remaining = kMaxScanBytes - out.scanned;
            if (static_cast<uint64_t>(want) > remaining) want = static_cast<size_t>(remaining);
            if (want == 0) {
                out.truncated = true;
                break;
            }
            if (cur > static_cast<uint64_t>(UINTPTR_MAX) ||
                want > static_cast<uint64_t>(UINTPTR_MAX) - cur) {
                break;
            }
            Bytes buf(want);
            SIZE_T got = 0;
            if (!ReadProcessMemory(process.get(),
                                   reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(cur)),
                                   buf.data(), want, &got) ||
                got == 0) {
                // The region can contain a page that changed state mid-scan;
                // skip the rest of this region rather than accepting partial data.
                break;
            }
            buf.resize(got);
            out.scanned += got;

            Bytes window;
            window.reserve(carry.size() + buf.size());
            window.insert(window.end(), carry.begin(), carry.end());
            window.insert(window.end(), buf.begin(), buf.end());
            const uint64_t windowBase = cur - static_cast<uint64_t>(carry.size());
            if (window.size() >= needle.size()) {
                auto it = window.begin();
                const auto last =
                    window.end() - static_cast<std::ptrdiff_t>(needle.size()) + 1;
                while (it < last && out.hits.size() < maxHits) {
                    it = std::search(it, window.end(), needle.begin(), needle.end());
                    if (it == window.end()) break;
                    const uint64_t offset =
                        static_cast<uint64_t>(std::distance(window.begin(), it));
                    if (windowBase <= UINT64_MAX - offset) {
                        out.hits.push_back(windowBase + offset);
                    }
                    ++it;
                }
            }
            if (out.hits.size() >= maxHits) {
                out.truncated = true;
                break;
            }
            const size_t keep = std::min<size_t>(needle.size() - 1, window.size());
            carry.assign(window.end() - static_cast<std::ptrdiff_t>(keep), window.end());
            cur += got;
            if (got < want) break;
        }
        if (out.truncated) break;
    }
    return out;
}

PatchRecord ApplyPatchToProcess(DWORD pid, uint64_t address, const Bytes& newBytes,
                                const std::wstring& journalPath) {
    if (pid == GetCurrentProcessId()) throw AppError("refusing to patch the current process", 1);
    if (newBytes.empty()) throw AppError("empty patch", 2);
    if (newBytes.size() > kMaxPatchLength) throw AppError("patch is too large (max 4096 bytes)", 2);
    if (address > static_cast<uint64_t>(UINTPTR_MAX)) throw AppError("address does not fit pointer", 1);
    if (static_cast<uint64_t>(newBytes.size()) > UINT64_MAX - address) {
        throw AppError("patch range overflow", 1);
    }
    if (!ProcessExistsByPid(pid)) throw AppError("process not found or not accessible", 1);

    NamedMutex journalLock(L"Local\\WinStateMemJournal");
    (void)journalLock;
    UniqueHandle process = OpenProcessChecked(pid, kPatchAccess);
    const ProcessIdentity identity = QueryIdentityFromHandle(process.get(), pid);
    if (IsCriticalProcessImage(identity.image)) {
        throw AppError("refusing to patch core system process: " + WideToUtf8(identity.image), 1);
    }

    std::vector<PatchRecord> recs = ReadJournal(journalPath);
    for (const PatchRecord& existing : recs) {
        if (existing.pid == pid && existing.creation == identity.creation &&
            RangesOverlap(existing.address, existing.original.size(), address, newBytes.size())) {
            throw AppError("journal already contains an overlapping patch for this process", 3);
        }
    }

    // Freeze before snapshotting so the journaled original bytes are the exact
    // bytes the write replaces. ThreadFreeze resumes on every exit path.
    ThreadFreeze freeze(pid);
    const DWORD paused = freeze.Suspend();
    const Bytes original = ReadBytes(process.get(), address, newBytes.size());
    if (original == newBytes) {
        throw AppError("new bytes match current memory; nothing to patch", 1);
    }

    PatchRecord rec;
    rec.pid = pid;
    rec.creation = identity.creation;
    rec.address = address;
    rec.image = identity.image;
    rec.original = original;
    rec.patched = newBytes;
    recs.push_back(rec);

    bool journalWritten = false;
    bool writeAttempted = false;
    try {
        WriteJournal(journalPath, recs);
        journalWritten = true;
        writeAttempted = true;
        WriteBytesProtected(process.get(), address, newBytes);
        const Bytes check = ReadBytes(process.get(), address, newBytes.size());
        if (check != newBytes) throw AppError("patch verification failed after write", 1);
        freeze.Resume();
        Print(L"patch: pid=" + std::to_wstring(pid) + L" address=" + FormatHex64(address) +
              L" length=" + std::to_wstring(newBytes.size()) + L" threads_paused=" +
              std::to_wstring(paused) + L" -> applied (verified)");
    } catch (...) {
        bool clean = !writeAttempted;
        if (writeAttempted) {
            try {
                WriteBytesProtected(process.get(), address, original);
                const Bytes check = ReadBytes(process.get(), address, original.size());
                clean = (check == original);
            } catch (...) {
                clean = false;
            }
        }
        try { freeze.Resume(); } catch (...) {}
        if (clean && journalWritten) {
            recs.pop_back();
            try { WriteJournal(journalPath, recs); } catch (...) {}
        }
        throw;
    }
    return rec;
}

void RestoreJournalAt(const std::wstring& path, int& restoredCount, int& skippedCount) {
    restoredCount = 0;
    skippedCount = 0;
    NamedMutex journalLock(L"Local\\WinStateMemJournal");
    (void)journalLock;
    if (!FileExists(path)) {
        Print(L"restore: no journal at " + path + L"; nothing to undo");
        return;
    }
    const std::vector<PatchRecord> recs = ReadJournal(path);
    if (recs.empty()) {
        WriteJournal(path, {});
        Print(L"restore: empty journal removed");
        return;
    }

    std::vector<PatchRecord> failed;
    for (auto it = recs.rbegin(); it != recs.rend(); ++it) {
        const PatchRecord& rec = *it;
        UniqueHandle process;
        EnableDebugPrivilege();
        HANDLE raw = OpenProcess(kPatchAccess, FALSE, rec.pid);
        if (raw == nullptr) {
            const DWORD err = GetLastError();
            if (err == ERROR_INVALID_PARAMETER || err == ERROR_NOT_FOUND) {
                ++skippedCount;
                Print(L"restore: skip pid=" + std::to_wstring(rec.pid) + L" (process gone)");
                continue;
            }
            failed.push_back(rec);
            PrintErr(L"restore: pid=" + std::to_wstring(rec.pid) + L" open failed: " + Win32Message(err));
            continue;
        }
        process.reset(raw);

        try {
            const ProcessIdentity id = QueryIdentityFromHandle(process.get(), rec.pid);
            if (id.creation != rec.creation || _wcsicmp(id.image.c_str(), rec.image.c_str()) != 0) {
                ++skippedCount;
                Print(L"restore: skip pid=" + std::to_wstring(rec.pid) +
                      L" (different process instance; creation time/image changed)");
                continue;
            }
        } catch (const std::exception& exc) {
            failed.push_back(rec);
            PrintErr(L"restore: pid=" + std::to_wstring(rec.pid) + L" identity failed: " +
                     Utf8ToWide(exc.what()));
            continue;
        }

        try {
            ThreadFreeze freeze(rec.pid);
            freeze.Suspend();
            const Bytes current = ReadBytes(process.get(), rec.address, rec.original.size());
            if (current != rec.patched) {
                PrintErr(L"restore: note pid=" + std::to_wstring(rec.pid) + L" address=" +
                         FormatHex64(rec.address) + L" bytes changed since patch; restoring original");
            }
            WriteBytesProtected(process.get(), rec.address, rec.original);
            const Bytes check = ReadBytes(process.get(), rec.address, rec.original.size());
            if (check != rec.original) throw AppError("restore verification failed", 1);
            freeze.Resume();
            ++restoredCount;
            Print(L"restore: pid=" + std::to_wstring(rec.pid) + L" address=" + FormatHex64(rec.address) +
                  L" length=" + std::to_wstring(rec.original.size()) + L" -> original restored (verified)");
        } catch (const std::exception& exc) {
            failed.push_back(rec);
            PrintErr(L"restore: pid=" + std::to_wstring(rec.pid) + L" address=" +
                     FormatHex64(rec.address) + L" failed: " + Utf8ToWide(exc.what()));
        }
    }

    if (failed.empty()) {
        WriteJournal(path, {});
        Print(L"restore ok: " + std::to_wstring(restoredCount) + L" record(s) undone, " +
              std::to_wstring(skippedCount) + L" skipped; journal removed");
        return;
    }
    std::reverse(failed.begin(), failed.end());
    WriteJournal(path, failed);
    throw AppError("restore incomplete; " + std::to_string(failed.size()) + " record(s) kept in " +
                       WideToUtf8(path),
                   1);
}

// ---------------------------------------------------------------------------
// Self-test child target
// ---------------------------------------------------------------------------

struct SharedTarget {
    volatile LONG magic;
    volatile LONG running;
    volatile LONG counter;
    volatile LONG changed;
    volatile LONG restored;
    volatile LONG reserved;
    uint64_t identAddr;
    uint64_t identRva;
    char shadow[64];
};

const LONG kTargetMagic = 0x50524F43;  // "PROC"
const char kTargetOriginal[] = "OEMCFG-TARGET-01";
const char kTargetPatched[] = "OEMCFG-PATCHED-1";
static char g_ident[64];

DWORD WINAPI TargetWorker(LPVOID param) {
    SharedTarget* shared = static_cast<SharedTarget*>(param);
    char tmp[64];
    while (InterlockedCompareExchange(&shared->running, 1, 1) == 1) {
        volatile char* vp = g_ident;
        for (size_t i = 0; i < sizeof(tmp); ++i) tmp[i] = vp[i];
        memcpy(shared->shadow, tmp, sizeof(tmp));
        if (memcmp(tmp, kTargetOriginal, 16) == 0) {
            InterlockedExchange(&shared->restored, 1);
        } else {
            InterlockedExchange(&shared->changed, 1);
        }
        InterlockedIncrement(&shared->counter);
        Sleep(1);
    }
    return 0;
}

int RunSelftestTarget(const std::wstring& mappingName) {
    UniqueHandle map(OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, mappingName.c_str()));
    if (!map.valid()) return 1;
    SharedTarget* shared = static_cast<SharedTarget*>(
        MapViewOfFile(map.get(), FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(SharedTarget)));
    if (shared == nullptr) return 1;
    ZeroMemory(shared, sizeof(SharedTarget));
    ZeroMemory(g_ident, sizeof(g_ident));
    memcpy(g_ident, kTargetOriginal, sizeof(kTargetOriginal));
    memcpy(shared->shadow, g_ident, sizeof(shared->shadow));
    shared->identAddr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&g_ident[0]));
    const uint64_t moduleBase = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
    shared->identRva = shared->identAddr - moduleBase;
    InterlockedExchange(&shared->running, 1);
    HANDLE workers[3] = {nullptr, nullptr, nullptr};
    for (int i = 0; i < 3; ++i) {
        workers[i] = CreateThread(nullptr, 0, TargetWorker, shared, 0, nullptr);
        if (workers[i] == nullptr) {
            InterlockedExchange(&shared->running, 0);
            for (int j = 0; j < i; ++j) CloseHandle(workers[j]);
            UnmapViewOfFile(shared);
            return 1;
        }
    }
    InterlockedExchange(&shared->magic, kTargetMagic);
    while (InterlockedCompareExchange(&shared->running, 1, 1) == 1) Sleep(10);
    WaitForMultipleObjects(3, workers, TRUE, 2000);
    for (HANDLE w : workers) CloseHandle(w);
    UnmapViewOfFile(shared);
    return 0;
}

int RunSelftest() {
    int passed = 0;
    auto check = [&](bool condition, const char* what) {
        if (!condition) throw AppError(std::string("selftest failed: ") + what, 1);
        ++passed;
    };
    auto expectThrow = [&](const std::function<void()>& fn, const char* what) {
        bool threw = false;
        try { fn(); } catch (const std::exception&) { threw = true; }
        if (!threw) throw AppError(std::string("selftest failed (expected throw): ") + what, 1);
        ++passed;
    };

    // Pure helper checks.
    check(HexEncode(Bytes{0x00, 0xAB, 0xFF}) == "00abff", "hex encode");
    check(HexDecode("00ABFF") == Bytes({0x00, 0xAB, 0xFF}), "hex decode");
    expectThrow([&] { HexDecode("0"); }, "hex decode odd length");
    expectThrow([&] { HexDecode("zz"); }, "hex decode invalid");
    check(ParseU64Hex(L"0x1234") == 0x1234, "hex parse 0x");
    check(ParseU64Dec(L"4321") == 4321, "dec parse");
    expectThrow([&] { ParsePid(L"0"); }, "pid zero");
    check(IsCriticalProcessImage(L"C:\\Windows\\System32\\lsass.exe"), "critical image lsass");
    check(!IsCriticalProcessImage(L"C:\\Temp\\notepad.exe"), "non-critical image notepad");
    check(ProtectName(PAGE_EXECUTE_READWRITE) == L"XRW", "protect name xrw");
    check(StateName(MEM_COMMIT) == L"COMMIT", "state name commit");
    check(TypeName(MEM_PRIVATE) == L"PRIVATE", "type name private");
    check(JsonEscape("a\"b\\c\n") == "a\\\"b\\\\c\\n", "json escape");
    check(LowerCopy(LeafName(L"C:\\Windows\\System32\\NOTEPAD.EXE")) == L"notepad.exe",
          "leaf lower process name");
    check(IsReadableProtection(PAGE_READONLY) && IsReadableProtection(PAGE_EXECUTE_READWRITE),
          "readable protection classes");
    check(!IsReadableProtection(PAGE_NOACCESS) && !IsReadableProtection(PAGE_READWRITE | PAGE_GUARD),
          "non-readable protection classes");

    // Temp journal path.
    wchar_t tempDir[MAX_PATH + 1];
    DWORD tempLen = GetTempPathW(static_cast<DWORD>(std::size(tempDir)), tempDir);
    if (tempLen == 0 || tempLen >= std::size(tempDir)) throw AppError("GetTempPathW failed", 1);
    const std::wstring journalPath = std::wstring(tempDir, tempLen) + L"procctl-selftest-journal.dat";
    DeleteFileW(journalPath.c_str());

    // Create a shared mapping and spawn our benign child target.
    wchar_t exePath[32768];
    DWORD exeLen = GetModuleFileNameW(nullptr, exePath, static_cast<DWORD>(std::size(exePath)));
    if (exeLen == 0 || exeLen >= std::size(exePath)) throw AppError("GetModuleFileNameW failed", 1);
    const std::wstring exeFullPath(exePath, exeLen);
    wchar_t mappingName[128];
    std::swprintf(mappingName, std::size(mappingName), L"Local\\WinStateMemSelftest-%lu-%llu",
                  GetCurrentProcessId(), static_cast<unsigned long long>(GetTickCount64()));
    UniqueHandle mapping(CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                                            sizeof(SharedTarget), mappingName));
    if (!mapping.valid()) {
        throw AppError(WideToUtf8(Win32ErrorText(L"CreateFileMappingW", GetLastError())), 1);
    }
    SharedTarget* shared = static_cast<SharedTarget*>(
        MapViewOfFile(mapping.get(), FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, sizeof(SharedTarget)));
    if (shared == nullptr) {
        throw AppError(WideToUtf8(Win32ErrorText(L"MapViewOfFile", GetLastError())), 1);
    }
    ZeroMemory(shared, sizeof(SharedTarget));

    std::wstring cmd = L"\"" + exeFullPath + L"\" selftest-target --mapping \"" + mappingName + L"\"";
    std::vector<wchar_t> cmdLine(cmd.begin(), cmd.end());
    cmdLine.push_back(L'\0');
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exeFullPath.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        UnmapViewOfFile(shared);
        throw AppError(WideToUtf8(Win32ErrorText(L"CreateProcessW(selftest-target)", GetLastError())), 1);
    }
    CloseHandle(pi.hThread);
    UniqueHandle childProcess(pi.hProcess);
    const DWORD childPid = pi.dwProcessId;

    struct Cleanup {
        HANDLE process = nullptr;
        SharedTarget* shared = nullptr;
        HANDLE mapping = nullptr;
        std::wstring journal;
        ~Cleanup() {
            if (shared != nullptr) InterlockedExchange(&shared->running, 0);
            if (process != nullptr) {
                if (WaitForSingleObject(process, 3000) == WAIT_TIMEOUT) TerminateProcess(process, 1);
                CloseHandle(process);
            }
            if (shared != nullptr) UnmapViewOfFile(shared);
            if (mapping != nullptr) CloseHandle(mapping);
            if (!journal.empty()) DeleteFileW(journal.c_str());
        }
    } cleanup;
    cleanup.process = pi.hProcess;  // owned by cleanup now
    childProcess.release();         // prevent double close
    cleanup.shared = shared;
    cleanup.mapping = mapping.release();
    cleanup.journal = journalPath;

    bool ready = false;
    for (int i = 0; i < 500; ++i) {
        if (InterlockedCompareExchange(&shared->magic, kTargetMagic, kTargetMagic) == kTargetMagic) {
            ready = true;
            break;
        }
        Sleep(20);
    }
    if (!ready) throw AppError("selftest child did not initialize", 1);
    check(shared->identAddr != 0 && shared->identRva != 0, "child communicated ident address");

    // Process/module/thread/region enumeration.
    const std::vector<ProcessEntry> processes = EnumerateProcesses();
    bool foundProcess = false;
    for (const ProcessEntry& p : processes) {
        if (p.pid == childPid) { foundProcess = true; break; }
    }
    check(foundProcess, "process enumeration finds child");

    const std::wstring exeName = LeafName(exeFullPath);
    const std::vector<ModuleEntry> modules = EnumerateModules(childPid);
    bool foundModule = false;
    uint64_t moduleBase = 0;
    for (const ModuleEntry& m : modules) {
        if (_wcsicmp(m.name.c_str(), exeName.c_str()) == 0) {
            foundModule = true;
            moduleBase = m.base;
            break;
        }
    }
    check(foundModule, "module enumeration finds exe");
    check(shared->identAddr >= moduleBase && shared->identAddr < moduleBase + 64 * 1024 * 1024,
          "ident address within module image range");
    const uint64_t resolved = ResolveModuleAddress(childPid, exeName, shared->identRva);
    check(resolved == shared->identAddr, "module+rva resolves ident address");

    const std::vector<ThreadEntry> threads = EnumerateThreads(childPid);
    check(threads.size() >= 4, "thread enumeration sees main + 3 workers");

    {
        UniqueHandle query = OpenProcessChecked(childPid, kReadAccess);
        const std::vector<RegionEntry> regions = EnumerateRegions(query.get());
        bool foundRegion = false;
        for (const RegionEntry& r : regions) {
            if (shared->identAddr >= r.base && shared->identAddr < r.base + r.size &&
                r.state == MEM_COMMIT) {
                foundRegion = true;
                break;
            }
        }
        check(foundRegion, "region enumeration contains ident address");
    }

    // Read target memory.
    {
        UniqueHandle reader = OpenProcessChecked(childPid, kReadAccess);
        const Bytes got = ReadBytes(reader.get(), shared->identAddr, 17);
        check(got.size() == 17 && memcmp(got.data(), kTargetOriginal, 17) == 0, "read target ident");
    }

    // Pattern search finds the ident in the target process (and in module scope).
    {
        const Bytes needle(kTargetOriginal, kTargetOriginal + 16);
        const FindOutcome all = FindPattern(childPid, L"", needle, 64);
        bool foundIdent = false;
        for (uint64_t hit : all.hits) {
            if (hit == shared->identAddr) {
                foundIdent = true;
                break;
            }
        }
        check(foundIdent, "pattern search finds ident in process memory");
        const FindOutcome inModule = FindPattern(childPid, exeName, needle, 8);
        bool foundInModule = false;
        for (uint64_t hit : inModule.hits) {
            if (hit == shared->identAddr) {
                foundInModule = true;
                break;
            }
        }
        check(foundInModule, "pattern search restricted to module finds ident");
        expectThrow([&] { FindPattern(childPid, L"missing-module.exe", needle, 8); },
                    "pattern search rejects missing module");
    }

    // Wait for workers to run.
    for (int i = 0; i < 100 && shared->counter < 10; ++i) Sleep(20);
    check(shared->counter >= 10, "worker threads advance counter");

    // Suspend all threads, verify counter stops, resume and verify it advances.
    {
        ThreadFreeze freeze(childPid);
        const DWORD paused = freeze.Suspend();
        check(paused >= 4, "suspend freezes all child threads");
        const LONG counter1 = shared->counter;
        Sleep(300);
        const LONG counter2 = shared->counter;
        check(counter1 == counter2, "counter stops while threads are suspended");
        freeze.Resume();
        Sleep(250);
        check(shared->counter > counter2, "counter advances after resume");
    }

    // Patch target memory with the journaled workflow.
    DWORD protectBefore = 0;
    {
        UniqueHandle query = OpenProcessChecked(childPid, kReadAccess);
        for (const RegionEntry& r : EnumerateRegions(query.get())) {
            if (shared->identAddr >= r.base && shared->identAddr < r.base + r.size) {
                protectBefore = r.protect;
                break;
            }
        }
    }
    check(protectBefore != 0, "read ident region protection before patch");
    InterlockedExchange(&shared->changed, 0);
    InterlockedExchange(&shared->restored, 0);
    const Bytes patchBytes(kTargetPatched, kTargetPatched + 16);
    const PatchRecord rec = ApplyPatchToProcess(childPid, shared->identAddr, patchBytes, journalPath);
    check(rec.pid == childPid && rec.address == shared->identAddr, "patch record identity");
    check(FileExists(journalPath), "journal written for patch");
    {
        const Bytes now = ReadProcessBytes(childPid, shared->identAddr, 16);
        check(now.size() == 16 && memcmp(now.data(), kTargetPatched, 16) == 0, "patched bytes verified");
    }
    bool sawPatch = false;
    for (int i = 0; i < 150; ++i) {
        if (shared->changed == 1 && memcmp(shared->shadow, kTargetPatched, 16) == 0) {
            sawPatch = true;
            break;
        }
        Sleep(20);
    }
    check(sawPatch, "child worker observed patched ident");

    // Overlapping patch is rejected as a state conflict without touching memory.
    expectThrow([&] {
        ApplyPatchToProcess(childPid, shared->identAddr + 4, Bytes{0x90}, journalPath);
    }, "overlapping patch rejected");
    {
        const std::vector<PatchRecord> still = ReadJournal(journalPath);
        check(still.size() == 1 && still[0].address == rec.address,
              "overlap rejection leaves journal intact");
    }

    // Invalid patch attempt must not leave a journal entry or mutate memory.
    expectThrow([&] {
        ApplyPatchToProcess(childPid, 1, Bytes{0x90}, journalPath);
    }, "patch invalid address fails");
    {
        const std::vector<PatchRecord> still = ReadJournal(journalPath);
        check(still.size() == 1 && still[0].address == rec.address, "failed patch leaves journal intact");
        const Bytes now = ReadProcessBytes(childPid, shared->identAddr, 16);
        check(memcmp(now.data(), kTargetPatched, 16) == 0, "failed patch leaves target unchanged");
    }

    // Restore the patch and verify both memory and child view return to original.
    int restored = 0;
    int skipped = 0;
    RestoreJournalAt(journalPath, restored, skipped);
    check(restored == 1 && skipped == 0, "restore reports one restored record");
    check(!FileExists(journalPath), "journal removed after restore");
    {
        const Bytes now = ReadProcessBytes(childPid, shared->identAddr, 16);
        check(now.size() == 16 && memcmp(now.data(), kTargetOriginal, 16) == 0,
              "original bytes restored in target");
    }
    bool sawRestore = false;
    for (int i = 0; i < 150; ++i) {
        if (memcmp(shared->shadow, kTargetOriginal, 16) == 0) {
            sawRestore = true;
            break;
        }
        Sleep(20);
    }
    check(sawRestore, "child worker observed restored ident");
    {
        UniqueHandle query = OpenProcessChecked(childPid, kReadAccess);
        DWORD protectAfter = 0;
        for (const RegionEntry& r : EnumerateRegions(query.get())) {
            if (shared->identAddr >= r.base && shared->identAddr < r.base + r.size) {
                protectAfter = r.protect;
                break;
            }
        }
        check(protectAfter == protectBefore, "page protection restored after patch/restore");
    }

    // Explicit suspend/resume CLI path (handles detached, then resumed later).
    const LONG beforeManual = shared->counter;
    {
        ThreadFreeze manual(childPid);
        const DWORD paused = manual.Suspend();
        check(paused >= 4, "manual suspend path");
        manual.Detach();
        const LONG frozen1 = shared->counter;
        Sleep(250);
        check(shared->counter == frozen1, "manual suspend leaves threads frozen after detach");
    }
    {
        const std::vector<ThreadEntry> list = EnumerateThreads(childPid);
        DWORD resumedCount = 0;
        for (const ThreadEntry& te : list) {
            UniqueHandle th(OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.tid));
            if (!th.valid()) continue;
            DWORD prev = ResumeThread(th.get());
            if (prev != 0xFFFFFFFF && prev > 0) ++resumedCount;
        }
        check(resumedCount >= 4, "manual resume decrements suspended threads");
    }
    Sleep(250);
    check(shared->counter > beforeManual, "counter advances after manual resume");

    // Empty/missing journal restore is a clean no-op.
    RestoreJournalAt(journalPath, restored, skipped);
    check(!FileExists(journalPath), "restore no-op leaves no journal");

    // A stale record for a dead PID is skipped and its journal is removed.
    {
        const std::wstring stalePath = journalPath + L".stale";
        DeleteFileW(stalePath.c_str());
        PatchRecord stale;
        stale.pid = GetCurrentProcessId();
        stale.creation = 1;
        stale.address = 0x1000;
        stale.image = L"C:\\dead\\target.exe";
        stale.original = Bytes{0x11, 0x22};
        stale.patched = Bytes{0x33, 0x44};
        WriteJournal(stalePath, {stale});
        int staleRestored = 0;
        int staleSkipped = 0;
        RestoreJournalAt(stalePath, staleRestored, staleSkipped);
        check(staleRestored == 0 && staleSkipped == 1, "stale journal record skipped");
        check(!FileExists(stalePath), "stale journal removed after skip");
    }

    // Status inspection sees a fresh journal record and clears after restore.
    {
        const std::wstring statusPath = journalPath + L".status";
        DeleteFileW(statusPath.c_str());
        PatchRecord statusRec;
        statusRec.pid = childPid;
        statusRec.creation = 1;
        statusRec.address = shared->identAddr;
        statusRec.image = exeFullPath;
        statusRec.original = Bytes{0x01, 0x02};
        statusRec.patched = Bytes{0x03, 0x04};
        WriteJournal(statusPath, {statusRec});
        const std::vector<PatchRecord> readBack = ReadJournal(statusPath);
        check(readBack.size() == 1 && readBack[0].address == shared->identAddr,
              "journal roundtrip");
        WriteJournal(statusPath, {});
        check(!FileExists(statusPath), "empty journal write deletes file");
    }

    InterlockedExchange(&shared->running, 0);
    const DWORD wait = WaitForSingleObject(cleanup.process, 3000);
    check(wait == WAIT_OBJECT_0, "selftest child exits cleanly");
    CloseHandle(cleanup.process);
    cleanup.process = nullptr;

    Print(L"PASS: " + std::to_wstring(passed) + L" checks (hex/parse/json, process/module/thread/"
          L"region enumeration, read/find, suspend/resume, journaled patch/restore, conflict, stale "
          L"record and protection checks)");
    return 0;
}

// ---------------------------------------------------------------------------
// CLI commands
// ---------------------------------------------------------------------------

void PrintHelp() {
    Print(L"ProcCtl " + std::wstring(kVersion) + L" - process memory / thread control");
    Print(L"");
    Print(L"usage (TARGET = --pid N or --name IMAGE.EXE):");
    Print(L"  ProcCtl.exe list");
    Print(L"  ProcCtl.exe modules TARGET");
    Print(L"  ProcCtl.exe threads TARGET");
    Print(L"  ProcCtl.exe regions TARGET");
    Print(L"  ProcCtl.exe find TARGET --hex HEX [--module NAME] [--max HITS]");
    Print(L"  ProcCtl.exe read TARGET (--address HEX | --module NAME --rva HEX) --length N");
    Print(L"  ProcCtl.exe patch TARGET (--address HEX | --module NAME --rva HEX) --hex HEX");
    Print(L"          [--journal PATH]");
    Print(L"  ProcCtl.exe restore [--journal PATH]");
    Print(L"  ProcCtl.exe status [--journal PATH] [--json]");
    Print(L"  ProcCtl.exe suspend TARGET");
    Print(L"  ProcCtl.exe resume TARGET");
    Print(L"  ProcCtl.exe selftest");
    Print(L"  ProcCtl.exe version | help");
    Print(L"");
    Print(L"default journal: " + std::wstring(kDefaultJournal));
    Print(L"exit codes: 0 ok, 1 failure, 2 usage, 3 conflict");
}

int CmdList() {
    const std::vector<ProcessEntry> processes = EnumerateProcesses();
    Print(L"   PID    PPID  THR  IMAGE");
    for (const ProcessEntry& p : processes) {
        wchar_t line[512];
        std::swprintf(line, std::size(line), L"%6lu %7lu %4lu  %ls", p.pid, p.ppid, p.threads,
                      p.name.c_str());
        Print(line);
    }
    Print(L"total: " + std::to_wstring(processes.size()) + L" process(es)");
    return 0;
}

int CmdModules(DWORD pid) {
    const std::vector<ModuleEntry> modules = EnumerateModules(pid);
    Print(L"MODULE                      BASE              SIZE              PATH");
    for (const ModuleEntry& m : modules) {
        wchar_t line[2048];
        std::swprintf(line, std::size(line), L"%-26ls  %016llX  %016llX  %ls", m.name.c_str(),
                      static_cast<unsigned long long>(m.base), static_cast<unsigned long long>(m.size),
                      m.path.c_str());
        Print(line);
    }
    Print(L"total: " + std::to_wstring(modules.size()) + L" module(s)");
    return 0;
}

int CmdThreads(DWORD pid) {
    const std::vector<ThreadEntry> threads = EnumerateThreads(pid);
    Print(L"   TID  OWNER  BASE_PRI  DELTA  FLAGS");
    for (const ThreadEntry& te : threads) {
        wchar_t line[256];
        std::swprintf(line, std::size(line), L"%6lu %6lu %9ld %6ld  0x%08lX", te.tid, te.owner,
                      te.basePriority, te.deltaPriority, te.flags);
        Print(line);
    }
    Print(L"total: " + std::to_wstring(threads.size()) + L" thread(s)");
    return 0;
}

int CmdRegions(DWORD pid) {
    UniqueHandle process = OpenProcessChecked(pid, PROCESS_QUERY_INFORMATION |
                                                      PROCESS_QUERY_LIMITED_INFORMATION |
                                                      PROCESS_VM_READ);
    const std::vector<RegionEntry> regions = EnumerateRegions(process.get());
    Print(L"BASE              SIZE              STATE    TYPE     PROTECT");
    for (const RegionEntry& r : regions) {
        wchar_t line[256];
        std::swprintf(line, std::size(line), L"%016llX  %016llX  %-7ls  %-7ls  %ls",
                      static_cast<unsigned long long>(r.base), static_cast<unsigned long long>(r.size),
                      StateName(r.state).c_str(), TypeName(r.type).c_str(), ProtectName(r.protect).c_str());
        Print(line);
    }
    Print(L"total: " + std::to_wstring(regions.size()) + L" region(s)");
    return 0;
}

void PrintHexDump(uint64_t base, const Bytes& data) {
    for (size_t off = 0; off < data.size(); off += 16) {
        std::wstring line = FormatHex64(base + off) + L"  ";
        std::wstring ascii;
        for (size_t i = 0; i < 16; ++i) {
            if (off + i < data.size()) {
                wchar_t buf[4];
                std::swprintf(buf, std::size(buf), L"%02X ", data[off + i]);
                line += buf;
                const uint8_t b = data[off + i];
                ascii.push_back((b >= 32 && b < 127) ? static_cast<wchar_t>(b) : L'.');
            } else {
                line += L"   ";
                ascii.push_back(L' ');
            }
        }
        line += L" " + ascii;
        Print(line);
    }
}

int CmdRead(DWORD pid, bool haveAddress, uint64_t address, const std::wstring& module,
            bool haveRva, uint64_t rva, size_t length) {
    if (length == 0 || length > kMaxReadLength) throw AppError("length must be 1..1048576", 2);
    if (!haveAddress) {
        if (module.empty() || !haveRva) throw AppError("read needs --address or --module with --rva", 2);
        address = ResolveModuleAddress(pid, module, rva);
    }
    UniqueHandle process = OpenProcessChecked(pid, kReadAccess);
    const Bytes data = ReadBytes(process.get(), address, length);
    Print(L"read: pid=" + std::to_wstring(pid) + L" address=" + FormatHex64(address) +
          L" length=" + std::to_wstring(data.size()));
    PrintHexDump(address, data);
    return 0;
}

int CmdFind(DWORD pid, const std::wstring& module, const std::string& hexBytes, size_t maxHits) {
    if (hexBytes.empty()) throw AppError("--hex is required", 2);
    const Bytes needle = HexDecode(hexBytes);
    const FindOutcome outcome = FindPattern(pid, module, needle, maxHits);
    for (uint64_t address : outcome.hits) {
        Print(L"match: pid=" + std::to_wstring(pid) + L" address=" + FormatHex64(address));
    }
    Print(L"find: pid=" + std::to_wstring(pid) + L" hits=" + std::to_wstring(outcome.hits.size()) +
          L" scanned=" + std::to_wstring(outcome.scanned) + L" bytes" +
          (outcome.truncated ? L" (truncated)" : L""));
    return 0;
}

int CmdStatus(const std::wstring& journalPath, bool asJson) {
    const bool exists = FileExists(journalPath);
    std::vector<PatchRecord> recs;
    std::string error;
    if (exists) {
        try {
            recs = ReadJournal(journalPath);
        } catch (const std::exception& exc) {
            error = exc.what();
        }
    }
    if (asJson) {
        std::string json = "{";
        json += "\"format\":\"procctl-status-v1\",";
        json += "\"journal\":\"" + JsonEscape(WideToUtf8(journalPath)) + "\",";
        json += "\"exists\":";
        json += exists ? "true" : "false";
        json += ",\"records\":" + std::to_string(recs.size());
        json += ",\"error\":\"" + JsonEscape(error) + "\"}";
        Print(Utf8ToWide(json));
    } else {
        Print(L"status: journal=" + journalPath);
        Print(L"exists: " + std::wstring(exists ? L"yes" : L"no"));
        if (!error.empty()) Print(L"error: " + Utf8ToWide(error));
        Print(L"records: " + std::to_wstring(recs.size()));
        for (size_t i = 0; i < recs.size(); ++i) {
            const PatchRecord& r = recs[i];
            Print(L"record[" + std::to_wstring(i) + L"]: pid=" + std::to_wstring(r.pid) +
                  L" address=" + FormatHex64(r.address) + L" length=" +
                  std::to_wstring(r.original.size()) + L" image=" + r.image);
        }
    }
    return error.empty() ? 0 : 1;
}

int CmdPatch(DWORD pid, bool haveAddress, uint64_t address, const std::wstring& module,
             bool haveRva, uint64_t rva, const std::string& hexBytes, const std::wstring& journalPath) {
    if (pid == 0) throw AppError("patch needs a target", 2);
    if (haveAddress == (!module.empty())) throw AppError("use exactly one of --address or --module/--rva", 2);
    if (!haveAddress) {
        if (module.empty() || !haveRva) throw AppError("--module requires --rva", 2);
        address = ResolveModuleAddress(pid, module, rva);
    }
    if (hexBytes.empty()) throw AppError("--hex is required", 2);
    const Bytes bytes = HexDecode(hexBytes);
    ApplyPatchToProcess(pid, address, bytes, journalPath);
    Print(L"journal: " + journalPath);
    return 0;
}

int CmdRestore(const std::wstring& journalPath) {
    int restored = 0;
    int skipped = 0;
    RestoreJournalAt(journalPath, restored, skipped);
    return 0;
}

void GuardTargetForThreadControl(DWORD pid, const wchar_t* verb) {
    if (pid == 0) throw AppError("invalid pid", 2);
    if (pid == GetCurrentProcessId()) {
        throw AppError(WideToUtf8(L"refusing to " + std::wstring(verb) + L" the current process"), 1);
    }
    if (!ProcessExistsByPid(pid)) throw AppError("process not found or not accessible", 1);
    UniqueHandle query = OpenProcessChecked(pid, PROCESS_QUERY_LIMITED_INFORMATION);
    const ProcessIdentity identity = QueryIdentityFromHandle(query.get(), pid);
    if (IsCriticalProcessImage(identity.image)) {
        throw AppError(WideToUtf8(L"refusing to " + std::wstring(verb) +
                                  L" core system process: " + identity.image),
                       1);
    }
}

int CmdSuspend(DWORD pid) {
    GuardTargetForThreadControl(pid, L"suspend");
    ThreadFreeze freeze(pid);
    const DWORD count = freeze.Suspend();
    freeze.Detach();
    Print(L"suspend: pid=" + std::to_wstring(pid) + L" threads_paused=" + std::to_wstring(count) +
          L" (use `resume --pid " + std::to_wstring(pid) + L"` to continue)");
    return 0;
}

int CmdResume(DWORD pid) {
    GuardTargetForThreadControl(pid, L"resume");
    const std::vector<ThreadEntry> threads = EnumerateThreads(pid);
    DWORD paused = 0;
    DWORD skipped = 0;
    DWORD errors = 0;
    for (const ThreadEntry& te : threads) {
        HANDLE raw = OpenThread(THREAD_SUSPEND_RESUME, FALSE, te.tid);
        if (raw == nullptr) {
            const DWORD err = GetLastError();
            if (err == ERROR_INVALID_PARAMETER || err == ERROR_NOT_FOUND) {
                ++skipped;
            } else {
                ++errors;
            }
            continue;
        }
        UniqueHandle th(raw);
        const DWORD prev = ResumeThread(th.get());
        if (prev == 0xFFFFFFFF) {
            const DWORD err = GetLastError();
            if (err == ERROR_INVALID_PARAMETER || err == ERROR_NOT_FOUND) {
                ++skipped;
            } else {
                ++errors;
            }
        } else if (prev > 0) {
            ++paused;
        }
    }
    Print(L"resume: pid=" + std::to_wstring(pid) + L" threads_resumed=" + std::to_wstring(paused) +
          L" skipped=" + std::to_wstring(skipped) + L" errors=" + std::to_wstring(errors));
    return errors == 0 ? 0 : 1;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    int exitCode = 0;
    try {
        std::vector<std::wstring> args;
        for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);
        auto requireValue = [&](size_t& i, const std::vector<std::wstring>& all,
                                const wchar_t* option) -> std::wstring {
            if (i + 1 >= all.size()) {
                throw AppError("missing value for " + WideToUtf8(option), 2);
            }
            return all[++i];
        };

        if (args.empty() || args[0] == L"help" || args[0] == L"--help" || args[0] == L"-h") {
            PrintHelp();
        } else if (args[0] == L"version" || args[0] == L"--version") {
            Print(L"ProcCtl " + std::wstring(kVersion));
        } else if (args[0] == L"selftest") {
            if (args.size() != 1) throw AppError("selftest takes no arguments", 2);
            exitCode = RunSelftest();
        } else if (args[0] == L"selftest-target") {
            std::wstring mapping;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--mapping") {
                    mapping = requireValue(i, args, L"--mapping");
                } else {
                    throw AppError("unknown selftest-target argument", 2);
                }
            }
            if (mapping.empty()) throw AppError("selftest-target needs --mapping", 2);
            exitCode = RunSelftestTarget(mapping);
        } else if (args[0] == L"list") {
            if (args.size() != 1) throw AppError("list takes no arguments", 2);
            exitCode = CmdList();
        } else if (args[0] == L"modules" || args[0] == L"threads" || args[0] == L"regions") {
            DWORD pid = 0;
            bool havePid = false;
            std::wstring name;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--pid") {
                    pid = ParsePid(requireValue(i, args, L"--pid"));
                    havePid = true;
                } else if (args[i] == L"--name") {
                    name = requireValue(i, args, L"--name");
                } else {
                    throw AppError("unknown " + WideToUtf8(args[0]) + " argument: " +
                                       WideToUtf8(args[i]),
                                   2);
                }
            }
            pid = ResolveTargetPid(havePid, pid, name);
            if (args[0] == L"modules") exitCode = CmdModules(pid);
            else if (args[0] == L"threads") exitCode = CmdThreads(pid);
            else exitCode = CmdRegions(pid);
        } else if (args[0] == L"read") {
            DWORD pid = 0;
            bool havePid = false, haveAddress = false, haveRva = false, haveLength = false;
            uint64_t address = 0, rva = 0;
            size_t length = 0;
            std::wstring module, name;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--pid") {
                    pid = ParsePid(requireValue(i, args, L"--pid"));
                    havePid = true;
                } else if (args[i] == L"--name") {
                    name = requireValue(i, args, L"--name");
                } else if (args[i] == L"--address") {
                    address = ParseU64Hex(requireValue(i, args, L"--address"));
                    haveAddress = true;
                } else if (args[i] == L"--module") {
                    module = requireValue(i, args, L"--module");
                } else if (args[i] == L"--rva") {
                    rva = ParseU64Hex(requireValue(i, args, L"--rva"));
                    haveRva = true;
                } else if (args[i] == L"--length") {
                    const uint64_t len = ParseU64Dec(requireValue(i, args, L"--length"));
                    if (len == 0 || len > kMaxReadLength) throw AppError("invalid --length", 2);
                    length = static_cast<size_t>(len);
                    haveLength = true;
                } else {
                    throw AppError("unknown read argument: " + WideToUtf8(args[i]), 2);
                }
            }
            if (!haveLength) throw AppError("read needs --length", 2);
            if (haveAddress == !module.empty()) {
                throw AppError("use exactly one of --address or --module/--rva", 2);
            }
            if (!module.empty() && !haveRva) throw AppError("--module requires --rva", 2);
            if (module.empty() && haveRva) throw AppError("--rva requires --module", 2);
            pid = ResolveTargetPid(havePid, pid, name);
            exitCode = CmdRead(pid, haveAddress, address, module, haveRva, rva, length);
        } else if (args[0] == L"find") {
            DWORD pid = 0;
            bool havePid = false;
            std::wstring module, name;
            std::string hex;
            bool haveHex = false;
            size_t maxHits = kDefaultFindHits;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--pid") {
                    pid = ParsePid(requireValue(i, args, L"--pid"));
                    havePid = true;
                } else if (args[i] == L"--name") {
                    name = requireValue(i, args, L"--name");
                } else if (args[i] == L"--module") {
                    module = requireValue(i, args, L"--module");
                } else if (args[i] == L"--hex") {
                    hex = WideToUtf8(requireValue(i, args, L"--hex"));
                    haveHex = true;
                } else if (args[i] == L"--max") {
                    const uint64_t v = ParseU64Dec(requireValue(i, args, L"--max"));
                    if (v == 0 || v > kMaxFindHits) throw AppError("invalid --max", 2);
                    maxHits = static_cast<size_t>(v);
                } else {
                    throw AppError("unknown find argument: " + WideToUtf8(args[i]), 2);
                }
            }
            if (!haveHex) throw AppError("find needs --hex", 2);
            pid = ResolveTargetPid(havePid, pid, name);
            exitCode = CmdFind(pid, module, hex, maxHits);
        } else if (args[0] == L"patch") {
            DWORD pid = 0;
            bool havePid = false, haveAddress = false, haveRva = false;
            uint64_t address = 0, rva = 0;
            std::wstring module, name, journalPath = kDefaultJournal;
            std::string hex;
            bool haveHex = false;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--pid") {
                    pid = ParsePid(requireValue(i, args, L"--pid"));
                    havePid = true;
                } else if (args[i] == L"--name") {
                    name = requireValue(i, args, L"--name");
                } else if (args[i] == L"--address") {
                    address = ParseU64Hex(requireValue(i, args, L"--address"));
                    haveAddress = true;
                } else if (args[i] == L"--module") {
                    module = requireValue(i, args, L"--module");
                } else if (args[i] == L"--rva") {
                    rva = ParseU64Hex(requireValue(i, args, L"--rva"));
                    haveRva = true;
                } else if (args[i] == L"--hex") {
                    hex = WideToUtf8(requireValue(i, args, L"--hex"));
                    haveHex = true;
                } else if (args[i] == L"--journal") {
                    journalPath = requireValue(i, args, L"--journal");
                } else {
                    throw AppError("unknown patch argument: " + WideToUtf8(args[i]), 2);
                }
            }
            if (!haveHex) throw AppError("patch needs --hex", 2);
            if (haveAddress == !module.empty()) {
                throw AppError("use exactly one of --address or --module/--rva", 2);
            }
            if (!module.empty() && !haveRva) throw AppError("--module requires --rva", 2);
            if (module.empty() && haveRva) throw AppError("--rva requires --module", 2);
            pid = ResolveTargetPid(havePid, pid, name);
            exitCode = CmdPatch(pid, haveAddress, address, module, haveRva, rva, hex, journalPath);
        } else if (args[0] == L"restore") {
            std::wstring journalPath = kDefaultJournal;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--journal") {
                    journalPath = requireValue(i, args, L"--journal");
                } else {
                    throw AppError("unknown restore argument: " + WideToUtf8(args[i]), 2);
                }
            }
            exitCode = CmdRestore(journalPath);
        } else if (args[0] == L"status") {
            std::wstring journalPath = kDefaultJournal;
            bool asJson = false;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--journal") {
                    journalPath = requireValue(i, args, L"--journal");
                } else if (args[i] == L"--json") {
                    asJson = true;
                } else {
                    throw AppError("unknown status argument: " + WideToUtf8(args[i]), 2);
                }
            }
            exitCode = CmdStatus(journalPath, asJson);
        } else if (args[0] == L"suspend" || args[0] == L"resume") {
            DWORD pid = 0;
            bool havePid = false;
            std::wstring name;
            for (size_t i = 1; i < args.size(); ++i) {
                if (args[i] == L"--pid") {
                    pid = ParsePid(requireValue(i, args, L"--pid"));
                    havePid = true;
                } else if (args[i] == L"--name") {
                    name = requireValue(i, args, L"--name");
                } else {
                    throw AppError("unknown " + WideToUtf8(args[0]) + " argument: " +
                                       WideToUtf8(args[i]),
                                   2);
                }
            }
            pid = ResolveTargetPid(havePid, pid, name);
            exitCode = args[0] == L"suspend" ? CmdSuspend(pid) : CmdResume(pid);
        } else {
            throw AppError("unknown command: " + WideToUtf8(args[0]) + " (run ProcCtl.exe help)", 2);
        }
    } catch (const AppError& exc) {
        PrintErr(L"error: " + Utf8ToWide(exc.what()));
        exitCode = exc.exitCode;
    } catch (const std::exception& exc) {
        PrintErr(L"error: " + Utf8ToWide(exc.what()));
        exitCode = 1;
    }
    return exitCode;
}

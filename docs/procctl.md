# ProcCtl — process memory and thread-control lab tool

`lab/ProcCtl.cpp` is a lab-only, VC-built (MSVC `/W4 /WX /O2`) Windows tool for
generic process-memory inspection and thread control on the work VM and the
dedicated laptop. It is a building block for the R&D layer discussed after the
Saturn analysis, **not** an anti-cheat component: it targets only an explicit
PID, refuses core system processes and the current process, and is verified
against its own benign child target.

Non-goals (unchanged from `docs/v2-plan.md`): anti-cheat-specific targeting or
evasion, kernel code patching, hidden/stealth behavior, persistence.

## Commands

```
ProcCtl.exe list
ProcCtl.exe modules --pid N
ProcCtl.exe threads --pid N
ProcCtl.exe regions --pid N
ProcCtl.exe read --pid N (--address HEX | --module NAME --rva HEX) --length N
ProcCtl.exe patch --pid N (--address HEX | --module NAME --rva HEX) --hex HEX
        [--journal PATH]
ProcCtl.exe restore [--journal PATH]
ProcCtl.exe suspend --pid N
ProcCtl.exe resume --pid N
ProcCtl.exe selftest
ProcCtl.exe version | help
```

Exit codes: `0` ok, `1` failure, `2` usage, `3` state conflict (overlapping
journal record). Default journal:
`C:\ProgramData\OemCfg\procctl-journal.dat`.

## Implementation logic

1. **Discovery** — Toolhelp process/module/thread enumeration; `VirtualQueryEx`
   region walk with `GetNativeSystemInfo` user address limit. Module-relative
   addressing uses snapshot module base + RVA (`--module`, `--rva`).
2. **Open/identity** — `SeDebugPrivilege` enabled best-effort; `OpenProcess`
   with the minimum rights for the operation; identity is PID + creation time
   (`GetProcessTimes` FILETIME) + `QueryFullProcessImageNameW` path.
3. **Read** — `ReadProcessMemory` into a bounded buffer (max 1 MiB read);
   exact-size check, no partial-read acceptance.
4. **Freeze/resume** — `ThreadFreeze` enumerates every thread of the PID,
   opens with `THREAD_SUSPEND_RESUME`, suspends in up to four passes to catch
   threads created during the operation, remembers handles, and resumes/closes
   in reverse on completion or failure. The current process is always refused;
   `suspend`/`resume` commands expose the same operation as a detached manual
   pause (handles closed, suspend counts persist in the target until `resume`).
5. **Protected write** — for each memory region intersecting the range:
   `VirtualQueryEx` validates `MEM_COMMIT` and rejects `PAGE_GUARD`/
   `PAGE_NOACCESS`; `VirtualProtectEx` makes the touched chunks writable
   (RWX for executable regions, RW otherwise); `WriteProcessMemory`;
   `FlushInstructionCache`; read-back verification; original protection
   restored in reverse. Any failure restores protections already changed.
6. **Journal** — appended **before** the write. Machine-scope DPAPI
   (`CRYPTPROTECT_LOCAL_MACHINE`, entropy `oemcfg/procctl/v1`) over a
   tab-separated record list:
   `pid, creation FILETIME, address, original bytes, patched bytes, image path`
   (hex-encoded; image path as UTF-8 hex). Atomic replace via temp file +
   `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`.
   Overlapping records for the same process instance are rejected (exit 3).
7. **Failure rollback** — `patch` reopens a freeze window and writes the
   original bytes back; the journal record is removed only if rollback
   succeeded. The record is kept when rollback cannot be confirmed.
8. **Restore** — reverse journal order. For each record: open PID; a gone PID
   or a different creation time/image is skipped as stale (PID-reuse safe); a
   live matching process is frozen, original bytes written/verified, protection
   restored, and the page cache flushed. Failed records stay in the journal in
   original order; the command exits 1 until they succeed.
9. **Guards** — refuse patching/suspending the current process; refuse core
   system images (`System`, `Idle`, `Registry`, `smss/csrss/wininit/winlogon/
   services/lsass/lsaiso`); max patch 4096 bytes; access denied is reported,
   never bypassed (PPL/protected processes are unsupported).

## Self-test (`ProcCtl.exe selftest`)

The self-test spawns `ProcCtl.exe selftest-target --mapping <Local\...>` as a
benign child, with a small file-mapping control block. The child holds a
64-byte identifier buffer and three worker threads that copy it to the mapping
and increment a counter. The parent then verifies:

- pure helpers (hex encode/decode, hex/decimal parsing, PID validation,
  critical-image guard, protection/state/type names);
- process, module, thread, and region enumeration;
- module base + RVA resolution equals the child-reported identifier address;
- `ReadProcessMemory` of the child's identifier;
- suspend-all: counter stops while all threads are suspended, advances after
  resume;
- journaled patch/restore: patched bytes verified in target, child worker
  observes the patched value, journal exists, restore returns original bytes
  and child sees original again, page protection returns to the pre-patch
  value, journal removed;
- failure path: patching an invalid address fails and leaves the existing
  journal record and target bytes intact;
- detached `suspend` path followed by `resume` (counter frozen then advancing);
- missing-journal restore no-op and clean child exit.

`PASS: 43 checks` on both architectures.

## Verification (2026-12-28)

- **Work VM (arm64, testsigning on, build 26300.26H2)** — MSVC ARM64 build
  clean, `procctl.exe` 284160 B; selftest `PASS: 43 checks`; read-only `list`
  printed. Evidence: `runs/20261228T032422Z-build-procctl-arm64/`.
  CLI smoke against a benign `cmd.exe` child: `modules`/`threads`/`regions`
  output, `suspend` paused 4 threads, `resume` resumed 4 (`errors=0`), missing
  journal `restore` was a clean no-op. Evidence:
  `runs/20261228T032551Z-procctl-cli-smoke/`.
- **Dedicated x64 laptop (Windows 11 Home 26300.10251, x64)** — delivered via
  temporary LAN relay (SHA-256 verified), built with MSVC x64 into a temporary
  `C:\ProgramData\OemCfg\procctl-test\`, `procctl.exe` 302080 B
  (`sha256 4c86a654870726bede0507017c8fc769b0d3e83d3591007a7d75cc9309e5e654`);
  selftest `PASS: 43 checks`; temp directory removed (`cleaned=True`); no
  reboot, no product changes. Evidence (local only):
  `runs/realhw/phase3/procctl-x64-log2.txt`.
- Tool hashes: `lab/ProcCtl.cpp`
  `2d557b73f348375601b7532abc2fdb5d49667671f22250c14b867948eeca593d`,
  `lab/build-procctl.ps1`
  `9877c8aff79932b1260cd47b5df59306044873d7699f8bd914288340098082d6`.

Build/run in the VM:

```sh
./vmctl push --vm work lab/ProcCtl.cpp 'C:\ProgramData\OemCfg\ProcCtl.cpp'
./vmctl run-ps --vm work --timeout 300 --label build-procctl lab/build-procctl.ps1
```

On an elevated x64 laptop:

```powershell
Copy-Item C:\OemCfgLab\lab\ProcCtl.cpp C:\ProgramData\OemCfg\ProcCtl.cpp -Force
powershell -File C:\OemCfgLab\lab\build-procctl.ps1 -Arch x64
```

## Limitations

- The self-test proves the generic mechanisms against a benign child; it does
  not prove behavior against protected/PPL processes or anti-cheat targets (out
  of scope, and access is denied by design).
- Inline code patching/relocation and remote thread hijacking are not
  implemented. The tool exposes raw bytes read/patch from an address or
  module+RVA and all thread freeze/resume primitives needed to build on.
- Journal protection is tied to the machine's DPAPI key (machine scope); the
  journal is not portable across machines.

# rdp_multi_patch

**English** | [简体中文](README.zh-CN.md)

Allow the **same Windows account to sign in to multiple RDP sessions at the same time**
by disabling the "Restrict Remote Desktop Services users to a single Remote Desktop Services
session" policy.

The tool patches **memory only**: two 9-byte patches inside the `termsrv.dll` that is loaded
into the `TermService` process. The file on disk (`C:\Windows\System32\termsrv.dll`) is never
modified, so it keeps its original Authenticode signature. No WFP/TrustedInstaller tricks and
no offline file replacement are needed.

- Target build: `termsrv.dll 10.0.17763.3469` (Windows 10 1809 / Server 2019), x64
- Other builds: see [VERSIONS.md](VERSIONS.md) and
  [docs/how-to-find-patch-bytes.md](docs/how-to-find-patch-bytes.md)
- Applied by an auto-start service at boot, and re-applied within 3 seconds if
  `TermService` restarts

## Quick start

```bat
:: Run as Administrator
rdp_multi_patch.exe --install
rdp_multi_patch.exe --status
```

Expected `--status` output:

```
TermService pid: 1864
termsrv.dll base: 00007FF8A2C40000
CSessionArbitrationHelper::IsSingleSessionPerUserEnabled   PATCHED  C7 02 00 00 00 00 31 C0 C3
CUtils::IsSingleSessionPerUser                             PATCHED  C7 01 00 00 00 00 31 C0 C3
```

Log file: `C:\ProgramData\RdpMultiPatch\rdp_multi_patch.log`
(a successful run logs `OK: patched pid 1864, termsrv base ...`).

## Commands

| Command | Description |
|---|---|
| `--install` | Create the `RdpMultiPatch` service (auto-start, LocalSystem, restart-on-failure) and start it |
| `--uninstall` | Stop and delete the service |
| `--status` | Show the current bytes of the two patch sites inside TermService (`PATCHED` / `ORIGINAL` / unknown) |
| `--once` | Patch once and exit (console mode, useful for scripts / scheduled tasks) |
| `--watch` | Stay in the foreground and re-check every 3 seconds (Ctrl+C to quit) |
| no arguments | Runs as a service when started by the SCM; on a console it behaves like `--watch` |

You can also skip the service and use a scheduled task ("At startup", run as `SYSTEM`,
program `rdp_multi_patch.exe --watch`).

## How it works

The per-user session limit (`fSingleSessionPerUser`, default `1`) is enforced by
`termsrv.dll` during session arbitration:

```
CSessionArbitrationDesktop::Initialize
  └─ CSessionArbitrationHelperMgr::IsSingleSessionPerUserEnabled
       └─ CSessionArbitrationHelper::IsSingleSessionPerUserEnabled   <- patch 1 (reads the policy, returns 0/1)

CSessionArbitrationDesktop::GetSessionsToReconnect
  └─ GetSessionForArbitration(flag == 0)
       ├─ policy ON  -> Sessions_EnumUserSessions              (all sessions of the user -> reconnect, kicks the old one)
       └─ policy OFF -> Sessions_EnumDisconnectedUserSessions   (only disconnected sessions -> active ones ignored -> new session)

CArbRequestSerializer::LockArbitratorForReconnect / CDefaultConnectionHandler::AttemptFastReconnect
  └─ CUtils::IsSingleSessionPerUser                                  <- patch 2
```

Both readers are replaced by `*out = 0; return 0;` at the function entry, which is equivalent
to forcing `fSingleSessionPerUser = 0` globally, even if Group Policy writes `1` back.

| # | Function | RVA | Original first 9 bytes | Patch bytes | Disassembly |
|---|---|---|---|---|---|
| 1 | `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled` | `0xD080` | `48 89 5C 24 08 48 89 74 24` | `C7 02 00 00 00 00 31 C0 C3` | `mov dword ptr [rdx],0 ; xor eax,eax ; ret` |
| 2 | `CUtils::IsSingleSessionPerUser` | `0x172C4` | `48 89 5C 24 10 48 89 74 24` | `C7 01 00 00 00 00 31 C0 C3` | `mov dword ptr [rcx],0 ; xor eax,eax ; ret` |

At runtime the address is computed as `module_base + RVA` (the base is read from the module
list, so ASLR is handled), the original bytes are verified first, then
`VirtualProtectEx` -> `WriteProcessMemory` -> read-back verification.

## Layout

```
rdp_multi_patch/
├── rdp_multi_patch.c              # service + locate + patch + watchdog loop
├── rdp_multi_patch.exe            # prebuilt x64 binary
├── Makefile                       # mingw-w64 cross build
├── VERSIONS.md                    # verified builds and offsets (EN)
├── VERSIONS.zh-CN.md              # verified builds and offsets (ZH)
├── docs/
│   ├── how-to-find-patch-bytes.md          # re-locate offsets for a new build (EN)
│   └── how-to-find-patch-bytes.zh-CN.md    # same, in Chinese
└── tools/
    └── find_offsets.py            # helper: strings -> refs -> RVA check
```

## Build

```bash
# Cross-compile on Linux (needs gcc-mingw-w64-x86-64)
make
# equivalent to
x86_64-w64-mingw32-gcc -O2 -municode -o rdp_multi_patch.exe rdp_multi_patch.c -ladvapi32
```

`make clean` removes the binary.

## Upgrading to a new termsrv build

After a Windows update the build changes, the byte check fails and the tool refuses to patch
(log: `ERROR: unexpected bytes`). Follow
[docs/how-to-find-patch-bytes.md](docs/how-to-find-patch-bytes.md) to locate the two functions
again, update `rva` / `expect` in `g_patches[]` inside `rdp_multi_patch.c`, rebuild, and add a
row to [VERSIONS.md](VERSIONS.md).

Helper:

```bash
python3 tools/find_offsets.py termsrv.dll                              # strings + code refs
python3 tools/find_offsets.py termsrv.dll --rva 0xD080 --rva 0x172C4  # check specific RVAs
```

## Enable and roll back

- The patch is applied within 3 seconds of installation. It affects new logons immediately;
  existing sessions are untouched. **No reboot required.**
- After `--uninstall` the in-memory patch remains until `TermService` restarts (or the machine
  reboots). To revert immediately: `net stop TermService && net start TermService`
  (this disconnects current RDP sessions).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `WAIT: TermService is not running` | Service is stopped; the watchdog retries automatically |
| `WAIT: termsrv.dll not loaded yet` | Module not mapped yet; retried on the next cycle |
| `ERROR: unexpected bytes ...` | Wrong build, or the file was patched by something else; re-locate using the guide |
| `ERROR: OpenProcess ... failed` | Not running as LocalSystem/Administrator; the service runs as LocalSystem by default |
| `--status` shows `ORIGINAL` | Service not running, or TermService just restarted; check again in a few seconds |

## Limitations

- Only x64 `10.0.17763.3469` is supported (other builds need re-location; x86 DLLs differ in
  instructions, calling convention and offsets).
- Only the **per-user** limit is removed. Windows 10/11 **client** SKUs additionally enforce a
  "single session per machine" rule (see `bServerSku` in `CSLQuery`); this tool will not create
  a second session there.
- On Server SKUs the RDS licensing limits (CALs / 120-day grace period) still apply.
- HVCI / Memory Integrity only constrains kernel code and does not block this user-mode patch.

## Disclaimer

For compatibility and lab use on machines **you own and administer**. Changing the behaviour of
a system service may violate Microsoft's license terms; you are responsible for any consequences.
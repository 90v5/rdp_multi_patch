# How to find the patch bytes (upgrade guide)

**English** | [简体中文](how-to-find-patch-bytes.zh-CN.md)

`termsrv.dll` is recompiled with every Windows update, so function addresses (RVAs) always
change and even the first 9 prologue bytes may differ. This document describes the complete
procedure for locating the two functions again on a new build.

> Targets:
> 1. `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`
> 2. `CUtils::IsSingleSessionPerUser`

---

## 0. Decide whether you need to redo this

```powershell
(Get-Item C:\Windows\System32\termsrv.dll).VersionInfo.FileVersion
```

- Matches a build in [VERSIONS.md](../VERSIONS.md) → the prebuilt exe works as is.
- Build changed → follow this guide.
- The tool logs `ERROR: unexpected bytes` although the version did not change → the file was
  already modified by something else; restore the original first.

Copy the file out and analyze the copy (**never** patch `System32` in place):

```powershell
copy C:\Windows\System32\termsrv.dll .\termsrv.dll
```

---

## 1. Tools

| Tool | Purpose |
|---|---|
| [Ghidra](https://ghidra-sre.org/) (free) or IDA | decompile, confirm function identity |
| Python 3 + `pefile` | compute RVA / file offset (`pip install pefile`) |
| `tools/find_offsets.py` from this repo | find the string and its code references automatically |

Smoke-test the helper:

```bash
python3 tools/find_offsets.py termsrv.dll
```

---

## 2. Find "string → references" with the helper

```bash
python3 tools/find_offsets.py termsrv.dll
```

On `17763.3469` it prints (excerpt):

```
== strings ==
  0x1800f8d58  RVA 0x0f8d58  file 0xf7f58  UTF-16 fSingleSessionPerUser
  0x1800f8d88  RVA 0x0f8d88  file 0xf7f88  ASCII CUtils::IsSingleSessionPerUser
  0x1800fae28  RVA 0x0fae28  file 0xfa028  ASCII CSessionArbitrationHelper::IsSingleSessionPerUserEnabled

== lea references in .text (7) ==
  ref 0x18002ea31  RVA 0x02ea31  file 0x2de31 -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ref 0x18002eaaa  RVA 0x02eaaa  file 0x2deaa -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ref 0x180031a6f  RVA 0x031a6f  file 0x30e6f -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ref 0x180031afb  RVA 0x031afb  file 0x30efb -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ...
```

Key points:

- Each target function has **two** references to `fSingleSessionPerUser` (policy key first,
  then the fallback TS key).
- The references to the ASCII function-name strings are the `%s` arguments of log calls; they
  sit in the same functions and are useful for cross-checking.
- **A reference is not the function entry**: the linker splits error/log code into a cold
  section near the end of `.text`. On `17763.3469` the reference is at `0x18002ea31` while the
  function entry is `0x18000d080`.

---

## 3. Confirm the function entry in Ghidra

1. `File → Import File`, pick `termsrv.dll`; the format is detected as PE. Accept the defaults
   and wait for auto-analysis.
2. `Search → For Strings…`, type `fSingleSessionPerUser`, press Enter; double-click the hit to
   jump to the UTF-16 string in `.rdata`.
3. Right-click the address → `References → Show References to…`. The list contains the
   reference sites printed by the helper.
4. Double-click a reference: the cursor lands inside the function. The Decompiler window shows
   `FUN_xxxxxxxx`.
5. Create/confirm the function (`F`). The address on the function label is the **entry**.
   If Ghidra only sees the cold fragment, follow the callers or search the body (see the
   identification rules below).

### Identify the two functions

**Function A: `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`**

- 2nd parameter is `uint *out`; the function starts with `*out = 1;`
- Registry calls in order:
  - open `Software\Policies\Microsoft\Windows NT\Terminal Services`
  - read `fSingleSessionPerUser`
  - on `0x80070002` (not found) open `System\CurrentControlSet\Control\Terminal Server`
    and read the same value
- Ends with `*out = (value != 0);` and returns 0.

**Function B: `CUtils::IsSingleSessionPerUser`**

- Starts with `VerifyVersionInfoW`, `wSuiteMask = 0x10` (`VER_SUITE_TERMINAL`),
  `VerSetConditionMask(0, 0x40 /*VER_SUITENAME*/, 7 /*VER_OR*/)`
- Then reads `fSingleSessionPerUser` from the same two keys
- 1st parameter is `uint *out`.

> The two look similar (both read the same value). The discriminator is
> `VerifyVersionInfoW` at the top of B; A starts with `*out = 1` and goes straight into the
> registry flow.

---

## 4. Compute RVA and file offset

```
RVA       = function entry VA − ImageBase      # usually 0x180000000, check the PE header
file off  = RVA − section.VirtualAddress + section.PointerToRawData
```

With `pefile`:

```python
import pefile
pe = pefile.PE("termsrv.dll")
rva = 0x0000D080
print(hex(pe.get_offset_from_rva(rva)))   # 0xc480
```

Or use the helper:

```bash
python3 tools/find_offsets.py termsrv.dll --rva 0xD080 --rva 0x172C4
```

It prints the file offset, the current 9 bytes, the state (original / patched / unknown) and a
ready-to-paste C array.

---

## 5. Capture the "original first 9 bytes" for the runtime check

The program verifies the bytes before writing, so a copy of the originals must live in the
code. Use Ghidra's Bytes view or:

```bash
xxd -l 16 -s 0xC480 termsrv.dll
```

Values for `17763.3469`:

| Function | RVA | Original first 9 bytes |
|---|---|---|
| A | `0x0000D080` | `48 89 5C 24 08 48 89 74 24` |
| B | `0x000172C4` | `48 89 5C 24 10 48 89 74 24` |

On a new build these may differ (compiler prologue changes). **Use what you actually read**,
never copy the old values blindly.

---

## 6. Design the patch bytes

x64 calling convention: 1st argument in `rcx`, 2nd in `rdx`.

- Function A's out parameter is the 2nd → `mov dword ptr [rdx], 0`
- Function B's out parameter is the 1st → `mov dword ptr [rcx], 0`

Machine code:

```
A:  C7 02 00 00 00 00   mov dword ptr [rdx], 0
    31 C0               xor eax, eax          ; return 0 (S_OK)
    C3                  ret
    => C7 02 00 00 00 00 31 C0 C3

B:  C7 01 00 00 00 00   mov dword ptr [rcx], 0
    31 C0
    C3
    => C7 01 00 00 00 00 31 C0 C3
```

> `C7 /0 id` is `mov r/m32, imm32`; modrm `02` = `[rdx]`, `01` = `[rcx]`.
> You must clear the out parameter as well — callers read it.

**Why patch the entry instead of an inner branch**: after overwriting 9 bytes at the entry the
rest of the body never executes, and you do not have to reason about how many branches exist.
It is far more stable than flipping a `jz/jnz`.

---

## 7. Update the code and rebuild

1. Edit `g_patches[]` in `rdp_multi_patch.c`:

```c
static const PatchEntry g_patches[] = {
    {
        "CSessionArbitrationHelper::IsSingleSessionPerUserEnabled",
        0x0000D080,                                        /* <- new RVA */
        { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24 },  /* <- new originals */
        { 0xC7, 0x02, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3 }
    },
    {
        "CUtils::IsSingleSessionPerUser",
        0x000172C4,
        { 0x48, 0x89, 0x5C, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24 },
        { 0xC7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x31, 0xC0, 0xC3 }
    },
};
```

2. Rebuild:

```bash
make
```

3. Deploy the new exe, restart the service, confirm `--status` shows `PATCHED`.

---

## 8. Verify

**Static**: dump the patched process memory to a file (or attach Ghidra to the process) and
check that both functions decompile to:

```c
*out = 0;
return 0;
```

**Runtime**:

```bat
rdp_multi_patch.exe --status
```

Both lines must say `PATCHED`; the log shows `OK: patched pid ...`.

**Behaviour**:

- Sign in twice with the same account from two clients → `query session` shows two sessions for
  that account.
- Disconnect one and reconnect → it reconnects to the *disconnected* session (proves the
  "disconnected sessions only" enumeration works).
- The other, active session is not kicked.

---

## 9. Pitfalls

| Pitfall | Explanation |
|---|---|
| Searching only for the prologue bytes | `48 89 5C 24 08` appears in hundreds of functions; always confirm via the string references |
| Treating a reference as the function entry | Hot/cold splitting puts the reference near the end of `.text`; use the Ghidra function label |
| Patching the wrong function | Both read the same registry value; use `VerifyVersionInfoW` to tell B from A |
| Forgetting `expect` | Changing only the RVA triggers `ERROR: unexpected bytes` at runtime |
| Patching `CSessionArbitrationHelperMgr::IsSingleSessionPerUserEnabled` | It also walks the helper list; patch the low-level helper instead |
| 32-bit DLL | x86 uses different instructions, stack-based arguments and offsets; this tool is x64 only |
| Replacing files under System32 while running | WFP blocks it; this solution only touches memory |
| Client SKU | After removing the per-user limit, Win10/11 client still enforces "one session per machine" (`CSLQuery`); that is a different patch |

---

## 10. Appendix: call chain (why these two functions)

```
CSessionArbitrationDesktop::Initialize
  -> CSessionArbitrationHelperMgr::IsSingleSessionPerUserEnabled   (forwards + walks helpers)
      -> CSessionArbitrationHelper::IsSingleSessionPerUserEnabled  <- patch A
      -> result stored at this+0x67C

CSessionArbitrationDesktop::HandleFirstCall
  -> GetSessionsToReconnect
      -> GetSessionForArbitration(flag == 0)
          flag==0 (policy on)  -> Sessions_EnumUserSessions            (all sessions of the user)
          flag==1 (policy off) -> Sessions_EnumDisconnectedUserSessions (disconnected only)
      -> 0 sessions: TryToProceedWithLogon -> TryToCreateNewSession   (new second session)
      -> 1 session : TryToReconnectToSession                          (take over the old one)

CArbRequestSerializer::LockArbitratorForReconnect
CDefaultConnectionHandler::AttempFastReconnectToExistingSession
  -> CUtils::IsSingleSessionPerUser                                <- patch B
```

`TryToCreateNewSession` itself only checks `IsAppServer` / drain mode / `QuerySessionLimit`
(licensing). There is **no** "user already has a session, refuse" check, so forcing A and B to
return 0 is enough to allow concurrent sessions for the same account.

---

## 11. Appendix: one-liners

```bash
# 1) find references
python3 tools/find_offsets.py termsrv.dll

# 2) after confirming entries in Ghidra, check these RVAs
python3 tools/find_offsets.py termsrv.dll --rva 0xD080 --rva 0x172C4

# 3) edit the C source -> build -> deploy
make
```
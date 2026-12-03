# Verified termsrv.dll builds and offsets

**English** | [简体中文](VERSIONS.zh-CN.md)

The patcher verifies the first 9 bytes before writing anything: it patches only when the bytes
match exactly. After a Windows update the build changes, the check fails and you must re-locate
the offsets with [docs/how-to-find-patch-bytes.md](docs/how-to-find-patch-bytes.md), then add a
row here.

| termsrv.dll version | Arch | Patch A RVA | Patch A original 9 bytes | Patch B RVA | Patch B original 9 bytes | Verified |
|---|---|---|---|---|---|---|
| `10.0.17763.3469` | x64 | `0x0000D080` | `48 89 5C 24 08 48 89 74 24` | `0x000172C4` | `48 89 5C 24 10 48 89 74 24` | 2026-12, Ghidra decompile + `--status` |

Notes:

- Patch A = `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`
  (2nd argument is `out` → `mov dword ptr [rdx], 0`)
- Patch B = `CUtils::IsSingleSessionPerUser`
  (1st argument is `out` → `mov dword ptr [rcx], 0`)
- Fixed patch bytes:
  - A: `C7 02 00 00 00 00 31 C0 C3`
  - B: `C7 01 00 00 00 00 31 C0 C3`
- SHA-256 of the original `10.0.17763.3469` file:
  `44eea028d52bc753b576860cbd482b89b0632e137d5a5e579556e021b5177c40`

When adding a build, also update `g_patches[]` in `rdp_multi_patch.c`. To support several
builds at once, turn `g_patches` into a per-version table and select the entry with
`GetFileVersionInfo` on the on-disk `termsrv.dll`.
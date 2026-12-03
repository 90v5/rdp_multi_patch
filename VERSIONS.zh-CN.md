# 已验证的 termsrv.dll 版本与偏移

[English](VERSIONS.md) | **简体中文**

补丁程序在写入前会校验“前 9 字节”：只有字节完全匹配时才会写内存。
系统更新后版本变化，校验失败，需要按
[docs/how-to-find-patch-bytes.zh-CN.md](docs/how-to-find-patch-bytes.zh-CN.md) 重新定位，
然后在本表补一行。

| termsrv.dll 版本 | 架构 | 补丁 A RVA | 补丁 A 原始前 9 字节 | 补丁 B RVA | 补丁 B 原始前 9 字节 | 验证 |
|---|---|---|---|---|---|---|
| `10.0.17763.3469` | x64 | `0x0000D080` | `48 89 5C 24 08 48 89 74 24` | `0x000172C4` | `48 89 5C 24 10 48 89 74 24` | 2026-12，Ghidra 反编译 + `--status` |

说明：

- 补丁 A = `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`
  （第 2 个参数是 `out` → `mov dword ptr [rdx], 0`）
- 补丁 B = `CUtils::IsSingleSessionPerUser`
  （第 1 个参数是 `out` → `mov dword ptr [rcx], 0`）
- 固定补丁字节：
  - A：`C7 02 00 00 00 00 31 C0 C3`
  - B：`C7 01 00 00 00 00 31 C0 C3`
- `10.0.17763.3469` 原始文件 SHA-256：
  `44eea028d52bc753b576860cbd482b89b0632e137d5a5e579556e021b5177c40`

新增版本时，同步修改 `rdp_multi_patch.c` 里的 `g_patches[]`。
如果以后要同时支持多个版本，可以把 `g_patches` 改成“按版本号选择的一张表”，
用 `GetFileVersionInfo` 读磁盘文件版本做匹配即可。
# rdp_multi_patch

[English](README.md) | **简体中文**

让 **同一个 Windows 账号可以同时登录多个 RDP 会话**（关闭“限制每个用户只能使用一个远程桌面服务会话”）。

做法是**只在内存里**给 `TermService` 进程中的 `termsrv.dll` 打 2 处 9 字节补丁：
不改 `C:\Windows\System32\termsrv.dll`，文件保持微软原版、Authenticode 签名有效，
不需要处理 WFP 文件保护，也不用 WinPE 离线替换。

- 目标版本：`termsrv.dll 10.0.17763.3469`（Windows 10 1809 / Server 2019 同内核），x64
- 其他版本：见 [VERSIONS.zh-CN.md](VERSIONS.zh-CN.md)，按
  [docs/how-to-find-patch-bytes.zh-CN.md](docs/how-to-find-patch-bytes.zh-CN.md) 重新定位
- 生效方式：安装为自动启动服务，开机后自动补；`TermService` 重启后 3 秒内自动重补

## 快速开始

```bat
:: 管理员身份运行
rdp_multi_patch.exe --install
rdp_multi_patch.exe --status
```

`--status` 正常输出：

```
TermService pid: 1864
termsrv.dll base: 00007FF8A2C40000
CSessionArbitrationHelper::IsSingleSessionPerUserEnabled   PATCHED  C7 02 00 00 00 00 31 C0 C3
CUtils::IsSingleSessionPerUser                             PATCHED  C7 01 00 00 00 00 31 C0 C3
```

日志：`C:\ProgramData\RdpMultiPatch\rdp_multi_patch.log`
（正常会看到 `OK: patched pid 1864, termsrv base ...`）

## 命令

| 命令 | 说明 |
|---|---|
| `--install` | 创建服务 `RdpMultiPatch`（自动启动、LocalSystem、失败自动重启）并立即启动 |
| `--uninstall` | 停止并删除服务 |
| `--status` | 显示 TermService 里两处代码的当前字节（PATCHED / ORIGINAL / 未知） |
| `--once` | 只补一次（控制台模式，适合脚本/计划任务） |
| `--watch` | 前台常驻，每 3 秒检查并重补（Ctrl+C 退出） |
| 无参数 | 由 SCM 启动时作为服务运行（控制台直接跑则等价 `--watch`） |

不开服务也可以：建一个“开机、SYSTEM”的计划任务跑 `rdp_multi_patch.exe --watch`。

## 原理

Windows 的“单用户单会话”策略 `fSingleSessionPerUser`（默认 1）由 `termsrv.dll` 在会话仲裁时执行：

```
CSessionArbitrationDesktop::Initialize
  └─ CSessionArbitrationHelperMgr::IsSingleSessionPerUserEnabled
       └─ CSessionArbitrationHelper::IsSingleSessionPerUserEnabled   ← 补丁 1（读策略，返回 0/1）

CSessionArbitrationDesktop::GetSessionsToReconnect
  └─ GetSessionForArbitration(flag == 0)
       ├─ 策略开 → Sessions_EnumUserSessions              （该用户全部会话 → 重连，顶掉旧的）
       └─ 策略关 → Sessions_EnumDisconnectedUserSessions   （只枚举已断开会话 → 活动会话被忽略 → 新建会话）

CArbRequestSerializer::LockArbitratorForReconnect / CDefaultConnectionHandler::AttemptFastReconnect
  └─ CUtils::IsSingleSessionPerUser                                  ← 补丁 2
```

补丁把这两个“读策略”的函数入口改成 `*out = 0; return 0;`，等价于全局强制
`fSingleSessionPerUser = 0`，且不受组策略把值改回 `1` 的影响。

| # | 函数 | RVA | 原始前 9 字节 | 补丁字节 | 反汇编 |
|---|---|---|---|---|---|
| 1 | `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled` | `0xD080` | `48 89 5C 24 08 48 89 74 24` | `C7 02 00 00 00 00 31 C0 C3` | `mov dword ptr [rdx],0 ; xor eax,eax ; ret` |
| 2 | `CUtils::IsSingleSessionPerUser` | `0x172C4` | `48 89 5C 24 10 48 89 74 24` | `C7 01 00 00 00 00 31 C0 C3` | `mov dword ptr [rcx],0 ; xor eax,eax ; ret` |

程序运行时用 `base + RVA` 定位（`base` 从模块列表取，ASLR 后不是 `0x180000000`），
先校验前 9 字节，再 `VirtualProtectEx` → `WriteProcessMemory` → 回读验证。

## 项目结构

```
rdp_multi_patch/
├── rdp_multi_patch.c              # 服务 + 定位 + 打补丁 + 看护循环
├── rdp_multi_patch.exe            # 已编译的 x64 程序
├── Makefile                       # mingw 交叉编译
├── VERSIONS.md                    # 已验证版本与偏移表（英文）
├── VERSIONS.zh-CN.md              # 已验证版本与偏移表（中文）
├── docs/
│   ├── how-to-find-patch-bytes.md          # 版本升级定位教程（英文）
│   └── how-to-find-patch-bytes.zh-CN.md    # 版本升级定位教程（中文）
└── tools/
    └── find_offsets.py            # 定位辅助：字符串 / 引用点 / RVA 检查
```

## 构建

```bash
# Linux 交叉编译（需要 gcc-mingw-w64-x86-64）
make
# 等价于
x86_64-w64-mingw32-gcc -O2 -municode -o rdp_multi_patch.exe rdp_multi_patch.c -ladvapi32
```

`make clean` 清理产物。

## 版本升级

系统更新后 `termsrv.dll` 版本变化，程序会因字节不匹配而拒绝补丁（日志 `ERROR: unexpected bytes`），
此时按 [docs/how-to-find-patch-bytes.zh-CN.md](docs/how-to-find-patch-bytes.zh-CN.md) 重新定位两个函数入口，
更新 `rdp_multi_patch.c` 里 `g_patches[]` 的 `rva` / `expect` 后重新编译，并在
[VERSIONS.zh-CN.md](VERSIONS.zh-CN.md) 记一行。

辅助工具：

```bash
python3 tools/find_offsets.py termsrv.dll                              # 找字符串和引用点
python3 tools/find_offsets.py termsrv.dll --rva 0xD080 --rva 0x172C4  # 检查指定 RVA
```

## 生效与卸载

- 安装后最长 3 秒内完成；对新登录的会话立即生效，已存在的会话不受影响，**不需要重启**。
- `--uninstall` 后内存补丁仍在，直到 `TermService` 重启（或重启系统）才恢复。
  想立刻恢复：`net stop TermService && net start TermService`（会断开现有 RDP 会话）。

## 失败处理

| 现象 | 原因 / 处理 |
|---|---|
| `WAIT: TermService is not running` | 服务没启动，正常；服务起来会自动补 |
| `WAIT: termsrv.dll not loaded yet` | 模块还没加载，等下一轮 |
| `ERROR: unexpected bytes ...` | 版本不对或已被别的补丁改过；按教程重新定位 |
| `ERROR: OpenProcess ... failed` | 没以 LocalSystem/管理员运行；服务默认 LocalSystem |
| `--status` 显示 `ORIGINAL` | 服务没跑或 TermService 刚重启，几秒后再看 |

## 限制

- 只支持 x64 的 `10.0.17763.3469`（其它版本需重新定位；x86 DLL 指令与偏移完全不同）。
- 只解除“**同一用户**一个会话”的限制。Windows 10/11 **客户端 SKU** 还有“整机同时只允许一个会话”的限制
  （`CSLQuery` 的 `bServerSku` 等判断），那种情况需要另做多会话补丁，本工具不会让客户端 SKU 出现第二个会话。
- Server SKU 上仍受 RDS 授权（CAL / 120 天宽限期）约束。
- HVCI / 内存完整性只约束内核代码，不影响本方案对用户态 `svchost.exe` 代码页的修改。

## 免责

仅供在**自己拥有管理权限的机器**上做兼容性/实验用途。修改系统服务行为可能违反微软许可条款，
由此产生的一切后果由使用者承担。
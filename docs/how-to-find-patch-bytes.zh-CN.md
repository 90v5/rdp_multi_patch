# 如何查找补丁字节（版本升级指南）

[English](how-to-find-patch-bytes.md) | **简体中文**

`termsrv.dll` 每次系统更新都会重编译，函数地址（RVA）必然变化，前 9 字节的序言也可能变。
本文记录“拿到一个新版本后，如何重新找到这两个函数、取到偏移、验证补丁”的完整套路。

> 目标：找到并改掉这两个“读策略”的函数
> 1. `CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`
> 2. `CUtils::IsSingleSessionPerUser`

---

## 0. 先确认要不要重做

```powershell
(Get-Item C:\Windows\System32\termsrv.dll).VersionInfo.FileVersion
```

- 和 [VERSIONS.zh-CN.md](../VERSIONS.zh-CN.md) 里记录的一致 → 直接用现成 exe。
- 版本变了 → 走本文流程。
- 程序报 `ERROR: unexpected bytes ...` 而版本没变 → 说明文件被别的补丁改过，先还原原版。

把目标文件复制出来分析（**不要**在 `System32` 上原地改）：

```powershell
copy C:\Windows\System32\termsrv.dll .\termsrv.dll
```

---

## 1. 准备工具

| 工具 | 用途 |
|---|---|
| [Ghidra](https://ghidra-sre.org/)（免费）或 IDA | 反编译、确认函数身份 |
| Python 3 + `pefile` | 算 RVA/文件偏移（`pip install pefile`） |
| 本仓库 `tools/find_offsets.py` | 自动找字符串和代码引用点 |

检查脚本可用：

```bash
python3 tools/find_offsets.py termsrv.dll
```

---

## 2. 用脚本找“字符串 → 引用点”

```bash
python3 tools/find_offsets.py termsrv.dll
```

在 `17763.3469` 上会输出（节选）：

```
== 字符串 ==
  0x1800f8d58  RVA 0x0f8d58  文件 0xf7f58  UTF-16 fSingleSessionPerUser
  0x1800f8d88  RVA 0x0f8d88  文件 0xf7f88  ASCII CUtils::IsSingleSessionPerUser
  0x1800fae28  RVA 0x0fae28  文件 0xfa028  ASCII CSessionArbitrationHelper::IsSingleSessionPerUserEnabled

== .text 中的 lea 引用（7 处）==
  ref 0x18002ea31  RVA 0x02ea31  文件 0x2de31 -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ref 0x18002eaaa  RVA 0x02eaaa  文件 0x2deaa -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ref 0x180031a6f  RVA 0x031a6f  文件 0x30e6f -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ref 0x180031afb  RVA 0x031afb  文件 0x30efb -> 0x1800f8d58 (UTF-16 fSingleSessionPerUser)
  ...
```

关键点：

- 每个目标函数会出现 **2 处** 指向 `fSingleSessionPerUser` 的引用（先读策略键，失败再读 TS 键）。
- 另外几处指向 ASCII 函数名，是日志里的 `%s`，也在同一函数内，可用来交叉确认。
- **引用点 ≠ 函数入口**：链接器会把错误处理/日志拆到 `.text` 尾部的“冷代码段”，
  所以引用点可能在 `0x18002ea31`，而函数入口在 `0x18000d080`。

---

## 3. 在 Ghidra 里确认函数入口

1. `File → Import File`，选 `termsrv.dll`，Format 会自动识别为 PE，一路默认，等自动分析完成。
2. `Search → For Strings…`，输入 `fSingleSessionPerUser`，回车；双击结果跳到 `.rdata` 里的 UTF-16 字符串。
3. 在该地址上右键 → `References → Show References to…`，列表里就是脚本输出的那些引用点。
4. 双击任意一个引用，光标落到函数体内；在 Decompiler 窗口看到 `FUN_xxxxxxxx`，这就是包含它的函数。
5. 把该函数建好（`F`），函数标签上的地址就是**入口**（注意：如果 Ghidra 把它识别成“冷段的一部分”，
   入口可能不对，这时看调用它的地方或按 `Ctrl+Shift+F` 搜函数体，见下面的判定规则）。

### 判定函数身份（别认错）

**函数 A：`CSessionArbitrationHelper::IsSingleSessionPerUserEnabled`**

- 参数第 2 个是 `uint *out`，函数开头有 `*out = 1;`
- 依次调用注册表 API：
  - 打开 `Software\Policies\Microsoft\Windows NT\Terminal Services`
  - 读 `fSingleSessionPerUser`
  - 若返回 `0x80070002`（找不到），再打开 `System\CurrentControlSet\Control\Terminal Server` 读同一个值
- 结尾 `*out = (value != 0);`，返回 0。

**函数 B：`CUtils::IsSingleSessionPerUser`**

- 开头调用 `VerifyVersionInfoW`，结构体里 `wSuiteMask = 0x10`（`VER_SUITE_TERMINAL`），
  `VerSetConditionMask(0, 0x40 /*VER_SUITENAME*/, 7 /*VER_OR*/)`
- 之后同样读上面两个注册表键里的 `fSingleSessionPerUser`
- 参数第 1 个是 `uint *out`。

> 两个函数长得像（都读同一个键）。区分点：B 开头有 `VerifyVersionInfoW`；
> A 的开头是 `*out = 1` 然后直接进 `RegOpenKeyEx` 流程。

---

## 4. 算 RVA 和文件偏移

```
RVA        = 函数入口 VA − ImageBase          # 通常是 0x180000000，以 PE 头为准
文件偏移   = RVA − 所在节.VirtualAddress + 所在节.PointerToRawData
```

用 `pefile` 最省事：

```python
import pefile
pe = pefile.PE("termsrv.dll")
rva = 0x0000D080
print(hex(pe.get_offset_from_rva(rva)))   # 0xc480
```

本仓库脚本也能直接查：

```bash
python3 tools/find_offsets.py termsrv.dll --rva 0xD080 --rva 0x172C4
```

输出会给出文件偏移、当前 9 字节、状态（原始/已打补丁/未知），以及可直接粘贴的 C 数组。

---

## 5. 取“原始前 9 字节”做运行时自校验

程序在写内存前必须确认自己没认错函数，所以要在 C 代码里存一份原始字节。
用 Ghidra 的 Bytes 视图或：

```bash
xxd -l 16 -s 0xC480 termsrv.dll
```

`17763.3469` 的值：

| 函数 | RVA | 原始前 9 字节 |
|---|---|---|
| A | `0x0000D080` | `48 89 5C 24 08 48 89 74 24` |
| B | `0x000172C4` | `48 89 5C 24 10 48 89 74 24` |

新版本里这两串可能会变（编译器序言不同），**以你实际读到的为准**，
不要照抄旧版本的值。

---

## 6. 设计补丁字节

x64 调用约定：第 1 个参数在 `rcx`，第 2 个在 `rdx`。

- 函数 A 的 out 是第 2 个参数 → `mov dword ptr [rdx], 0`
- 函数 B 的 out 是第 1 个参数 → `mov dword ptr [rcx], 0`

对应机器码：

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

> `C7 /0 id` 是 `mov r/m32, imm32`；modrm `02` = `[rdx]`，`01` = `[rcx]`。
> 只想改返回值、保留 out 原值是不行的——上层会读 out，必须一起清零。

**为什么改入口而不是改里层判断**：入口 9 字节覆盖后，函数体后面的代码不会再执行，
也不用关心它内部有几个分支；比找 `jz/jnz` 去翻转稳得多。

---

## 7. 更新程序并编译

1. 打开 `rdp_multi_patch.c`，改 `g_patches[]`：

```c
static const PatchEntry g_patches[] = {
    {
        "CSessionArbitrationHelper::IsSingleSessionPerUserEnabled",
        0x0000D080,                                        /* ← 新 RVA */
        { 0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24 },  /* ← 新原始字节 */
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

2. 重新编译：

```bash
make
```

3. 在目标机更新 exe，重启服务，`--status` 确认 PATCHED。

---

## 8. 验证

**静态**：把打过补丁的进程内存 dump 成文件（或直接用 Ghidra 调试附加），
两个函数应反编译成：

```c
*out = 0;
return 0;
```

**动态**：

```bat
rdp_multi_patch.exe --status
```

两行都应是 `PATCHED`；日志出现 `OK: patched pid ...`。

**行为**：

- 同一账号从两台设备 RDP 登录 → `query session` 能看到两条属于该账号的会话；
- 断开其中一个再重连 → 应连回**断开的那个**（说明“只枚举已断开会话”的逻辑正常工作）；
- 另一个正在使用的会话不会被顶掉。

---

## 9. 常见坑

| 坑 | 说明 |
|---|---|
| 只用序言字节全局搜索 | `48 89 5C 24 08` 这类序言在 DLL 里有成百上千个，必须配合字符串引用确认 |
| 把引用点当函数入口 | 热/冷代码拆分后，引用点在 `.text` 尾部，入口在别处；以 Ghidra 的函数标签为准 |
| 改错函数 | 两个函数都读同一个注册表值，务必用 `VerifyVersionInfoW` 区分 B 与 A |
| 忘了改 `expect` | 只改 RVA 不改原始字节，运行时会 `ERROR: unexpected bytes` |
| 改 `CSessionArbitrationHelperMgr::IsSingleSessionPerUserEnabled` | 它还会遍历 helper 列表，改底层 helper 更干净、副作用更小 |
| 32 位 DLL | x86 的指令、调用约定（栈上传参）、偏移全不同，本工具只支持 x64 |
| 在运行中替换 System32 文件 | WFP 会拦；本方案只改内存，不要动文件 |
| 客户端 SKU | 解除“单用户”后，Win10/11 客户端仍受“整机一个会话”限制，那是另一处逻辑（`CSLQuery`） |

---

## 10. 附：调用链（帮助你理解为什么是这两处）

```
CSessionArbitrationDesktop::Initialize
  → CSessionArbitrationHelperMgr::IsSingleSessionPerUserEnabled   (仅转发 + 遍历 helper)
      → CSessionArbitrationHelper::IsSingleSessionPerUserEnabled  ← 补丁 A
      → 结果存入 this+0x67C

CSessionArbitrationDesktop::HandleFirstCall
  → GetSessionsToReconnect
      → GetSessionForArbitration(flag == 0)
          flag==0（策略开）→ Sessions_EnumUserSessions            （该用户全部会话）
          flag==1（策略关）→ Sessions_EnumDisconnectedUserSessions（仅已断开会话）
      → 0 个会话：TryToProceedWithLogon → TryToCreateNewSession   （新建第二个会话）
      → 1 个会话：TryToReconnectToSession                        （顶掉/接管旧的）

CArbRequestSerializer::LockArbitratorForReconnect
CDefaultConnectionHandler::AttempFastReconnectToExistingSession
  → CUtils::IsSingleSessionPerUser                                ← 补丁 B
```

`TryToCreateNewSession` 内部只检查 `IsAppServer` / drain 模式 / `QuerySessionLimit`（许可），
**没有**“该用户已有会话就拒绝”的判断，所以把 A、B 改成恒 0 就足以放开同账号并发。

---

## 11. 附：一条命令速查

```bash
# 1) 找引用点
python3 tools/find_offsets.py termsrv.dll

# 2) 在 Ghidra 里确认入口后，检查这两个 RVA
python3 tools/find_offsets.py termsrv.dll --rva 0xD080 --rva 0x172C4

# 3) 改 C 代码 → 编译 → 部署
make
```
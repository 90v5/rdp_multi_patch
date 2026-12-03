#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在 termsrv.dll 里定位 “单用户单会话” 策略读取函数，帮助版本升级后重新取偏移。

它做三件事：
  1. 打印文件版本、镜像基址、节表；
  2. 找到 UTF-16 字符串 `fSingleSessionPerUser`，再扫描 .text 里指向它的
     RIP-relative `lea`（x64 典型的取字符串地址方式），列出所有引用点；
  3. 给出每个引用点附近的代码块起点、原始字节，便于在 Ghidra/IDA 里确认函数入口。

注意：脚本只能给出**引用点**，函数入口（可能因热/冷代码拆分而离引用点很远）
必须在反汇编器里确认。定位流程见 docs/如何查找补丁字节.md。

用法:
  python3 tools/find_offsets.py termsrv.dll
  python3 tools/find_offsets.py termsrv.dll --rva 0xD080 --rva 0x172C4

依赖: pip install pefile
"""

import argparse
import struct
import sys

try:
    import pefile
except ImportError:
    sys.exit("需要 pefile：pip install pefile")

STR_UTF16 = "fSingleSessionPerUser"
STR_ASCII = [
    "CSessionArbitrationHelper::IsSingleSessionPerUserEnabled",
    "CUtils::IsSingleSessionPerUser",
]

# x64 里 `lea r64, [rip+disp32]` 的 modrm（mod=00, rm=101）
LEA_MODRM = {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D}

# 2024-11 之前 17763.3469 上两个函数入口的原始前 9 字节（只用于状态提示）
KNOWN = [
    ("可能为 IsSingleSessionPerUserEnabled",
     bytes.fromhex("48895C240848897424"),
     bytes.fromhex("C7020000000031C0C3")),
    ("可能为 CUtils::IsSingleSessionPerUser",
     bytes.fromhex("48895C241048897424"),
     bytes.fromhex("C7010000000031C0C3")),
]


def fmt(b):
    return " ".join(f"{x:02X}" for x in b)


def file_version(pe):
    info = {}
    for fi in getattr(pe, "FileInfo", []) or []:
        for entry in fi:
            if getattr(entry, "Key", b"") == b"StringFileInfo":
                for st in entry.StringTable:
                    for k, v in st.entries.items():
                        info[k.decode(errors="replace")] = v.decode(errors="replace")
    return info


def section_for_rva(pe, rva):
    for s in pe.sections:
        size = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + size:
            return s
    return None


def find_all(data, needle):
    i = 0
    while True:
        i = data.find(needle, i)
        if i < 0:
            return
        yield i
        i += 1


def scan_lea(data, base_rva, image_base, target_vas):
    """在给定节数据里找 `lea r64,[rip+disp32]`，返回 [(节内偏移, 目标VA)]。"""
    out = []
    n = len(data)
    i = 0
    while i + 7 <= n:
        if data[i] in (0x48, 0x4C) and data[i + 1] == 0x8D and data[i + 2] in LEA_MODRM:
            disp = struct.unpack_from("<i", data, i + 3)[0]
            end_va = image_base + base_rva + i + 7
            target = end_va + disp
            if target in target_vas:
                out.append((i, target))
            i += 7
        else:
            i += 1
    return out


def chunk_start(text, idx):
    """从引用点向前找 `CC CC` 填充，返回填充之后的偏移（疑似代码块起点）。"""
    j = idx
    while j > 1:
        if text[j - 1] == 0xCC and text[j - 2] == 0xCC:
            while j < idx and text[j] == 0xCC:
                j += 1
            return j
        j -= 1
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dll", help="termsrv.dll 路径")
    ap.add_argument("--rva", action="append", default=[], type=lambda x: int(x, 0),
                    help="额外检查的函数 RVA，可重复，如 --rva 0xD080")
    args = ap.parse_args()

    pe = pefile.PE(args.dll, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
    ])
    image_base = pe.OPTIONAL_HEADER.ImageBase
    data = open(args.dll, "rb").read()

    info = file_version(pe)
    print(f"文件      : {args.dll}")
    print(f"FileVersion: {info.get('FileVersion', '?')}")
    print(f"ProductVersion: {info.get('ProductVersion', '?')}")
    print(f"ImageBase : {image_base:#x}")
    print(f"节        : " + ", ".join(
        f"{s.Name.rstrip(chr(0).encode()).decode()}={s.VirtualAddress:#x}/{s.SizeOfRawData:#x}"
        for s in pe.sections))
    print()

    text = pe.sections[0]
    for s in pe.sections:
        if s.Name.rstrip(b"\x00") == b".text":
            text = s
    text_rva = text.VirtualAddress
    text_off = text.PointerToRawData
    text_data = data[text_off:text_off + text.SizeOfRawData]

    # 1) 字符串位置
    targets = {}
    for off in find_all(data, STR_UTF16.encode("utf-16-le")):
        rva = pe.get_rva_from_offset(off)
        if rva is None:
            continue
        vas = image_base + rva
        targets[vas] = ("UTF-16 fSingleSessionPerUser", off, rva)
    for s in STR_ASCII:
        for off in find_all(data, s.encode("ascii")):
            rva = pe.get_rva_from_offset(off)
            if rva is None:
                continue
            targets[image_base + rva] = (f"ASCII {s}", off, rva)

    print("== 字符串 ==")
    for va, (what, off, rva) in sorted(targets.items()):
        print(f"  {va:#x}  RVA {rva:#08x}  文件 {off:#x}  {what}")

    # 2) .text 里指向这些字符串的 lea
    refs = scan_lea(text_data, text_rva, image_base, set(targets))
    print(f"\n== .text 中的 lea 引用（{len(refs)} 处）==")
    for idx, target in refs:
        va = image_base + text_rva + idx
        rva = text_rva + idx
        foff = text_off + idx
        what = targets[target][0]
        print(f"  ref {va:#x}  RVA {rva:#08x}  文件 {foff:#x} -> {target:#x} ({what})")
        print(f"      前8字节: {fmt(text_data[max(0, idx-8):idx])}")
        print(f"      后8字节: {fmt(text_data[idx:idx+8])}")
        cs = chunk_start(text_data, idx)
        cs_va = image_base + text_rva + cs
        print(f"      疑似代码块起点 {cs_va:#x} (RVA {text_rva + cs:#08x}) "
              f"首16字节: {fmt(text_data[cs:cs+16])}")

    print("\n提示：以上只是引用点；请在 Ghidra/IDA 中把引用所在函数建好，")
    print("      函数入口（标签地址）才是要写进 g_patches[].rva 的值。")

    # 3) 直接检查给定 RVA
    if args.rva:
        print("\n== 指定 RVA 检查 ==")
        for rva in args.rva:
            try:
                foff = pe.get_offset_from_rva(rva)
            except Exception:
                print(f"  RVA {rva:#x}: 不在任何节内")
                continue
            cur = data[foff:foff + 9]
            state = "未知"
            hint = ""
            for name, orig, patched in KNOWN:
                if cur == patched:
                    state, hint = "已打补丁", name
                elif cur == orig:
                    state, hint = "原始", name
            print(f"  RVA {rva:#08x} 文件 {foff:#08x}  {fmt(cur)}  -> {state} {hint}")
            if state == "原始":
                print(f"      可在 C 里用 expect = {{ {', '.join(f'0x{b:02X}' for b in cur)} }}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
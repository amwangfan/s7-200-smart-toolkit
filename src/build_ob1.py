#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_ob1.py — STL 源文件 → 完整 OB1 块镜像（全自研链路：s7asm + block）

用法：
  python build_ob1.py prog.stl -o prog.ob1.bin
  python build_ob1.py prog.stl --verify     # 组块后立即拆包校验结构
"""
import argparse
import os
import struct
import sys


from s7asm import assemble, assemble_with_bounds  # noqa: E402
from block import build_ob1_block_v2    # noqa: E402
from blob_codec import split_block, sec2_unpack   # noqa: E402


def load_stl(path):
    """读 STL 文本：处理 \\ 续行，去掉空行"""
    text = open(path, encoding="utf-8").read()
    text = text.replace("\\\n", " ")          # 续行合并
    return text.splitlines()


def main():
    ap = argparse.ArgumentParser(description="STL → OB1 块镜像构建器")
    ap.add_argument("stl", help="STL 源文件")
    ap.add_argument("-o", "--output", help="输出块文件（缺省 <输入>.ob1.bin）")
    ap.add_argument("--bare", action="store_true",
                    help="不嵌入 USS 库 POU（即使程序 CALL USS_*）")
    ap.add_argument("--verify", action="store_true", help="构建后拆包自检")
    ap.add_argument("--donor", help="含 USS 库的捐块路径（OB1 块镜像）")
    args = ap.parse_args()

    lines = load_stl(args.stl)
    stream, net_sizes, net_titles = assemble_with_bounds(lines)
    print(f"[汇编] {len(lines)} 行 → 指令流 {len(stream)}B，网络 {len(net_sizes)} 个: {net_sizes}")

    # 程序里出现 CALL USS_* 时默认嵌入库 POU（保持目录-代码一致）
    uses_uss = b'\xfe\x23' in stream
    library = uses_uss and not args.bare
    if library and not args.donor:
        print("[警告] 程序含 USS 库调用但未提供 --donor 捐块，降级为 bare 模式"
              "（PLC 上运行 USS 部分需库 POU）")
        library = False
    block = build_ob1_block_v2(stream, net_sizes, library=library,
                               donor=args.donor) if library else \
        build_ob1_block_v2(stream, net_sizes, library=False)
    out = args.output or (os.path.splitext(args.stl)[0] + ".ob1.bin")
    open(out, "wb").write(block)
    print(f"[组块] {len(block)}B → {out}（{'含 USS 库 POU' if library else 'bare'}）")

    if args.verify:
        hdr, code, sec2 = split_block(block)
        assert hdr[:2] == b"pp" and hdr[5] == 0x08
        assert struct.unpack(">I", hdr[8:12])[0] == len(block)
        assert code[:7] == b"\xfe\x9c\x01\x4a\x82\x94\x07"
        assert stream in code, "指令流未完整落入代码段"
        tag, plain, _ = sec2_unpack(sec2)
        # 词数组必须恰好铺满代码段
        words = []
        s = 0
        while s < len(code):
            w = struct.unpack('<H', plain[2 * len(words):2 * len(words) + 2])[0]
            words.append(w)
            s += w
        assert s == len(code), f"词数组铺不满代码段: {s} != {len(code)}"
        # MAIN 首个词 = 7 + 网络0
        assert words[0] == 7 + net_sizes[0]
        print(f"[自检] 通过：头/长度/代码段前缀/指令流嵌入/词数组铺满/元数据解压 全部 OK "
              f"(code={len(code)}B sec2={len(sec2)}B tag={tag.hex()} 词数={len(words)})")


if __name__ == "__main__":
    main()

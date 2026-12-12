#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_sdb_db.py — SDB0/DB1 解析器+编译器自测

自测内容：
  1. 解析样本目录中全部 *_SDB0.bin / *_DB1.bin（结构断言）；
  2. round-trip：解析 → 重新生成 → 逐字节比对（屏蔽块头 [16:28] 时间戳）；
  3. 用 demo 规格生成新 SDB0/DB1，过 blob_codec.split_block 结构自检并回读解析；
  4. 回归：ladparse 解析样本中的 OB1 不报错（确认未触碰既有代码路径）。

用法：
  python3 selftest_sdb_db.py [样本块目录]     # 缺省 ../blocks
"""
from __future__ import annotations

import glob
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

from blob_codec import split_block  # noqa: E402
import db_build  # noqa: E402
import sdb_build  # noqa: E402

FAILED = 0


def check(ok: bool, msg: str):
    global FAILED
    print(("PASS" if ok else "FAIL"), "-", msg)
    if not ok:
        FAILED += 1


def roundtrip(raw: bytes, parse, spec_fn, rebuild):
    """解析→重建→比对（屏蔽时间戳）。返回 (ok, rebuilt)。"""
    spec = spec_fn(parse(raw))
    a, b = bytearray(raw), bytearray(rebuild(spec))
    a[16:28] = b[16:28] = bytes(12)
    return bytes(a) == bytes(b), bytes(b)


def main():
    blocks_dir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_HERE, "..", "blocks")
    sdb_files = sorted(glob.glob(os.path.join(blocks_dir, "*_SDB0.bin")))
    db_files = sorted(glob.glob(os.path.join(blocks_dir, "*_DB1.bin")))
    ob_files = sorted(glob.glob(os.path.join(blocks_dir, "*_OB1.bin")))
    print(f"样本目录: {os.path.abspath(blocks_dir)}")
    print(f"发现 SDB0×{len(sdb_files)} DB1×{len(db_files)} OB1×{len(ob_files)}")
    if not sdb_files or not db_files:
        print("!! 未找到样本，跳过样本自测" )

    # 1+2. 解析 + round-trip
    for f in sdb_files:
        raw = open(f, "rb").read()
        name = os.path.basename(f)
        try:
            parsed = sdb_build.parse_sdb0(raw)
            n_rec = len(parsed["records"])
            ok, _ = roundtrip(raw, sdb_build.parse_sdb0,
                              sdb_build.spec_from_parsed, sdb_build.build_sdb0)
            check(ok and n_rec == 27,
                  f"{name}: 解析 {n_rec} 条记录，round-trip {'一致' if ok else '不一致'}")
        except Exception as e:
            check(False, f"{name}: 解析异常 {e}")
    for f in db_files:
        raw = open(f, "rb").read()
        name = os.path.basename(f)
        try:
            parsed = db_build.parse_db1(raw)
            ok, _ = roundtrip(raw, db_build.parse_db1,
                              db_build.spec_from_parsed, db_build._build_db1_roundtrip)
            check(ok, f"{name}: 解析成功（Area1={parsed['area1_len']}B，"
                      f"页名={parsed['area3']['tabs'][0]['name']!r}），"
                      f"round-trip {'一致' if ok else '不一致'}")
        except Exception as e:
            check(False, f"{name}: 解析异常 {e}")

    # 3. demo 规格生成 + 结构自检 + 回读
    sdb_spec = {
        "port0": {"station": 5, "baud": 19200},
        "startup": {"mode": "RUN"},
        "retentive": [
            {"area": "V", "width": "BYTE", "offset": 100, "count": 200},
            {"area": "M", "width": "BYTE", "offset": 14, "count": 18},
        ] + [{"area": "V", "width": "BYTE", "offset": 0, "count": 0}] * 4,
        "background_time": 15,
        "security": {"level": 2},
        "ethernet": {"ip": "192.168.2.1", "mask": "255.255.255.0",
                     "gateway": "0.0.0.0"},
    }
    blk = sdb_build.build_sdb0(sdb_spec)
    try:
        hdr, code, sec2 = split_block(blk)
        back = sdb_build.parse_sdb0(blk)
        r0 = [r for r in back["records"] if "port0" in r][0]
        rr = [r["retentive"] for r in back["records"] if "retentive" in r]
        check(len(code) == 432 and len(sec2) == 0
              and r0["port0"] == {"station": 5, "baud_code": 2, "baud": 19200}
              and rr[0]["count"] == 200 and rr[0]["offset"] == 100
              and rr[1]["area"] == "M" and rr[1]["count"] == 18,
              "生成的 SDB0 过结构自检且字段回读一致")
    except Exception as e:
        check(False, f"生成的 SDB0 自检异常 {e}")

    db_spec = {"page_name": "页面_1", "values": [
        {"addr": 0, "type": "BYTE", "value": "16#7F"},
        {"addr": 1, "type": "INT", "value": -2},
        {"addr": 3, "type": "WORD", "value": 4660},
        {"addr": 5, "type": "DINT", "value": -70000},
        {"addr": 9, "type": "DWORD", "value": "16#DEADBEEF"},
        {"addr": 13, "type": "REAL", "value": 3.25},
        {"addr": 17, "type": "STRING", "value": "abc"}]}
    blk = db_build.build_db1(db_spec)
    expect = bytes.fromhex("7f" "fffe" "1234" "fffeee90" "deadbeef"
                           "40500000" "616263")
    try:
        hdr, area1, area3 = split_block(blk)
        back = db_build.parse_db1(blk)
        check(area1 == expect
              and back["area3"]["tabs"][0]["name"] == "页面_1"
              and db_build.area3_unpack(area3) is not None,
              "生成的 DB1 过结构自检且 Area1 值镜像逐字节正确（大端/原样字符）")
    except Exception as e:
        check(False, f"生成的 DB1 自检异常 {e}")

    # 4. 回归：ladparse 解析 OB1 样本
    if ob_files:
        import ladparse
        for f in ob_files:
            name = os.path.basename(f)
            try:
                model = ladparse.parse_block(f)
                check(True, f"{name}: ladparse 回归 OK（{len(model.get('pous', []))} POU）")
            except Exception as e:
                check(False, f"{name}: ladparse 回归异常 {e}")

    print()
    print("=" * 40)
    print("自测结果:", "全部通过" if FAILED == 0 else f"{FAILED} 项失败")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
download_block.py — 把一个块镜像下载进 S7-200 SMART（逆向协议实现）

用法：
  python download_block.py <块文件> [--ip 192.168.1.10] [--no-delete] [--keep-stop]
  例：python download_block.py ../blocks/13_OB1.bin --ip 192.168.1.10

流程：连接 → (可选)_DELE → 0xFA → 0xFB×N → 0xFC → _INSE → (默认)恢复 RUN
安全：默认下载前 STOP、完成后热启动回 RUN；--keep-stop 保持停机。
"""
import argparse
import os
import sys
import time


from s7conn import Smart200                       # noqa: E402
from download import download_file   # noqa: E402


def main():
    ap = argparse.ArgumentParser(description="S7-200 SMART 块下载器（0xFA 协议）")
    ap.add_argument("blockfile", help="块镜像文件（pp 签名，如 backups/11_OB1.bin）")
    ap.add_argument("--ip", default="192.168.1.10")
    ap.add_argument("--no-delete", action="store_true", help="跳过下载前删除旧块")
    ap.add_argument("--keep-stop", action="store_true", help="完成后保持 STOP")
    args = ap.parse_args()

    with Smart200(ip=args.ip) as plc:
        print(f"[连接] {args.ip} OK，协商 PDU={getattr(plc.client, 'pdu_length', '?')}")
        print("[步骤] PLC → STOP")
        plc.client.plc_stop()
        time.sleep(1.0)
        try:
            download_file(plc, args.blockfile, delete_first=not args.no_delete,
                          on_progress=lambda done, total:
                          print(f"    进度 {done}/{total} ({done*100//total}%)"))
        finally:
            if not args.keep_stop:
                print("[步骤] PLC → RUN（热启动）")
                time.sleep(0.5)
                plc.client.plc_hot_start()
        print("[完成]")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
discover.py — S7-200 SMART 设备发现（对标 Micro/WIN 的"查找 CPU"）

三种手段叠加：
  1. LLDP 被动监听：SMART200 每 ~5s 广播 LLDP，含端口描述与管理 IP（最可靠）
  2. ARP 主动扫描：对指定网段发 ARP 谁-alive
  3. S7 握手探测：对候选 IP 的 102 端口做 COTP 连接确认是 S7 设备

用法：sudo python discover.py [网卡] [网段CIDR]
  例：sudo python discover.py enp0s31f6 192.168.1.0/24
注意：本机需先在目标网段有 IP（LLDP 监听不需要同网段，ARP 扫描需要）
"""
import socket
import struct
import sys
import threading
import time

LLDP_MCAST = "01:80:c2:00:00:0e"
ETH_P_LLDP = 0x88CC


def llp_listen(iface, duration=12):
    """被动监听 LLDP 帧，提取 (源MAC, 端口描述, 管理IP)"""
    found = {}

    def parse(data):
        src = ":".join(f"{b:02x}" for b in data[6:12])
        pos = 14
        desc = None
        mgmt = None
        while pos + 2 <= len(data):
            tlv = struct.unpack(">H", data[pos:pos+2])[0]
            ttype, tlen = tlv >> 9, tlv & 0x1FF
            body = data[pos+2:pos+2+tlen]
            if ttype == 0:
                break
            if ttype == 4:      # Port Description
                desc = body.decode(errors="replace")
            elif ttype == 8:    # Management Address
                try:
                    alen = body[0]
                    if body[1] == 1 and alen == 5:   # IPv4
                        mgmt = socket.inet_ntoa(body[2:6])
                except Exception:
                    pass
            pos += 2 + tlen
        return src, desc, mgmt

    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_LLDP))
        s.bind((iface, 0))
        s.settimeout(1)
    except PermissionError:
        print("需要 root（AF_PACKET）")
        return found
    t0 = time.monotonic()
    while time.monotonic() - t0 < duration:
        try:
            data = s.recv(1600)
        except socket.timeout:
            continue
        src, desc, mgmt = parse(data)
        if src not in found:
            found[src] = {"desc": desc, "ip": mgmt}
            print(f"  [LLDP] {src}  ip={mgmt}  {desc}")
    s.close()
    return found


def s7_probe(ip, timeout=2):
    """COTP 握手探测：能建 S7 连接即为 S7 设备"""
    params = bytes([0xC1, 0x02, 0x01, 0x00, 0xC2, 0x02, 0x03, 0x00, 0xC0, 0x01, 0x0A])
    cotp = bytes([len(params) + 6, 0xE0, 0, 0, 0, 1, 0]) + params
    tpkt = bytes([0x03, 0x00]) + struct.pack(">H", 4 + len(cotp)) + cotp
    try:
        s = socket.create_connection((ip, 102), timeout=timeout)
        s.sendall(tpkt)
        resp = s.recv(64)
        s.close()
        return len(resp) > 5 and resp[5] == 0xD0
    except OSError:
        return False


def arp_scan(iface, cidr):
    """用系统 arping 扫网段（需 root）"""
    import subprocess
    net = cidr.split("/")[0].rsplit(".", 1)[0]
    alive = []
    procs = []
    for i in range(1, 255):
        ip = f"{net}.{i}"
        p = subprocess.Popen(["arping", "-c", "1", "-w", "1", "-I", iface, ip],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append((ip, p))
    for ip, p in procs:
        if p.wait() == 0:
            alive.append(ip)
    return alive


def main():
    iface = sys.argv[1] if len(sys.argv) > 1 else "enp0s31f6"
    cidr = sys.argv[2] if len(sys.argv) > 2 else "192.168.1.0/24"
    print(f"[1/3] LLDP 监听 {iface} 12 秒…")
    lldp = llp_listen(iface)
    print(f"[2/3] ARP 扫描 {cidr}…")
    try:
        alive = arp_scan(iface, cidr)
    except PermissionError:
        print("  ARP 扫描需要 root，跳过")
        alive = [v["ip"] for v in lldp.values() if v["ip"]]
    print(f"  存活 {len(alive)} 台: {alive}")
    print(f"[3/3] S7 握手探测 102 端口…")
    devices = []
    candidates = sorted(set(alive) | {v["ip"] for v in lldp.values() if v["ip"]})
    for ip in candidates:
        if ip and s7_probe(ip):
            mac = next((k for k, v in lldp.items() if v["ip"] == ip), "?")
            devices.append((ip, mac))
            print(f"  ★ S7 设备: {ip}  (LLDP MAC {mac})")
    print(f"\n发现 {len(devices)} 台 S7 PLC: {[d[0] for d in devices]}")


if __name__ == "__main__":
    main()

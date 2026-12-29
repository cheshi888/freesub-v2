#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""家宽国内可达性排序离线自测 (2026-12-29 小火箭实测教训)

实测: 12 条仅德国域名入口 / 法国 Hysteria2 能通, 置信度最高的
JP SoftBank / TW 中华电信裸 IP 入口国内超时。
排序规则: 域名+443 > 域名非标端口 > 裸IP+UDP(hysteria2/tuic) > 裸IP+TCP,
同档置信度降序 → fraud 升序 (未验证=50) → 延迟升序。
判定逻辑/阈值不在本测试范围 (未改动)。
"""
import os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import main_v2 as mv

FAIL = []


def check(name, cond):
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")
    if not cond:
        FAIL.append(name)


def node(server, proto, conf=70, fraud=0, latency=99999, transport=None, port=443):
    n = {"server": server, "proto": proto, "confidence": conf, "port": port,
         "fraud_score": fraud, "latency_ms": latency}
    if transport:
        n["outbound"] = {"transport": {"type": transport}}
    return n


# 档位判定
check("域名+443=档0", mv.reachability_tier(node("de2.example.online", "vless")) == 0)
check("域名非标端口=档1", mv.reachability_tier(node("iikk.example.cc", "trojan", port=9444)) == 1)
check("裸IP+hysteria2=档2", mv.reachability_tier(node("135.126.18.11", "hysteria2", port=8443)) == 2)
check("裸IP+tuic=档2", mv.reachability_tier(node("1.2.3.4", "tuic")) == 2)
check("裸IP+vless=档3", mv.reachability_tier(node("126.25.69.241", "vmess", port=2082)) == 3)
check("裸IP+ss=档3", mv.reachability_tier(node("87.82.61.108", "shadowsocks", port=19999)) == 3)
check("IPv6字面量=裸IP", mv.entry_type(node("2001:db8::1", "vless"))[0] == "裸IP")
check("空server=裸IP档", mv.reachability_tier(node("", "vless")) == 3)
check("传输层标注", mv.entry_type(node("a.example.com", "vmess", transport="ws"))
      == ("域名", "vmess", "ws"))

# 2026-12-29 当前 12 条真实名单 (审计单 server/proto/置信度/fraud, 无凭据)
current = [
    ("JP", node("126.25.69.241", "vmess", 82, 2, port=2082)),
    ("JP", node("116.206.93.33", "vless", 70, 0)),
    ("SG", node("142.249.63.51", "vless", 70, 0)),
    ("GB", node("87.82.61.106", "vless", 60, 33, port=52014)),
    ("FR", node("135.126.18.11", "hysteria2", 70, 0, port=8443)),
    ("GB", node("87.82.61.108", "shadowsocks", 60, 33, port=19999)),
    ("HK", node("103.225.22.54", "vmess", 70, 0, port=56780)),
    ("DE", node("de2.lalibobi.online", "vless", 70, 0)),
    ("VN", node("123.31.38.177", "shadowsocks", 70, 0, port=19999)),
    ("TW", node("iikk.j7qe.47mb.a.rros.cc", "trojan", 82, 0, port=9444)),
    ("VN", node("171.244.3.5", "shadowsocks", 70, 0, port=19999)),
    ("PL", node("91.108.249.147", "vless", 85, 0, port=8080)),
]
ordered = [cc for cc, _ in sorted(current, key=lambda x: mv.residential_sort_key(x[1]))]
print(f"  排序后: {ordered}")
check("实测能通的DE域名+443排第一", ordered[0] == "DE")
check("TW域名非标端口排第二", ordered[1] == "TW")
check("Hysteria2裸IP排第三", ordered[2] == "FR")
check("裸IP+TCP中置信最高PL85居首", ordered[3] == "PL")
check("GB60/fraud33垫底", ordered[-2:] == ["GB", "GB"])

# 同档内 fraud / 未验证 / 延迟
a = node("1.1.1.1", "vless", 70, fraud=30, latency=100)
b = node("2.2.2.2", "vless", 70, fraud=-1, latency=50)   # 未验证按50
c = node("3.3.3.3", "vless", 70, fraud=0, latency=900)
check("同档 fraud 升序且未验证不冒充干净",
      [x["server"] for x in sorted([a, b, c], key=mv.residential_sort_key)]
      == ["3.3.3.3", "1.1.1.1", "2.2.2.2"])

# 二次复测关闭开关 (不触网)
os.environ["RES_RECHECK"] = "0"
check("RES_RECHECK=0 时原样返回",
      mv.residential_recheck([node("1.1.1.1", "vless")])[0]["server"] == "1.1.1.1")
del os.environ["RES_RECHECK"]
check("空名单复测返回空", mv.residential_recheck([]) == [])

print("FAIL:", FAIL if FAIL else "无 — 全部通过")
sys.exit(1 if FAIL else 0)

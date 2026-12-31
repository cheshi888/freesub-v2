#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""家宽国内可达性排序离线自测 (2026-12-29 小火箭实测教训)

实测: 12 条仅德国域名入口 / 法国 Hysteria2 能通, 置信度最高的
JP SoftBank / TW 中华电信裸 IP 入口国内超时。
2027-01-01 二次实测 9 条 0 通后修正: 域名≠CDN (TW 域名直解出口 IP),
能通的 DE 条是中继入口 (入口≠出口)。排序: CDN域名+443 > 中继入口 >
UDP直连 > 域名直连/DDNS > 裸IP+TCP/443 > 裸IP+TCP/非标,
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


def node(server, proto, conf=70, fraud=0, latency=99999, transport=None, port=443,
         entry_ip=None, exit_ip=None):
    n = {"server": server, "proto": proto, "confidence": conf, "port": port,
         "fraud_score": fraud, "latency_ms": latency}
    if entry_ip: n["entry_ip"] = entry_ip
    if exit_ip: n["exit_ip"] = exit_ip
    if transport:
        n["outbound"] = {"transport": {"type": transport}}
    return n


# 档位判定 (2027-01-01 入口形态分档)
check("CDN域名+443=档0", mv.reachability_tier(node(
    "cdn.example.com", "vless", transport="ws",
    entry_ip="104.21.63.142", exit_ip="1.2.3.4")) == 0)
check("中继域名+443=档1 (DE能通条形态)", mv.reachability_tier(node(
    "de2.lalibobi.online", "vless",
    entry_ip="45.159.145.53", exit_ip="157.173.27.140")) == 1)
check("中继裸IP+443=档1", mv.reachability_tier(node(
    "45.159.145.53", "vless", exit_ip="157.173.27.140")) == 1)
check("裸IP+hysteria2直连=档2 (FR能通条形态)", mv.reachability_tier(node(
    "135.126.18.11", "hysteria2", port=8443, exit_ip="135.126.18.11")) == 2)
check("裸IP+tuic=档2", mv.reachability_tier(node("1.2.3.4", "tuic")) == 2)
check("DDNS域名直连家宽=档3 (TW不通条形态)", mv.reachability_tier(node(
    "ercefigyhlynzpzaax.ffssslsonline.buzz", "vless",
    entry_ip="1.165.0.22", exit_ip="1.165.0.22")) == 3)
check("域名非标端口=档3", mv.reachability_tier(node(
    "iikk.example.cc", "trojan", port=9444)) == 3)
check("裸IP+443直连=档4", mv.reachability_tier(node(
    "116.206.93.33", "vless", exit_ip="116.206.93.33")) == 4)
check("裸IP+ss非标=档5", mv.reachability_tier(node(
    "87.82.61.108", "shadowsocks", port=19999, exit_ip="87.82.61.108")) == 5)
check("IPv6字面量=裸IP", mv.entry_type(node("2001:db8::1", "vless"))[0] == "裸IP")
check("空server=裸IP档", mv.reachability_tier(node("", "vless")) == 4)
check("传输层标注", mv.entry_type(node("a.example.com", "vmess", transport="ws"))
      == ("域名", "vmess", "ws"))
check("入口画像直连判定", mv.entry_profile(node(
    "1.165.0.22", "vless", exit_ip="1.165.0.22"))["direct_home"] is True)
check("测活前CDN型WS域名优先", mv.pretest_tier(
    "cdn.example.com", 443, "vless", {"transport": {"type": "ws"}}) == 0)
check("测活前裸IP非标垫底", mv.pretest_tier(
    "87.82.61.108", 19999, "shadowsocks", {}) == 5)

# 2026-12-29 当前 12 条真实名单 (审计单 server/proto/置信度/fraud, 无凭据)
current = [
    ("JP", node("126.25.69.241", "vmess", 82, 2, port=2082)),
    ("JP", node("116.206.93.33", "vless", 70, 0)),
    ("SG", node("142.249.63.51", "vless", 70, 0)),
    ("GB", node("87.82.61.106", "vless", 60, 33, port=52014)),
    ("FR", node("135.126.18.11", "hysteria2", 70, 0, port=8443, exit_ip="135.126.18.11")),
    ("GB", node("87.82.61.108", "shadowsocks", 60, 33, port=19999)),
    ("HK", node("103.225.22.54", "vmess", 70, 0, port=56780)),
    ("DE", node("de2.lalibobi.online", "vless", 70, 0, entry_ip="45.159.145.53", exit_ip="157.173.27.140")),
    ("VN", node("123.31.38.177", "shadowsocks", 70, 0, port=19999)),
    ("TW", node("iikk.j7qe.47mb.a.rros.cc", "trojan", 82, 0, port=9444)),
    ("VN", node("171.244.3.5", "shadowsocks", 70, 0, port=19999)),
    ("PL", node("91.108.249.147", "vless", 85, 0, port=8080)),
]
ordered = [cc for cc, _ in sorted(current, key=lambda x: mv.residential_sort_key(x[1]))]
print(f"  排序后: {ordered}")
check("实测能通的DE中继入口排第一", ordered[0] == "DE")
check("Hysteria2 UDP排第二", ordered[1] == "FR")
check("TW域名直连排第三", ordered[2] == "TW")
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

"""Ağ gerektirmeyen benzetim (demo) tarayıcısı.

Sunumlarda ve testlerde gerçek ağ olmadan ürünü göstermek için kullanılır.
Senaryo, staj sırasında alınan gerçek tarama sonucuna dayanır.
"""
from __future__ import annotations

import ipaddress
import random
from datetime import datetime

from ..core.modeller import Gozlem

# (son oktet, MAC listesi, hostname)
SENARYO = [
    (1, ["20:87:EC:6B:65:C1"], "gateway.sirket.local"),
    (10, ["00:50:56:A1:10:01"], "dc01.sirket.local"),
    (11, ["00:50:56:A1:10:02"], "dhcp01.sirket.local"),
    (20, ["B4:B6:86:20:00:01"], "yazici-muhasebe.sirket.local"),
    (45, ["18:66:DA:45:00:01", "F8:BC:12:45:00:02"], "pc-uretim-07.sirket.local"),  # gerçek çakışma
    (103, ["3C:95:09:B9:A3:07"], None),
    (104, ["18:19:D6:6E:87:40"], None),
    (110, ["98:0D:6F:51:4D:54"], None),
    (113, ["A4:F9:33:F4:E0:2A"], None),
    (124, ["54:DD:4F:01:64:38", "D2:01:F7:1A:10:E9"], None),  # rastgele MAC -> şüpheli
    (130, ["08:00:27:13:00:30"], "kali.sirket.local"),
    (200, ["24:A4:3C:00:02:00"], "ap-kat2.sirket.local"),
]


def tara(ip_listesi: list[str], sure: float = 0, **_) -> list[Gozlem]:
    hedefler = set(ip_listesi)
    if not ip_listesi:
        return []
    onek = str(ipaddress.IPv4Address(ip_listesi[0])).rsplit(".", 1)[0]
    simdi = datetime.now()
    gozlemler = []
    for son, macler, _ in SENARYO:
        ip = f"{onek}.{son}"
        if ip in hedefler:
            for mac in macler:
                for _ in range(random.randint(1, 3)):
                    gozlemler.append(Gozlem(ip, mac, simdi, "demo"))
    return gozlemler


def hostnameler(ip_listesi: list[str]) -> dict[str, str]:
    if not ip_listesi:
        return {}
    onek = ip_listesi[0].rsplit(".", 1)[0]
    return {f"{onek}.{son}": ad for son, _, ad in SENARYO if ad}

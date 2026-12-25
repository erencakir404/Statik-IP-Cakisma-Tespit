"""Ek sürücü gerektirmeyen yedek tarayıcı (ping + işletim sistemi ARP tablosu).

Npcap kurulamayan Windows bilgisayarlarda (staj sırasında yaşanan durum)
kullanılır. Aktif/boş tespiti ve envanter geçmişi (MAC değişimi) çalışır;
ancak işletim sisteminin ARP önbelleği IP başına tek MAC tuttuğu için
AYNI ANDA gerçekleşen çakışmayı göremez. Arayüz bu sınırlamayı gösterir.
"""
from __future__ import annotations

import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Callable

from ..core.ag import mac_normalize
from ..core.modeller import Gozlem
from .ice_aktar import arp_tablosu_coz

WINDOWS = sys.platform.startswith("win")
_GIZLI = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def ping(ip: str, zaman_asimi_ms: int = 500) -> bool:
    komut = ["ping", "-n", "1", "-w", str(zaman_asimi_ms), ip] if WINDOWS else \
            ["ping", "-c", "1", "-W", str(max(1, zaman_asimi_ms // 1000)), ip]
    try:
        r = subprocess.run(komut, capture_output=True, text=True, errors="ignore",
                           timeout=3, creationflags=_GIZLI)
        return r.returncode == 0 and "ttl=" in r.stdout.lower()
    except Exception:
        return False


def os_arp_tablosu() -> list[Gozlem]:
    for komut in (["arp", "-a"], ["ip", "neigh"]):
        try:
            r = subprocess.run(komut, capture_output=True, text=True, errors="ignore",
                               timeout=10, creationflags=_GIZLI)
            if r.stdout.strip():
                return arp_tablosu_coz(r.stdout, kaynak="os-arp")
        except Exception:
            continue
    return []


def tara(ip_listesi: list[str], sure: float = 0, ilerleme: Callable[[float], None] | None = None,
         **_) -> list[Gozlem]:
    toplam, bitti = len(ip_listesi), [0]

    def tek(ip):
        sonuc = ping(ip)
        bitti[0] += 1
        if ilerleme and bitti[0] % 8 == 0:
            ilerleme(bitti[0] / toplam)
        return ip, sonuc

    with ThreadPoolExecutor(max_workers=128) as havuz:
        cevap_veren = {ip for ip, ok in havuz.map(tek, ip_listesi) if ok}
    hedef = set(ip_listesi)
    simdi = datetime.now()
    gozlemler = [g for g in os_arp_tablosu() if g.ip in hedef]
    macli = {g.ip for g in gozlemler}
    # Ping'e cevap verip ARP tablosunda olmayan (ör. başka subnet) IP'ler: MAC bilinmiyor
    for ip in cevap_veren - macli:
        gozlemler.append(Gozlem(ip, "00:00:00:00:00:00", simdi, "ping"))
    if ilerleme:
        ilerleme(1.0)
    return gozlemler

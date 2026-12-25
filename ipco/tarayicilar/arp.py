"""Aktif + pasif ARP tarayıcı (Scapy).

Neden ARP? İşletim sistemlerinin ARP önbelleği bir IP için yalnızca TEK
MAC tutar; bu yüzden `arp -a` gibi araçlar çakışmayı göremez (staj sırasında
Windows'ta yaşanan sorun). Ham paket yakalayarak aynı IP'ye gelen TÜM
cevapları ayrı ayrı görürüz.

Gereksinim: Linux'ta root ya da `cap_net_raw` yetkisi; Windows'ta Npcap.
"""
from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Callable

from ..core.modeller import Gozlem


def _scapy():
    try:
        from scapy.all import ARP, Ether, AsyncSniffer, sendp, srp, conf  # noqa: F401
        return ARP, Ether, AsyncSniffer, sendp, srp, conf
    except ImportError as e:  # pragma: no cover
        raise RuntimeError("Scapy kurulu değil: pip install scapy") from e


def arayuz_bul(hedef_ip: str) -> str:
    *_, conf = _scapy()
    return conf.route.route(hedef_ip)[0]


def tara(
    ip_listesi: list[str],
    sure: float = 15.0,
    arayuz: str | None = None,
    tur_araligi: float = 3.0,
    ilerleme: Callable[[float], None] | None = None,
) -> list[Gozlem]:
    """`sure` saniye boyunca ARP trafiğini dinlerken aralığa periyodik ARP
    istekleri gönderir. Her (ip, mac) görülmesi bir Gozlem olarak döner.

    Pasif dinleme, tarama süresince gelen gratuitous ARP'leri ve başka
    cihazların ARP cevaplarını da yakalar; aralıklı (yalnızca bazen açık
    olan) çakışan cihazları yakalama şansını artırır.
    """
    ARP, Ether, AsyncSniffer, sendp, _srp, _conf = _scapy()
    if not ip_listesi:
        return []
    hedefler = set(ip_listesi)
    arayuz = arayuz or arayuz_bul(ip_listesi[0])
    gozlemler: list[Gozlem] = []

    def isle(pkt):
        arp = pkt[ARP]
        if arp.psrc in hedefler and arp.psrc != "0.0.0.0":
            kaynak = "arp" if arp.op == 2 else "arp-pasif"
            gozlemler.append(Gozlem(arp.psrc, arp.hwsrc, datetime.now(), kaynak))

    dinleyici = AsyncSniffer(lfilter=lambda p: ARP in p, prn=isle, store=False, iface=arayuz)
    dinleyici.start()
    time.sleep(0.3)
    istekler = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in ip_listesi]
    baslangic = time.time()
    bitis = baslangic + sure
    try:
        while time.time() < bitis:
            sendp(istekler, iface=arayuz, verbose=False, inter=0.002)
            kalan = bitis - time.time()
            if ilerleme:
                ilerleme(min(1.0, (time.time() - baslangic) / sure))
            if kalan > 0:
                time.sleep(min(tur_araligi, kalan))
    finally:
        dinleyici.stop()
    if ilerleme:
        ilerleme(1.0)
    return gozlemler


def tek_ip_sorgula(ip: str, deneme: int = 3, zaman_asimi: float = 1.0, arayuz: str | None = None) -> set[str]:
    """Tek bir IP'ye ARP isteği gönderip cevap veren tüm MAC'leri döner."""
    ARP, Ether, _s, _sp, srp, _c = _scapy()
    arayuz = arayuz or arayuz_bul(ip)
    macler: set[str] = set()
    for _ in range(deneme):
        cevaplar, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip), timeout=zaman_asimi,
                          verbose=False, iface=arayuz, multi=True)
        macler |= {c.hwsrc.upper() for _, c in cevaplar}
    return macler


def hostname_coz(ipler: list[str], zaman_asimi: float = 1.0) -> dict[str, str]:
    """Ters DNS ile isim çözer (kurumsal ağlarda AD DNS genelde PTR kaydı tutar)."""
    def coz(ip):
        try:
            return ip, socket.gethostbyaddr(ip)[0]
        except Exception:
            return ip, None
    eski = socket.getdefaulttimeout()
    socket.setdefaulttimeout(zaman_asimi)
    try:
        with ThreadPoolExecutor(max_workers=32) as havuz:
            return {ip: ad for ip, ad in havuz.map(coz, ipler) if ad}
    finally:
        socket.setdefaulttimeout(eski)

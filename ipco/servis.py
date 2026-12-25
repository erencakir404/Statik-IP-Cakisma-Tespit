"""Uygulama servisi: tarayıcıları, analiz motorunu ve veritabanını birleştirir.
CLI ve web paneli yalnızca bu katmanı kullanır."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable

from .core import analiz
from .core.ag import araligi_coz, ip_sirala_anahtari
from .core.modeller import Durum, Gozlem, IpSonucu, Olay
from .core.oui import uretici_bul
from .db import Veritabani

YONTEMLER = ("otomatik", "arp", "ping", "demo")


def ham_paket_destekleniyor_mu() -> bool:
    """Ham ARP paketi gönderip alabiliyor muyuz?
    Linux: root ya da cap_net_raw yetkisi. Windows/macOS: Npcap/libpcap."""
    import socket
    import sys
    try:
        from scapy.all import conf
    except Exception:
        return False
    if sys.platform.startswith("linux"):
        try:
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()
            return True
        except (PermissionError, OSError):
            return False
    return bool(conf.use_pcap)


def yontem_coz(yontem: str) -> str:
    if yontem == "otomatik":
        return "arp" if ham_paket_destekleniyor_mu() else "ping"
    return yontem


@dataclass
class TaramaRaporu:
    tarama_id: int
    aralik: str
    sonuclar: list[IpSonucu]
    ozet: dict
    olaylar: list[Olay] = field(default_factory=list)


def _tarayici(yontem: str):
    if yontem == "ping":
        from .tarayicilar import ping
        from .tarayicilar.arp import hostname_coz
        return ping.tara, hostname_coz
    if yontem == "demo":
        from .tarayicilar import demo
        return demo.tara, demo.hostnameler
    if yontem == "arp":
        from .tarayicilar import arp
        return arp.tara, arp.hostname_coz
    raise ValueError(f"Bilinmeyen yöntem: {yontem}")


def gozlemleri_isle(db: Veritabani, aralik: str, ip_listesi: list[str], gozlemler: list[Gozlem],
                    hostnameler: dict[str, str], yontem: str) -> TaramaRaporu:
    """Herhangi bir kaynaktan gelen gözlemleri analiz edip kaydeder."""
    tarama_id = db.tarama_baslat(aralik, yontem)
    onceki = db.onceki_ip_mac()
    bilinen = db.bilinen_macler()
    sonuclar = analiz.analiz_et(ip_listesi, gozlemler, hostnameler, db.izinliler())
    olaylar = analiz.olaylari_cikar(sonuclar, onceki, bilinen)
    ureticiler = {m: u for s in sonuclar for m, u in s.ureticiler.items()}
    db.gozlemleri_kaydet(gozlemler, hostnameler, ureticiler)
    ozet = analiz.ozet(sonuclar)
    db.tarama_bitir(tarama_id, sonuclar, ozet)
    db.olaylari_kaydet(tarama_id, olaylar)
    return TaramaRaporu(tarama_id, aralik, sonuclar, ozet, olaylar)


def tara(db: Veritabani, aralik: str, yontem: str = "arp", sure: float = 15.0,
         arayuz: str | None = None, ilerleme: Callable[[float], None] | None = None) -> TaramaRaporu:
    ip_listesi = araligi_coz(aralik)
    yontem = yontem_coz(yontem)
    tarama_fn, isim_fn = _tarayici(yontem)
    kw = {"arayuz": arayuz} if arayuz else {}
    gozlemler = tarama_fn(ip_listesi, sure=sure, ilerleme=ilerleme, **kw)
    canli = sorted({g.ip for g in gozlemler}, key=ip_sirala_anahtari)
    hostnameler = isim_fn(ip_listesi) if yontem == "demo" else isim_fn(canli)
    return gozlemleri_isle(db, aralik, ip_listesi, gozlemler, hostnameler, yontem)


# ---------------------------------------------------------------- boş IP bulucu

@dataclass
class BosIpOnerisi:
    ip: str
    guven: str          # "YÜKSEK" / "ORTA"
    nedenler: list[str]


def bos_ip_bul(db: Veritabani, aralik: str, adet: int = 5, gecmis_gun: int = 30,
               canli_dogrula: bool = True, yontem: str = "arp") -> list[BosIpOnerisi]:
    """Statik IP atamak için güvenli boş adres önerir.

    Bir adres ancak şu koşullarla önerilir:
      1. Rezerve edilmemiş,
      2. Son `gecmis_gun` gün içinde HİÇBİR cihazda görülmemiş (kapalı bir
         dizüstünün IP'sini başkasına vermeyi önler — en sık çakışma nedeni),
      3. (canlı doğrulamada) Şu an ARP'a ve ping'e cevap vermiyor.
    """
    ip_listesi = araligi_coz(aralik)
    yontem = yontem_coz(yontem)
    rezerve = db.rezervasyonlar()
    sinir = (datetime.now() - timedelta(days=gecmis_gun)).isoformat(timespec="seconds")
    oneriler: list[BosIpOnerisi] = []
    for ip in ip_listesi:
        if len(oneriler) >= adet:
            break
        son = ip.rsplit(".", 1)[1]
        if son in ("0", "255"):
            continue
        if ip in rezerve:
            continue
        son_gorulme = db.ip_son_gorulme(ip)
        if son_gorulme and son_gorulme >= sinir:
            continue
        nedenler = []
        if son_gorulme:
            nedenler.append(f"En son {son_gorulme[:10]} tarihinde kullanılmış ({gecmis_gun} günden eski)")
        else:
            nedenler.append("Envanterde hiç kullanılmamış")
        if canli_dogrula and yontem != "demo":
            from .tarayicilar import ping
            if ping.ping(ip):
                continue
            if yontem == "arp":
                from .tarayicilar import arp
                if arp.tek_ip_sorgula(ip, deneme=2, zaman_asimi=0.8):
                    continue
                nedenler.append("Şu an ARP ve ping'e cevap vermiyor")
            else:
                nedenler.append("Şu an ping'e cevap vermiyor (ARP doğrulaması için Npcap gerekir)")
        guven = "YÜKSEK" if not son_gorulme else "ORTA"
        oneriler.append(BosIpOnerisi(ip, guven, nedenler))
    return oneriler


# ---------------------------------------------------------------- IP sorgula

def ip_bilgisi(db: Veritabani, ip: str) -> dict:
    gecmis = db.ip_gecmisi(ip)
    return {
        "ip": ip,
        "gecmis": gecmis,
        "rezervasyon": db.rezervasyonlar().get(ip),
        "farkli_mac_sayisi": len({g["mac"] for g in gecmis}),
        "ureticiler": {g["mac"]: uretici_bul(g["mac"]) for g in gecmis},
    }

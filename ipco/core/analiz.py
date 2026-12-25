"""Gözlemlerden çakışma kararı üreten analiz motoru.

Tarama yöntemi ne olursa olsun (aktif ARP, pasif dinleme, DHCP kayıtları,
switch ARP tabloları) tüm kaynaklar `Gozlem` listesine dönüştürülür ve
karar burada, tek bir yerde verilir. Bu sayede motor ağ olmadan birim
testleriyle doğrulanabilir.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Iterable, Mapping

from .ag import ip_sirala_anahtari, mac_normalize, rastgele_mac_mi
from .modeller import BILINMEYEN_MAC, Durum, Gozlem, IpSonucu, Olay, OlayTuru
from .oui import uretici_bul


def ip_mac_esle(gozlemler: Iterable[Gozlem]) -> dict[str, set[str]]:
    esleme: dict[str, set[str]] = defaultdict(set)
    for g in gozlemler:
        if g.ip in ("0.0.0.0", ""):
            continue
        mac = mac_normalize(g.mac)
        if mac == BILINMEYEN_MAC:
            esleme.setdefault(g.ip, set())  # canlı ama MAC bilinmiyor
        else:
            esleme[g.ip].add(mac)
    return esleme


def durum_belirle(macler: set[str] | list[str], izinli_macler: set[str] | None = None) -> tuple[Durum, str]:
    """Bir IP için görülen MAC kümesinden durumu ve açıklamayı üretir."""
    macler = {mac_normalize(m) for m in macler}
    if not macler:
        return Durum.BOS, ""
    if len(macler) == 1:
        return Durum.AKTIF, ""
    if izinli_macler and macler <= {mac_normalize(m) for m in izinli_macler}:
        return Durum.DISLANMIS, "Bu MAC'ler bu IP için izinli olarak tanımlı (ör. HSRP/VRRP, yük dengeleyici)"
    gercek = {m for m in macler if not rastgele_mac_mi(m)}
    rastgele = macler - gercek
    if len(gercek) >= 2:
        return Durum.CAKISMA, f"{len(gercek)} farklı donanım MAC'i aynı IP'yi kullanıyor"
    # En fazla bir gerçek MAC + bir/birden fazla rastgele MAC
    return Durum.SUPHELI, (
        f"{len(rastgele)} rastgele (yerel yönetilen) MAC görüldü; aynı telefonun "
        "farklı Wi-Fi kimlikleri olabilir, yine de kontrol edin"
    )


def analiz_et(
    ip_listesi: list[str],
    gozlemler: Iterable[Gozlem],
    hostnameler: Mapping[str, str] | None = None,
    izinliler: Mapping[str, set[str]] | None = None,
) -> list[IpSonucu]:
    hostnameler = hostnameler or {}
    izinliler = izinliler or {}
    esleme = ip_mac_esle(gozlemler)
    sonuclar = []
    for ip in sorted(set(ip_listesi), key=ip_sirala_anahtari):
        macler = sorted(esleme.get(ip, set()))
        durum, aciklama = durum_belirle(macler, izinliler.get(ip))
        if ip in esleme and not macler:
            durum, aciklama = Durum.AKTIF, "Ping'e cevap veriyor, MAC adresi öğrenilemedi (farklı subnet olabilir)"
        sonuclar.append(IpSonucu(
            ip=ip, durum=durum, macler=macler,
            hostname=hostnameler.get(ip),
            ureticiler={m: uretici_bul(m) for m in macler},
            aciklama=aciklama,
        ))
    return sonuclar


def olaylari_cikar(
    sonuclar: Iterable[IpSonucu],
    onceki_ip_mac: Mapping[str, str],
    bilinen_macler: set[str],
) -> list[Olay]:
    """Tarama sonucunu envanterle karşılaştırıp olay (alarm) listesi üretir.

    onceki_ip_mac: envanterde her IP için son görülen MAC
    bilinen_macler: envanterde daha önce görülmüş tüm MAC'ler
    """
    olaylar: list[Olay] = []
    ilk_tarama = not bilinen_macler  # boş envanterde her cihaz "yeni" olur; gürültü üretme
    for s in sonuclar:
        if s.durum is Durum.CAKISMA:
            olaylar.append(Olay(OlayTuru.CAKISMA, s.ip, s.macler, s.aciklama))
        elif s.durum is Durum.SUPHELI:
            olaylar.append(Olay(OlayTuru.SUPHELI, s.ip, s.macler, s.aciklama))
        elif s.durum is Durum.AKTIF:
            mac = s.macler[0]
            eski = onceki_ip_mac.get(s.ip)
            if eski and eski != mac and not (rastgele_mac_mi(eski) or rastgele_mac_mi(mac)):
                olaylar.append(Olay(
                    OlayTuru.MAC_DEGISTI, s.ip, [eski, mac],
                    f"Bu IP daha önce {eski} adresindeydi, şimdi {mac} kullanıyor "
                    "(cihaz değişimi ya da aralıklı çakışma olabilir)",
                ))
            if not ilk_tarama and mac not in bilinen_macler and not rastgele_mac_mi(mac):
                olaylar.append(Olay(
                    OlayTuru.YENI_CIHAZ, s.ip, [mac],
                    f"Envanterde daha önce görülmemiş cihaz ({uretici_bul(mac) or 'üretici bilinmiyor'})",
                ))
    return olaylar


def ozet(sonuclar: Iterable[IpSonucu]) -> dict[str, int]:
    sayac = {d.value: 0 for d in Durum}
    toplam = 0
    for s in sonuclar:
        sayac[s.durum.value] += 1
        toplam += 1
    sayac["TOPLAM"] = toplam
    return sayac

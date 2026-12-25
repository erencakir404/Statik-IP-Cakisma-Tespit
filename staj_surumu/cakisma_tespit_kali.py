#!/usr/bin/env python3
"""
cakisma_tespit_kali.py — Linux tarafı ARP tabanlı IP çakışma tespiti
=====================================================================
Staj sırasında Kali Linux üzerinde çalışan ve kaybolan scriptin yeniden
yazılmış hali. Windows'taki ip_cakisma_onleyici.py (kali_ile_tara) bu
scripti SSH ile şu şekilde çağırır:

    python3 cakisma_tespit_kali.py 192.168.1.1-192.168.1.254 25 --json

Yöntem (aktif + pasif):
  1) Belirtilen süre boyunca ağdaki TÜM ARP trafiği dinlenir (AsyncSniffer).
  2) Aynı süre içinde aralıktaki her IP'ye periyodik ARP "who-has" istekleri
     gönderilir.
  3) Bir IP için birden fazla FARKLI MAC'ten cevap/duyuru gelirse o IP
     "COATISMA" (olası çakışma) olarak işaretlenir.

Gereksinim: scapy (Kali'de hazır gelir: sudo apt install python3-scapy)
Ham paket yetkisi (sudo olmadan çalışması için, tek seferlik):
    sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))

Çıktı (--json): Windows programının beklediği işaretler arasında JSON liste:
    ### JSON_SONUC_BASLANGIC ###
    [{"ip": "...", "durum": "BOS|AKTIF|COATISMA", "macler": [...],
      "hostname": "...", "rastgele_mac": [...]}, ...]
    ### JSON_SONUC_BITIS ###
"""

import argparse
import ipaddress
import json
import socket
import sys
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

try:
    from scapy.all import ARP, Ether, AsyncSniffer, sendp, conf
except ImportError:
    print("HATA: scapy kurulu değil (sudo apt install python3-scapy)", file=sys.stderr)
    sys.exit(2)

JSON_BAS = "### JSON_SONUC_BASLANGIC ###"
JSON_BIT = "### JSON_SONUC_BITIS ###"


def araligi_coz(metin):
    """'A-B' veya CIDR ('192.168.1.0/24') biçimini IP listesine çevirir."""
    if "/" in metin:
        return [str(h) for h in ipaddress.IPv4Network(metin, strict=False).hosts()]
    bas, bit = metin.split("-", 1)
    a, b = int(ipaddress.IPv4Address(bas)), int(ipaddress.IPv4Address(bit))
    if b < a:
        a, b = b, a
    if b - a > 65535:
        raise ValueError("Aralık çok büyük (en fazla 65536 adres)")
    return [str(ipaddress.IPv4Address(n)) for n in range(a, b + 1)]


def mac_normalize(mac):
    return mac.upper().replace("-", ":")


def rastgele_mac_mi(mac):
    """Yerel yönetilen (locally administered) MAC: ilk baytın 2. biti 1.
    Android/iOS'un 'rastgele MAC' özelliği bu tür adresler üretir; aynı
    telefon yeniden bağlandığında farklı MAC ile görünüp YANLIŞ çakışma
    alarmına sebep olabilir."""
    try:
        return bool(int(mac.split(":")[0], 16) & 0x02)
    except ValueError:
        return False


def hostname_bul(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return "-"


def tara(ip_listesi, sure, arayuz=None, tur_araligi=3.0):
    hedefler = set(ip_listesi)
    gorulen = defaultdict(set)  # ip -> {mac}

    def paket_isle(pkt):
        if ARP not in pkt:
            return
        arp = pkt[ARP]
        ip = arp.psrc
        # op=2: cevap; op=1: istek/gratuitous ARP. 0.0.0.0 (ARP probe) atlanır.
        if ip in hedefler and ip != "0.0.0.0":
            gorulen[ip].add(mac_normalize(arp.hwsrc))

    if arayuz is None:
        arayuz = conf.route.route(ip_listesi[0])[0]

    dinleyici = AsyncSniffer(lfilter=lambda p: ARP in p, prn=paket_isle, store=False, iface=arayuz)
    dinleyici.start()
    time.sleep(0.3)  # dinleyicinin hazır olması için

    istekler = [Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip) for ip in ip_listesi]
    bitis = time.time() + sure
    while time.time() < bitis:
        sendp(istekler, iface=arayuz, verbose=False, inter=0.002)
        kalan = bitis - time.time()
        if kalan > 0:
            time.sleep(min(tur_araligi, kalan))

    dinleyici.stop()
    return gorulen


def sonuclari_olustur(ip_listesi, gorulen):
    aktifler = [ip for ip in ip_listesi if gorulen.get(ip)]
    with ThreadPoolExecutor(max_workers=30) as havuz:
        isimler = dict(zip(aktifler, havuz.map(hostname_bul, aktifler)))

    sonuc = []
    for ip in ip_listesi:
        macler = sorted(gorulen.get(ip, set()))
        if not macler:
            durum = "BOS"
        elif len(macler) == 1:
            durum = "AKTIF"
        else:
            durum = "COATISMA"  # Windows tarafıyla uyum için bu yazım korunuyor
        sonuc.append({
            "ip": ip,
            "durum": durum,
            "macler": macler,
            "hostname": isimler.get(ip, "-"),
            "rastgele_mac": [m for m in macler if rastgele_mac_mi(m)],
        })
    return sonuc


def main():
    p = argparse.ArgumentParser(description="ARP tabanlı IP çakışma tespiti")
    p.add_argument("aralik", help="192.168.1.1-192.168.1.254 veya 192.168.1.0/24")
    p.add_argument("sure", nargs="?", type=float, default=25, help="dinleme süresi (sn)")
    p.add_argument("--json", action="store_true", help="Windows programı için JSON çıktı")
    p.add_argument("--iface", default=None, help="ağ arayüzü (varsayılan: otomatik)")
    a = p.parse_args()

    ip_listesi = araligi_coz(a.aralik)
    gorulen = tara(ip_listesi, a.sure, a.iface)
    sonuc = sonuclari_olustur(ip_listesi, gorulen)

    if a.json:
        print(JSON_BAS)
        print(json.dumps(sonuc, ensure_ascii=False))
        print(JSON_BIT)
    else:
        for k in sonuc:
            if k["durum"] != "BOS":
                not_ = " (rastgele MAC var, yanlış alarm olabilir)" if k["durum"] == "COATISMA" and k["rastgele_mac"] else ""
                print(f'{k["ip"]:<16} {k["durum"]:<9} {", ".join(k["macler"])}  {k["hostname"]}{not_}')
        cak = sum(1 for k in sonuc if k["durum"] == "COATISMA")
        akt = sum(1 for k in sonuc if k["durum"] != "BOS")
        print(f"\nToplam {len(sonuc)} IP, {akt} aktif, {cak} çakışma")


if __name__ == "__main__":
    main()

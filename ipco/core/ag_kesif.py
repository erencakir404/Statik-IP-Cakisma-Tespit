"""Bu bilgisayarın bağlı olduğu ağları (IP, subnet mask, gateway) otomatik tanıma.

Kullanıcının mask/aralık girmesine gerek kalmaz: işletim sisteminin ağ
kartı bilgileri okunur, gerçek ağ adresi ve kullanılabilir aralık
hesaplanır. VirtualBox/VMware/Hyper-V/Docker/VPN gibi sanal kartlar ayrılır;
varsayılan rotanın (internete çıkılan gateway'in) bulunduğu kart "ana ağ"
olarak işaretlenir.

Not: Bir bilgisayar yalnızca kendi bağlı olduğu VLAN'ı doğrudan görür.
Diğer VLAN'lar switch yapılandırmasından ya da DHCP kapsamlarından
(`ice_aktar.ag_listesi_coz`) eklenir.
"""
from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from dataclasses import dataclass, asdict

WINDOWS = sys.platform.startswith("win")
_GIZLI = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# Arayüz adında bu ifadeler geçiyorsa sanal/ikincil kart kabul edilir
_SANAL_DESEN = re.compile(
    r"virtualbox|vbox|vmware|vmnet|hyper-v|vethernet|docker|br-|veth|virbr|wsl|loopback|"
    r"tailscale|zerotier|wireguard|wg\d|tun\d|tap|openvpn|forti|globalprotect|pangp|anyconnect|cisco|"
    r"npcap|bluetooth|teredo|isatap", re.I)
# Sanal makine yazılımlarının MAC önekleri
_SANAL_MAC = ("00:50:56", "00:0C:29", "00:05:69", "08:00:27", "0A:00:27", "00:15:5D", "02:42")

AZAMI_ONERILEN_ADRES = 1024  # /22'den büyük ağlarda tüm ağı taramak yerine kendi /24'ü önerilir


@dataclass
class YerelAg:
    arayuz: str
    ip: str
    mask: str
    prefix: int
    ag: str                   # 192.168.1.0/24
    aralik: str               # 192.168.1.1-192.168.1.254
    adres_sayisi: int
    gateway: str | None
    mac: str | None
    sanal: bool
    ana: bool                 # varsayılan rota bu karttan mı
    onerilen_tarama: str      # büyük ağlarda kendi /24'ü
    uyari: str = ""

    def sozluk(self) -> dict:
        return asdict(self)


def ag_hesapla(ip: str, mask: str) -> tuple[ipaddress.IPv4Network, str, int]:
    ag = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
    if ag.prefixlen >= 31:
        ilk, son = ag[0], ag[-1]
        sayi = ag.num_addresses
    else:
        ilk, son = ag[1], ag[-2]
        sayi = ag.num_addresses - 2
    return ag, f"{ilk}-{son}", sayi


def varsayilan_gateway() -> tuple[str | None, str | None]:
    """(gateway_ip, gateway'e çıkan yerel ip) döner."""
    try:
        if WINDOWS:
            r = subprocess.run(["route", "print", "-4", "0.0.0.0"], capture_output=True, text=True,
                               errors="ignore", timeout=10, creationflags=_GIZLI)
            # Ağ Hedefi  Ağ Maskesi  Ağ Geçidi  Arabirim  Ölçüm
            en_iyi = None
            for m in re.finditer(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+)",
                                 r.stdout, re.M):
                metrik = int(m.group(3))
                if en_iyi is None or metrik < en_iyi[2]:
                    en_iyi = (m.group(1), m.group(2), metrik)
            if en_iyi:
                return en_iyi[0], en_iyi[1]
        else:
            r = subprocess.run(["ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, text=True, timeout=5)
            m = re.search(r"via (\S+).*?src (\S+)", r.stdout)
            if m:
                return m.group(1), m.group(2)
    except Exception:
        pass
    try:  # yedek: scapy yönlendirme tablosu
        from scapy.all import conf
        _, kaynak, gw = conf.route.route("0.0.0.0")
        if gw and gw != "0.0.0.0":
            return gw, kaynak
    except Exception:
        pass
    return None, None


def aglari_olustur(kartlar: list[dict], gateway: str | None, gw_kaynak_ip: str | None) -> list[YerelAg]:
    """Ham kart bilgilerinden (arayuz, ip, mask, mac, acik) YerelAg listesi üretir.
    Saf fonksiyon: testlerde işletim sistemi olmadan çalışır."""
    sonuc: list[YerelAg] = []
    for k in kartlar:
        if not k.get("acik", True):
            continue
        try:
            ip = ipaddress.IPv4Address(k["ip"])
        except (ValueError, KeyError):
            continue
        if ip.is_loopback or ip.is_link_local or not k.get("mask"):
            continue
        ag, aralik, sayi = ag_hesapla(k["ip"], k["mask"])
        if ag.prefixlen == 32:
            continue
        mac = (k.get("mac") or "").upper().replace("-", ":") or None
        sanal = bool(_SANAL_DESEN.search(k["arayuz"])) or bool(mac and mac.startswith(_SANAL_MAC))
        gw = gateway if gateway and ipaddress.IPv4Address(gateway) in ag else None
        ana = bool(gw) or (gw_kaynak_ip == k["ip"])
        onerilen, uyari = aralik, ""
        if sayi > AZAMI_ONERILEN_ADRES:
            kendi24 = ipaddress.IPv4Network(f"{k['ip']}/24", strict=False)
            onerilen = str(kendi24)
            uyari = (f"Ağ çok geniş (/{ag.prefixlen}, {sayi} adres). Önce kendi /24 bloğunuzu "
                     f"({kendi24}) taramanız önerilir.")
        sonuc.append(YerelAg(k["arayuz"], k["ip"], k["mask"], ag.prefixlen, str(ag), aralik, sayi,
                             gw, mac, sanal, ana, onerilen, uyari))
    # Ana ağ önce, sonra fiziksel kartlar, sonra sanal kartlar
    sonuc.sort(key=lambda a: (not a.ana, a.sanal, a.arayuz))
    return sonuc


def _kartlari_oku() -> list[dict]:
    import socket
    import psutil
    adresler = psutil.net_if_addrs()
    durumlar = psutil.net_if_stats()
    kartlar = []
    for ad, liste in adresler.items():
        mac = next((a.address for a in liste if a.family == getattr(psutil, "AF_LINK", -1)), None)
        acik = durumlar[ad].isup if ad in durumlar else True
        for a in liste:
            if a.family == socket.AF_INET:
                kartlar.append({"arayuz": ad, "ip": a.address, "mask": a.netmask, "mac": mac, "acik": acik})
    return kartlar


def yerel_aglar() -> list[YerelAg]:
    gw, gw_ip = varsayilan_gateway()
    return aglari_olustur(_kartlari_oku(), gw, gw_ip)


def ana_ag() -> YerelAg | None:
    aglar = yerel_aglar()
    return next((a for a in aglar if a.ana), None) or next((a for a in aglar if not a.sanal), None)

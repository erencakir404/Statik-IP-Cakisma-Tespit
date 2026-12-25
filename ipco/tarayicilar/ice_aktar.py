"""Harici kaynaklardan gözlem içe aktarma — ajan kurmadan TÜM VLAN'ları görmek için.

ARP taraması yalnızca tarayıcının bulunduğu yayın alanını (VLAN) görür.
Kurumsal ağlarda diğer VLAN'lar için en pratik kaynaklar:
  * Router / L3 core switch ARP tablosu (`show ip arp`, `show arp`, `arp -a`)
  * DHCP sunucusu kira kayıtları (Windows: Get-DhcpServerv4Lease | Export-Csv)
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime

from ..core.ag import gecerli_mac_mi, mac_normalize
from ..core.modeller import Gozlem

_IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
_MAC = r"([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4})"


def arp_tablosu_coz(metin: str, kaynak: str = "arp-tablosu") -> list[Gozlem]:
    """Cisco/HP/Aruba/Huawei `show arp`, Windows/Linux `arp -a`, `ip neigh`
    çıktılarını ortak biçimde ayrıştırır. Satırda bir IP ve bir MAC olması yeter."""
    simdi = datetime.now()
    gozlemler = []
    for satir in metin.splitlines():
        ip_m = re.search(_IP, satir)
        mac_m = re.search(_MAC, satir)
        if not ip_m or not mac_m:
            continue
        mac = mac_m.group(1)
        if mac.upper().replace(":", "").replace("-", "").replace(".", "") in ("FFFFFFFFFFFF", "000000000000"):
            continue
        if "incomplete" in satir.lower():
            continue
        gozlemler.append(Gozlem(ip_m.group(1), mac_normalize(mac), simdi, kaynak))
    return gozlemler


def dhcp_csv_coz(metin: str) -> tuple[list[Gozlem], dict[str, str]]:
    """Windows DHCP `Get-DhcpServerv4Lease | Export-Csv` çıktısını okur.

    Döner: (gözlemler, {ip: hostname})
    Sütunlar: IPAddress, ClientId (MAC), HostName (adlar büyük/küçük harf duyarsız)
    """
    metin = metin.lstrip("﻿")
    satirlar = [s for s in metin.splitlines() if not s.startswith("#TYPE")]
    okuyucu = csv.DictReader(io.StringIO("\n".join(satirlar)))
    simdi = datetime.now()
    gozlemler, isimler = [], {}
    for s in okuyucu:
        s = {(k or "").strip().lower(): (v or "").strip() for k, v in s.items()}
        ip = s.get("ipaddress") or s.get("ip")
        mac = s.get("clientid") or s.get("mac") or s.get("macaddress")
        if not ip or not mac or not gecerli_mac_mi(mac.replace("-", ":")):
            continue
        gozlemler.append(Gozlem(ip, mac_normalize(mac), simdi, "dhcp"))
        if s.get("hostname"):
            isimler[ip] = s["hostname"]
    return gozlemler, isimler


# ---------------------------------------------------------------- ağ / VLAN listesi

_BLOK_BASI = re.compile(r"^\s*(?:interface\s+(?:vlan-?interface|vlanif|vlan)\s*(\d+)|vlan\s+(\d+)\s*$)", re.I)
_IP_ADRES = re.compile(r"^\s*ip\s+address\s+(\d+\.\d+\.\d+\.\d+)(?:\s+(\d+\.\d+\.\d+\.\d+)|\s*/\s*(\d+)|\s+(\d+))", re.I)
_ACIKLAMA = re.compile(r"^\s*(?:description|name)\s+\"?([^\"]+?)\"?\s*$", re.I)


def _ag_kaydi(ip: str, mask_veya_prefix: str, ad: str | None, vlan: str | None, kaynak: str) -> dict | None:
    import ipaddress
    try:
        ag = ipaddress.IPv4Network(f"{ip}/{mask_veya_prefix}", strict=False)
    except ValueError:
        return None
    gw = ip if ipaddress.IPv4Address(ip) != ag.network_address else None
    return {"cidr": str(ag), "ad": ad, "vlan": int(vlan) if vlan else None, "gateway": gw, "kaynak": kaynak}


def ag_listesi_coz(metin: str) -> list[dict]:
    """Ağ/VLAN listesini şu kaynaklardan otomatik tanıyarak çıkarır:

    * Switch/router yapılandırması (Cisco, Aruba/HP, Huawei, H3C):
        interface Vlan20 / description Muhasebe / ip address 10.20.0.1 255.255.255.0
        vlan 20 / name "Muhasebe" / ip address 10.20.0.1 255.255.255.0
    * Windows DHCP kapsamları: Get-DhcpServerv4Scope | Export-Csv (ScopeId, SubnetMask, Name)
    * Düz liste: her satırda "10.20.0.0/24 Muhasebe" ya da "10.20.0.0 255.255.255.0 Muhasebe"
    """
    metin = metin.lstrip("﻿")
    sonuc: dict[str, dict] = {}

    # 1) DHCP kapsam CSV'si
    if "scopeid" in metin.lower() and "subnetmask" in metin.lower():
        satirlar = [s for s in metin.splitlines() if not s.startswith("#TYPE")]
        for s in csv.DictReader(io.StringIO("\n".join(satirlar))):
            s = {(k or "").strip().lower(): (v or "").strip() for k, v in s.items()}
            k = _ag_kaydi(s.get("scopeid", ""), s.get("subnetmask", ""), s.get("name") or None, None, "dhcp-kapsam")
            if k:
                k["gateway"] = None
                sonuc[k["cidr"]] = k
        return list(sonuc.values())

    # 2) Switch yapılandırması
    vlan, ad = None, None
    for satir in metin.splitlines():
        b = _BLOK_BASI.match(satir)
        if b:
            vlan, ad = b.group(1) or b.group(2), None
            continue
        if re.match(r"^\S", satir) and not satir.startswith(("ip ", "name", "description")):
            vlan, ad = None, None  # başka bir bloğa geçildi
        a = _ACIKLAMA.match(satir)
        if a and vlan:
            ad = a.group(1).strip()
            continue
        m = _IP_ADRES.match(satir)
        if m and vlan:
            k = _ag_kaydi(m.group(1), m.group(2) or m.group(3) or m.group(4), ad, vlan, "switch-config")
            if k:
                sonuc[k["cidr"]] = k
    if sonuc:
        return list(sonuc.values())

    # 3) Düz liste
    for satir in metin.splitlines():
        m = re.match(r"^\s*(\d+\.\d+\.\d+\.\d+)\s*(?:/\s*(\d+)|\s+(\d+\.\d+\.\d+\.\d+))\s*(.*)$", satir)
        if m:
            k = _ag_kaydi(m.group(1), m.group(2) or m.group(3), m.group(4).strip() or None, None, "liste")
            if k:
                k["gateway"] = None
                sonuc[k["cidr"]] = k
    return list(sonuc.values())

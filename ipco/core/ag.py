"""IP aralığı ve MAC adresi yardımcıları (ağdan bağımsız, saf fonksiyonlar)."""
from __future__ import annotations

import ipaddress
import re

AZAMI_ADRES = 65536

_MAC_DESEN = re.compile(r"^([0-9A-F]{2}[:-]){5}[0-9A-F]{2}$|^[0-9A-F]{12}$|^([0-9A-F]{4}\.){2}[0-9A-F]{4}$")


def araligi_coz(metin: str) -> list[str]:
    """Kullanıcı girdisini IP listesine çevirir.

    Desteklenen biçimler:
      * Tek IP:            192.168.1.10
      * Başlangıç-bitiş:   192.168.1.10-192.168.1.50
      * Kısa bitiş:        192.168.1.10-50
      * CIDR:              192.168.1.0/24  (ağ ve yayın adresi hariç)
    """
    metin = metin.strip()
    if not metin:
        raise ValueError("Boş aralık")
    if "/" in metin:
        ag = ipaddress.IPv4Network(metin, strict=False)
        if ag.num_addresses > AZAMI_ADRES:
            raise ValueError(f"Aralık çok büyük (en fazla {AZAMI_ADRES} adres)")
        if ag.prefixlen >= 31:
            return [str(ip) for ip in ag]
        return [str(ip) for ip in ag.hosts()]
    if "-" in metin:
        bas, bit = (p.strip() for p in metin.split("-", 1))
        if "." not in bit:  # 192.168.1.10-50
            bit = bas.rsplit(".", 1)[0] + "." + bit
        a = int(ipaddress.IPv4Address(bas))
        b = int(ipaddress.IPv4Address(bit))
        if b < a:
            a, b = b, a
        if b - a + 1 > AZAMI_ADRES:
            raise ValueError(f"Aralık çok büyük (en fazla {AZAMI_ADRES} adres)")
        return [str(ipaddress.IPv4Address(n)) for n in range(a, b + 1)]
    return [str(ipaddress.IPv4Address(metin))]


def ip_sirala_anahtari(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def mac_normalize(mac: str) -> str:
    """Her biçimdeki MAC'i 'AA:BB:CC:DD:EE:FF' biçimine çevirir."""
    temiz = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(temiz) != 12:
        raise ValueError(f"Geçersiz MAC adresi: {mac!r}")
    return ":".join(temiz[i:i + 2] for i in range(0, 12, 2))


def gecerli_mac_mi(mac: str) -> bool:
    return bool(mac) and bool(_MAC_DESEN.match(mac.strip().upper()))


def rastgele_mac_mi(mac: str) -> bool:
    """Yerel yönetilen (locally administered) MAC mi?

    İlk baytın 2. biti (0x02) 1 ise adres üretici tarafından değil, yazılım
    tarafından atanmıştır. Android 10+, iOS 14+ ve Windows 10+ 'rastgele /
    özel Wi-Fi adresi' özelliği bu tür adresler üretir. Aynı telefon ağa
    yeniden bağlandığında farklı MAC ile görünebilir; bu da sahte çakışma
    alarmlarının en sık nedenidir.
    """
    try:
        return bool(int(mac_normalize(mac)[:2], 16) & 0x02)
    except ValueError:
        return False


def coklu_yayin_mi(mac: str) -> bool:
    try:
        return bool(int(mac_normalize(mac)[:2], 16) & 0x01)
    except ValueError:
        return False


def ozel_ip_mi(ip: str) -> bool:
    return ipaddress.IPv4Address(ip).is_private

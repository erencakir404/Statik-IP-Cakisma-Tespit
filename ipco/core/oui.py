"""MAC adresinden üretici (OUI) tespiti.

Paketle gelen küçük çekirdek liste her zaman yüklenir. Daha kapsamlı sonuç
için `ipco oui-guncelle` komutu IEEE'nin resmi listesini (~35.000 kayıt)
veri klasörüne indirir; varsa o liste tercih edilir.
"""
from __future__ import annotations

import csv
import io
import os
import urllib.request
from functools import lru_cache
from pathlib import Path

from .ag import mac_normalize, rastgele_mac_mi

IEEE_URL = "https://standards-oui.ieee.org/oui/oui.csv"
_CEKIRDEK = Path(__file__).with_name("oui_cekirdek.csv")


def _veri_dizini() -> Path:
    return Path(os.environ.get("IPCO_VERI", Path.home() / ".ipco"))


def _ieee_dosyasi() -> Path:
    return _veri_dizini() / "oui.csv"


def _csv_oku(metin: str) -> dict[str, str]:
    tablo: dict[str, str] = {}
    okuyucu = csv.reader(io.StringIO(metin))
    for satir in okuyucu:
        if len(satir) < 2:
            continue
        # IEEE biçimi: Registry,Assignment,Organization Name,Address
        # Çekirdek biçim: OUI,Üretici
        if satir[0] == "MA-L" and len(satir) >= 3:
            onek, ad = satir[1], satir[2]
        elif len(satir[0]) == 6:
            onek, ad = satir[0], satir[1]
        else:
            continue
        tablo[onek.upper()] = ad.strip()
    return tablo


@lru_cache(maxsize=1)
def _tablo() -> dict[str, str]:
    tablo: dict[str, str] = {}
    if _CEKIRDEK.exists():
        tablo.update(_csv_oku(_CEKIRDEK.read_text(encoding="utf-8")))
    ieee = _ieee_dosyasi()
    if ieee.exists():
        tablo.update(_csv_oku(ieee.read_text(encoding="utf-8", errors="replace")))
    return tablo


def uretici_bul(mac: str) -> str | None:
    """Üretici adını döner; rastgele (yerel yönetilen) MAC için açıklama döner."""
    try:
        norm = mac_normalize(mac)
    except ValueError:
        return None
    if rastgele_mac_mi(norm):
        return "Rastgele MAC (telefon/özel adres)"
    return _tablo().get(norm.replace(":", "")[:6])


def kayit_sayisi() -> int:
    return len(_tablo())


def ieee_listesini_indir(url: str = IEEE_URL, zaman_asimi: float = 60) -> int:
    """IEEE OUI listesini indirir ve veri klasörüne kaydeder. Kayıt sayısını döner."""
    istek = urllib.request.Request(url, headers={"User-Agent": "ip-cakisma-onleyici"})
    with urllib.request.urlopen(istek, timeout=zaman_asimi) as yanit:
        metin = yanit.read().decode("utf-8", errors="replace")
    tablo = _csv_oku(metin)
    if len(tablo) < 1000:
        raise RuntimeError("İndirilen liste beklenenden küçük, kaydedilmedi")
    hedef = _ieee_dosyasi()
    hedef.parent.mkdir(parents=True, exist_ok=True)
    hedef.write_text(metin, encoding="utf-8")
    _tablo.cache_clear()
    return len(tablo)

"""Veri modelleri."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum


BILINMEYEN_MAC = "00:00:00:00:00:00"  # ping cevabı var ama MAC öğrenilemedi


class Durum(str, Enum):
    BOS = "BOS"                      # Kimse cevap vermedi
    AKTIF = "AKTIF"                  # Tek cihaz
    CAKISMA = "CAKISMA"              # Birden fazla gerçek (üretici) MAC
    SUPHELI = "SUPHELI"              # Birden fazla MAC ama rastgele MAC kaynaklı olabilir
    DISLANMIS = "DISLANMIS"          # Yönetici tarafından izinli (ör. HSRP/VRRP sanal IP)

    @property
    def etiket(self) -> str:
        return {
            "BOS": "Boş", "AKTIF": "Aktif", "CAKISMA": "Çakışma",
            "SUPHELI": "Şüpheli", "DISLANMIS": "İzinli",
        }[self.value]


class OlayTuru(str, Enum):
    CAKISMA = "CAKISMA"
    SUPHELI = "SUPHELI"
    MAC_DEGISTI = "MAC_DEGISTI"      # IP önceden başka MAC'teydi
    YENI_CIHAZ = "YENI_CIHAZ"        # Envanterde hiç görülmemiş MAC


@dataclass(frozen=True)
class Gozlem:
    """Bir IP-MAC eşleşmesinin tek bir görülmesi."""
    ip: str
    mac: str
    zaman: datetime
    kaynak: str = "arp"              # arp, arp-pasif, dhcp, snmp, ...


@dataclass
class IpSonucu:
    ip: str
    durum: Durum
    macler: list[str] = field(default_factory=list)
    hostname: str | None = None
    ureticiler: dict[str, str | None] = field(default_factory=dict)
    aciklama: str = ""

    def sozluk(self) -> dict:
        d = asdict(self)
        d["durum"] = self.durum.value
        return d


@dataclass
class Olay:
    tur: OlayTuru
    ip: str
    macler: list[str]
    aciklama: str
    zaman: datetime = field(default_factory=datetime.now)

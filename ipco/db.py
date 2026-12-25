"""SQLite tabanlı envanter, tarama geçmişi ve olay kaydı."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterable

from .core.modeller import BILINMEYEN_MAC, Gozlem, IpSonucu, Olay

SEMA = """
CREATE TABLE IF NOT EXISTS cihaz (
    mac          TEXT PRIMARY KEY,
    uretici      TEXT,
    hostname     TEXT,
    cihaz_adi    TEXT,            -- yöneticinin verdiği ad
    sorumlu      TEXT,
    notlar       TEXT,
    ilk_gorulme  TEXT NOT NULL,
    son_gorulme  TEXT NOT NULL,
    son_ip       TEXT
);
CREATE TABLE IF NOT EXISTS ip_mac_gecmis (
    ip           TEXT NOT NULL,
    mac          TEXT NOT NULL,
    ilk_gorulme  TEXT NOT NULL,
    son_gorulme  TEXT NOT NULL,
    kaynak       TEXT,
    PRIMARY KEY (ip, mac)
);
CREATE TABLE IF NOT EXISTS tarama (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    aralik       TEXT NOT NULL,
    yontem       TEXT NOT NULL,
    baslangic    TEXT NOT NULL,
    bitis        TEXT,
    ozet         TEXT,
    sonuc        TEXT             -- JSON: IpSonucu listesi
);
CREATE TABLE IF NOT EXISTS olay (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    tarama_id    INTEGER,
    zaman        TEXT NOT NULL,
    tur          TEXT NOT NULL,
    ip           TEXT NOT NULL,
    macler       TEXT NOT NULL,
    aciklama     TEXT,
    cozuldu      INTEGER NOT NULL DEFAULT 0,
    cozen        TEXT,
    cozum_notu   TEXT
);
CREATE TABLE IF NOT EXISTS izinli (
    ip           TEXT NOT NULL,
    mac          TEXT NOT NULL,
    aciklama     TEXT,
    PRIMARY KEY (ip, mac)
);
CREATE TABLE IF NOT EXISTS rezervasyon (
    ip           TEXT PRIMARY KEY,
    kime         TEXT NOT NULL,
    aciklama     TEXT,
    zaman        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ag (
    cidr         TEXT PRIMARY KEY,
    ad           TEXT,
    vlan         INTEGER,
    gateway      TEXT,
    kaynak       TEXT,
    eklenme      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_gecmis_ip ON ip_mac_gecmis(ip);
CREATE INDEX IF NOT EXISTS ix_olay_ip ON olay(ip);
"""


def varsayilan_yol() -> Path:
    return Path(os.environ.get("IPCO_VERI", Path.home() / ".ipco")) / "ipco.db"


class Veritabani:
    def __init__(self, yol: str | Path | None = None):
        self.yol = str(yol or varsayilan_yol())
        if self.yol != ":memory:":
            Path(self.yol).parent.mkdir(parents=True, exist_ok=True)
        self._baglanti = sqlite3.connect(self.yol, check_same_thread=False)
        self._baglanti.row_factory = sqlite3.Row
        self._kilit = threading.RLock()
        with self._islem() as c:
            c.executescript(SEMA)

    @contextmanager
    def _islem(self):
        with self._kilit:
            try:
                yield self._baglanti
                self._baglanti.commit()
            except Exception:
                self._baglanti.rollback()
                raise

    def _sorgu(self, sql: str, params: Iterable = ()) -> list[dict]:
        with self._kilit:
            return [dict(r) for r in self._baglanti.execute(sql, tuple(params))]

    # ---------------- tarama ----------------
    def tarama_baslat(self, aralik: str, yontem: str) -> int:
        with self._islem() as c:
            cur = c.execute("INSERT INTO tarama(aralik, yontem, baslangic) VALUES (?,?,?)",
                            (aralik, yontem, datetime.now().isoformat(timespec="seconds")))
            return cur.lastrowid

    def tarama_bitir(self, tarama_id: int, sonuclar: list[IpSonucu], ozet: dict) -> None:
        with self._islem() as c:
            c.execute("UPDATE tarama SET bitis=?, ozet=?, sonuc=? WHERE id=?", (
                datetime.now().isoformat(timespec="seconds"), json.dumps(ozet),
                json.dumps([s.sozluk() for s in sonuclar], ensure_ascii=False), tarama_id))

    def taramalar(self, limit: int = 50) -> list[dict]:
        rows = self._sorgu("SELECT id, aralik, yontem, baslangic, bitis, ozet FROM tarama "
                           "ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["ozet"] = json.loads(r["ozet"]) if r["ozet"] else None
        return rows

    def tarama(self, tarama_id: int) -> dict | None:
        rows = self._sorgu("SELECT * FROM tarama WHERE id=?", (tarama_id,))
        if not rows:
            return None
        r = rows[0]
        r["ozet"] = json.loads(r["ozet"]) if r["ozet"] else None
        r["sonuc"] = json.loads(r["sonuc"]) if r["sonuc"] else []
        return r

    def son_tarama(self) -> dict | None:
        rows = self._sorgu("SELECT id FROM tarama WHERE bitis IS NOT NULL ORDER BY id DESC LIMIT 1")
        return self.tarama(rows[0]["id"]) if rows else None

    # ---------------- envanter ----------------
    def gozlemleri_kaydet(self, gozlemler: Iterable[Gozlem], hostnameler: dict[str, str],
                          ureticiler: dict[str, str | None]) -> None:
        with self._islem() as c:
            for g in gozlemler:
                z = g.zaman.isoformat(timespec="seconds")
                mac = g.mac.upper()
                if mac == BILINMEYEN_MAC:
                    continue
                c.execute("""INSERT INTO ip_mac_gecmis(ip, mac, ilk_gorulme, son_gorulme, kaynak)
                             VALUES (?,?,?,?,?)
                             ON CONFLICT(ip, mac) DO UPDATE SET son_gorulme=excluded.son_gorulme,
                                                                kaynak=excluded.kaynak""",
                          (g.ip, mac, z, z, g.kaynak))
                c.execute("""INSERT INTO cihaz(mac, uretici, hostname, ilk_gorulme, son_gorulme, son_ip)
                             VALUES (?,?,?,?,?,?)
                             ON CONFLICT(mac) DO UPDATE SET son_gorulme=excluded.son_gorulme,
                                 son_ip=excluded.son_ip,
                                 hostname=COALESCE(excluded.hostname, cihaz.hostname),
                                 uretici=COALESCE(excluded.uretici, cihaz.uretici)""",
                          (mac, ureticiler.get(mac), hostnameler.get(g.ip), z, z, g.ip))

    def onceki_ip_mac(self) -> dict[str, str]:
        """Her IP için en son görülen MAC."""
        rows = self._sorgu("""SELECT ip, mac FROM ip_mac_gecmis g
                              WHERE son_gorulme = (SELECT MAX(son_gorulme) FROM ip_mac_gecmis WHERE ip=g.ip)""")
        return {r["ip"]: r["mac"] for r in rows}

    def bilinen_macler(self) -> set[str]:
        return {r["mac"] for r in self._sorgu("SELECT mac FROM cihaz")}

    def cihazlar(self, arama: str = "") -> list[dict]:
        if arama:
            q = f"%{arama}%"
            return self._sorgu("""SELECT * FROM cihaz WHERE mac LIKE ? OR son_ip LIKE ? OR hostname LIKE ?
                                  OR cihaz_adi LIKE ? OR uretici LIKE ? OR sorumlu LIKE ?
                                  ORDER BY son_gorulme DESC""", (q,) * 6)
        return self._sorgu("SELECT * FROM cihaz ORDER BY son_gorulme DESC")

    def cihaz_guncelle(self, mac: str, cihaz_adi: str | None, sorumlu: str | None, notlar: str | None) -> None:
        with self._islem() as c:
            c.execute("UPDATE cihaz SET cihaz_adi=?, sorumlu=?, notlar=? WHERE mac=?",
                      (cihaz_adi, sorumlu, notlar, mac.upper()))

    def ip_gecmisi(self, ip: str) -> list[dict]:
        return self._sorgu("""SELECT g.*, c.hostname, c.uretici, c.cihaz_adi, c.sorumlu
                              FROM ip_mac_gecmis g LEFT JOIN cihaz c USING(mac)
                              WHERE g.ip=? ORDER BY g.son_gorulme DESC""", (ip,))

    def mac_gecmisi(self, mac: str) -> list[dict]:
        return self._sorgu("SELECT * FROM ip_mac_gecmis WHERE mac=? ORDER BY son_gorulme DESC", (mac.upper(),))

    # ---------------- olaylar ----------------
    def olaylari_kaydet(self, tarama_id: int | None, olaylar: Iterable[Olay]) -> int:
        n = 0
        with self._islem() as c:
            for o in olaylar:
                # Aynı IP için aynı türde çözülmemiş olay varsa tekrar açma
                acik = c.execute("SELECT id FROM olay WHERE ip=? AND tur=? AND cozuldu=0",
                                 (o.ip, o.tur.value)).fetchone()
                if acik:
                    c.execute("UPDATE olay SET zaman=?, macler=?, aciklama=?, tarama_id=? WHERE id=?",
                              (o.zaman.isoformat(timespec="seconds"), json.dumps(o.macler),
                               o.aciklama, tarama_id, acik["id"]))
                    continue
                c.execute("INSERT INTO olay(tarama_id, zaman, tur, ip, macler, aciklama) VALUES (?,?,?,?,?,?)",
                          (tarama_id, o.zaman.isoformat(timespec="seconds"), o.tur.value, o.ip,
                           json.dumps(o.macler), o.aciklama))
                n += 1
        return n

    def olaylar(self, sadece_acik: bool = False, limit: int = 200) -> list[dict]:
        sql = "SELECT * FROM olay" + (" WHERE cozuldu=0" if sadece_acik else "") + " ORDER BY id DESC LIMIT ?"
        rows = self._sorgu(sql, (limit,))
        for r in rows:
            r["macler"] = json.loads(r["macler"])
        return rows

    def olay_coz(self, olay_id: int, cozen: str, notu: str) -> None:
        with self._islem() as c:
            c.execute("UPDATE olay SET cozuldu=1, cozen=?, cozum_notu=? WHERE id=?", (cozen, notu, olay_id))

    # ---------------- ağlar / VLAN'lar ----------------
    def ag_ekle(self, cidr: str, ad: str | None = None, vlan: int | None = None,
                gateway: str | None = None, kaynak: str = "elle") -> None:
        with self._islem() as c:
            c.execute("""INSERT INTO ag(cidr, ad, vlan, gateway, kaynak, eklenme) VALUES (?,?,?,?,?,?)
                         ON CONFLICT(cidr) DO UPDATE SET ad=COALESCE(excluded.ad, ag.ad),
                             vlan=COALESCE(excluded.vlan, ag.vlan), gateway=COALESCE(excluded.gateway, ag.gateway),
                             kaynak=excluded.kaynak""",
                      (cidr, ad, vlan, gateway, kaynak, datetime.now().isoformat(timespec="seconds")))

    def aglar(self) -> list[dict]:
        rows = self._sorgu("SELECT * FROM ag")
        import ipaddress
        return sorted(rows, key=lambda r: ipaddress.IPv4Network(r["cidr"]))

    def ag_sil(self, cidr: str) -> None:
        with self._islem() as c:
            c.execute("DELETE FROM ag WHERE cidr=?", (cidr,))

    # ---------------- izinli eşleşmeler / rezervasyon ----------------
    def izinli_ekle(self, ip: str, mac: str, aciklama: str = "") -> None:
        with self._islem() as c:
            c.execute("INSERT OR REPLACE INTO izinli VALUES (?,?,?)", (ip, mac.upper(), aciklama))

    def izinliler(self) -> dict[str, set[str]]:
        sonuc: dict[str, set[str]] = {}
        for r in self._sorgu("SELECT ip, mac FROM izinli"):
            sonuc.setdefault(r["ip"], set()).add(r["mac"])
        return sonuc

    def rezerve_et(self, ip: str, kime: str, aciklama: str = "") -> None:
        with self._islem() as c:
            c.execute("INSERT OR REPLACE INTO rezervasyon VALUES (?,?,?,?)",
                      (ip, kime, aciklama, datetime.now().isoformat(timespec="seconds")))

    def rezervasyonlar(self) -> dict[str, dict]:
        return {r["ip"]: r for r in self._sorgu("SELECT * FROM rezervasyon")}

    def rezervasyon_kaldir(self, ip: str) -> None:
        with self._islem() as c:
            c.execute("DELETE FROM rezervasyon WHERE ip=?", (ip,))

    def hic_gorulmemis_mi(self, ip: str) -> bool:
        return not self._sorgu("SELECT 1 FROM ip_mac_gecmis WHERE ip=? LIMIT 1", (ip,))

    def ip_son_gorulme(self, ip: str) -> str | None:
        r = self._sorgu("SELECT MAX(son_gorulme) AS s FROM ip_mac_gecmis WHERE ip=?", (ip,))
        return r[0]["s"] if r else None

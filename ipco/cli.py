"""Komut satırı arayüzü: `ipco <komut>`."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__, rapor, servis
from .core import oui
from .core.modeller import Durum
from .db import Veritabani

RENK = {"AKTIF": "\033[32m", "BOS": "\033[34m", "CAKISMA": "\033[31;1m", "SUPHELI": "\033[33m", "DISLANMIS": "\033[90m"}
SIFIRLA = "\033[0m"


def _renkli(durum: str, metin: str, renk: bool) -> str:
    return f"{RENK[durum]}{metin}{SIFIRLA}" if renk else metin


def komut_tara(a, db):
    a.aralik = _aralik_veya_ana(a)
    r = servis.tara(db, a.aralik, a.yontem, sure=a.sure, arayuz=a.arayuz)
    if a.json:
        print(json.dumps({"tarama_id": r.tarama_id, "ozet": r.ozet,
                          "sonuclar": [s.sozluk() for s in r.sonuclar]}, ensure_ascii=False, indent=2))
    else:
        renk = sys.stdout.isatty() and not a.renksiz
        for s in r.sonuclar:
            if s.durum is Durum.BOS and not a.hepsi:
                continue
            macler = ", ".join(f"{m} ({s.ureticiler.get(m) or '?'})" for m in s.macler) or "-"
            print(f"{s.ip:<16} {_renkli(s.durum.value, f'{s.durum.etiket:<8}', renk)} {macler}  {s.hostname or ''}")
            if s.aciklama:
                print(f"{'':<16} └─ {s.aciklama}")
        o = r.ozet
        print(f"\nTarama #{r.tarama_id}: {o['TOPLAM']} IP · {o['AKTIF']} aktif · {o['BOS']} boş · "
              f"{o['CAKISMA']} çakışma · {o['SUPHELI']} şüpheli")
        for olay in r.olaylar:
            print(f"  [{olay.tur.value}] {olay.ip}: {olay.aciklama}")
    if a.excel:
        t = db.tarama(r.tarama_id)
        with open(a.excel, "wb") as f:
            f.write(rapor.tarama_excel(t))
        print(f"Excel kaydedildi: {a.excel}")
    return 2 if r.ozet["CAKISMA"] else 0  # izleme sistemleri için çıkış kodu


def _aralik_veya_ana(a):
    if a.aralik:
        return a.aralik
    from .core.ag_kesif import ana_ag
    ag = ana_ag()
    if not ag:
        raise ValueError("Ağ otomatik algılanamadı, aralığı elle verin (ör. 192.168.1.0/24)")
    print(f"Algılanan ağ: {ag.ag} (mask {ag.mask}, gateway {ag.gateway or '-'}, kart {ag.arayuz}) "
          f"→ taranacak: {ag.onerilen_tarama}")
    if ag.uyari:
        print("Not:", ag.uyari)
    return ag.onerilen_tarama


def komut_aglar(a, db):
    from .core.ag_kesif import yerel_aglar
    for ag in yerel_aglar():
        etiket = " [ana]" if ag.ana else (" [sanal]" if ag.sanal else "")
        print(f"{ag.arayuz:<32}{etiket:<9} {ag.ip:<15} {ag.mask:<15} ağ {ag.ag:<18} "
              f"aralık {ag.aralik}  gw {ag.gateway or '-'}")
    kayitli = db.aglar()
    if kayitli:
        print("\nKayıtlı ağlar / VLAN'lar:")
        for k in kayitli:
            print(f"  VLAN {k['vlan'] or '-':<5} {k['cidr']:<18} {k['ad'] or '':<20} gw {k['gateway'] or '-'}")
    return 0


def komut_bos_ip(a, db):
    a.aralik = _aralik_veya_ana(a)
    oneriler = servis.bos_ip_bul(db, a.aralik, a.adet, a.gun, canli_dogrula=not a.dogrulama_yok, yontem=a.yontem)
    if not oneriler:
        print("Koşulları sağlayan boş IP bulunamadı.")
        return 1
    for o in oneriler:
        print(f"{o.ip:<16} güven: {o.guven:<6} {' · '.join(o.nedenler)}")
    return 0


def komut_ip(a, db):
    b = servis.ip_bilgisi(db, a.ip)
    if not b["gecmis"]:
        print("Bu IP envanterde hiç görülmedi.")
    for g in b["gecmis"]:
        print(f"{g['mac']}  {b['ureticiler'][g['mac']] or '?':<28} {g['hostname'] or '-':<28} "
              f"{g['ilk_gorulme']} → {g['son_gorulme']}  ({g['kaynak']})")
    return 0


def komut_web(a, db):
    import uvicorn
    from .web.app import uygulama_olustur
    print(f"Web paneli: http://{a.host}:{a.port}")
    uvicorn.run(uygulama_olustur(db, a.yontem), host=a.host, port=a.port, log_level="warning")
    return 0


def komut_oui(a, db):
    n = oui.ieee_listesini_indir()
    print(f"IEEE üretici listesi indirildi: {n} kayıt")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="ipco", description="IP Çakışma Önleyici")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("--db", help="veritabanı dosyası (varsayılan ~/.ipco/ipco.db)")
    alt = p.add_subparsers(dest="komut", required=True)

    t = alt.add_parser("tara", help="IP aralığını tara")
    t.add_argument("aralik", nargs="?", help="192.168.1.0/24, 192.168.1.1-254 ... (boşsa bu bilgisayarın ağı)")
    t.add_argument("-s", "--sure", type=float, default=15, help="dinleme süresi, sn (varsayılan 15)")
    t.add_argument("-y", "--yontem", choices=servis.YONTEMLER, default="otomatik")
    t.add_argument("-i", "--arayuz", help="ağ arayüzü (ör. eth0)")
    t.add_argument("--hepsi", action="store_true", help="boş IP'leri de listele")
    t.add_argument("--json", action="store_true")
    t.add_argument("--excel", metavar="DOSYA", help="sonucu Excel'e kaydet")
    t.add_argument("--renksiz", action="store_true")
    t.set_defaults(fn=komut_tara)

    b = alt.add_parser("bos-ip", help="statik atama için güvenli boş IP öner")
    b.add_argument("aralik", nargs="?", help="boşsa bu bilgisayarın ağı")
    b.add_argument("-n", "--adet", type=int, default=5)
    b.add_argument("-g", "--gun", type=int, default=30, help="son kaç günde görülmemiş olsun")
    b.add_argument("-y", "--yontem", choices=servis.YONTEMLER, default="otomatik")
    b.add_argument("--dogrulama-yok", action="store_true", help="canlı ARP/ping doğrulamasını atla")
    b.set_defaults(fn=komut_bos_ip)

    g = alt.add_parser("aglar", help="bu bilgisayarın ağlarını ve kayıtlı VLAN'ları göster")
    g.set_defaults(fn=komut_aglar)

    i = alt.add_parser("ip", help="bir IP'nin geçmişini göster")
    i.add_argument("ip")
    i.set_defaults(fn=komut_ip)

    w = alt.add_parser("web", help="web panelini başlat")
    w.add_argument("--host", default="0.0.0.0")
    w.add_argument("--port", type=int, default=8080)
    w.add_argument("-y", "--yontem", choices=servis.YONTEMLER, default="otomatik")
    w.set_defaults(fn=komut_web)

    o = alt.add_parser("oui-guncelle", help="IEEE üretici listesini indir")
    o.set_defaults(fn=komut_oui)

    a = p.parse_args(argv)
    db = Veritabani(a.db)
    try:
        return a.fn(a, db)
    except PermissionError:
        print("Ham paket yetkisi yok. Linux'ta sudo ile ya da setcap ile çalıştırın (README).", file=sys.stderr)
        return 3
    except (ValueError, RuntimeError) as e:
        print(f"Hata: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

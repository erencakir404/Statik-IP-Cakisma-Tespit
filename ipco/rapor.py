"""Excel raporu üretimi."""
from __future__ import annotations

import io
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

RENKLER = {"AKTIF": "C6EFCE", "BOS": "DDEBF7", "CAKISMA": "FFC7CE", "SUPHELI": "FFEB9C", "DISLANMIS": "E7E6E6"}
ETIKET = {"AKTIF": "Aktif", "BOS": "Boş", "CAKISMA": "Çakışma", "SUPHELI": "Şüpheli", "DISLANMIS": "İzinli"}


def _baslik(ws, basliklar):
    ws.append(basliklar)
    for h in ws[1]:
        h.font = Font(bold=True, color="FFFFFF")
        h.fill = PatternFill("solid", fgColor="1F3864")
        h.alignment = Alignment(horizontal="center")
    ws.freeze_panes = "A2"


def _genislik(ws):
    for i, sutun in enumerate(ws.columns, 1):
        uzunluk = max((len(str(c.value)) for c in sutun if c.value is not None), default=8)
        ws.column_dimensions[get_column_letter(i)].width = min(60, uzunluk + 2)


def tarama_excel(tarama: dict, olaylar: list[dict] | None = None) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Tarama Sonucu"
    _baslik(ws, ["IP Adresi", "Durum", "MAC Adresi", "Üretici", "Hostname", "Açıklama"])
    for s in tarama["sonuc"]:
        macler = s["macler"] or [None]
        for mac in macler:
            ws.append([s["ip"], ETIKET[s["durum"]], mac or "-",
                       (s["ureticiler"].get(mac) if mac else None) or "-",
                       s.get("hostname") or "-", s.get("aciklama") or ""])
            ws.cell(ws.max_row, 2).fill = PatternFill("solid", fgColor=RENKLER[s["durum"]])
    ws.auto_filter.ref = ws.dimensions
    _genislik(ws)

    oz = wb.create_sheet("Özet")
    oz.append(["Aralık", tarama["aralik"]])
    oz.append(["Yöntem", tarama["yontem"]])
    oz.append(["Başlangıç", tarama["baslangic"]])
    oz.append(["Bitiş", tarama["bitis"]])
    oz.append([])
    for k, v in (tarama["ozet"] or {}).items():
        oz.append([ETIKET.get(k, "Toplam"), v])
    _genislik(oz)

    if olaylar:
        ow = wb.create_sheet("Olaylar")
        _baslik(ow, ["Zaman", "Tür", "IP", "MAC'ler", "Açıklama", "Çözüldü"])
        for o in olaylar:
            ow.append([o["zaman"], o["tur"], o["ip"], ", ".join(o["macler"]), o["aciklama"],
                       "Evet" if o["cozuldu"] else "Hayır"])
        _genislik(ow)

    tampon = io.BytesIO()
    wb.save(tampon)
    return tampon.getvalue()


def envanter_excel(cihazlar: list[dict]) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "IP Envanteri"
    _baslik(ws, ["Son IP", "MAC Adresi", "Üretici", "Hostname", "Cihaz Adı", "Sorumlu",
                 "İlk Görülme", "Son Görülme", "Not"])
    for c in cihazlar:
        ws.append([c["son_ip"], c["mac"], c["uretici"] or "-", c["hostname"] or "-", c["cihaz_adi"] or "",
                   c["sorumlu"] or "", c["ilk_gorulme"], c["son_gorulme"], c["notlar"] or ""])
    ws.auto_filter.ref = ws.dimensions
    _genislik(ws)
    tampon = io.BytesIO()
    wb.save(tampon)
    return tampon.getvalue()


def dosya_adi(onek: str) -> str:
    return f"{onek}_{datetime.now():%Y%m%d_%H%M}.xlsx"

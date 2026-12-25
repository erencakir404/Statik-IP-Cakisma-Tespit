"""Web paneli (FastAPI). Ağ ve güvenlik ekiplerinin tarayıcıdan kullanması için."""
from __future__ import annotations

import os
import secrets
import threading
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .. import __version__, rapor, servis
from ..core import analiz, ag_kesif
from ..core.ag import araligi_coz
from ..core.modeller import Durum
from ..db import Veritabani
from ..tarayicilar import ice_aktar

KLASOR = Path(__file__).parent
_guvenlik = HTTPBasic(auto_error=False)


def uygulama_olustur(db: Veritabani | None = None, varsayilan_yontem: str | None = None) -> FastAPI:
    db = db or Veritabani()
    varsayilan_yontem = varsayilan_yontem or os.environ.get("IPCO_YONTEM", "otomatik")
    kullanici = os.environ.get("IPCO_KULLANICI", "admin")
    parola = os.environ.get("IPCO_PAROLA")

    def yetki(kimlik: HTTPBasicCredentials | None = Depends(_guvenlik)) -> str:
        if not parola:
            return "anonim"
        if kimlik and secrets.compare_digest(kimlik.username, kullanici) and \
                secrets.compare_digest(kimlik.password, parola):
            return kimlik.username
        raise HTTPException(401, "Giriş gerekli", headers={"WWW-Authenticate": "Basic"})

    app = FastAPI(title="IP Çakışma Önleyici", version=__version__, dependencies=[Depends(yetki)])
    app.mount("/static", StaticFiles(directory=KLASOR / "static"), name="static")
    sablon = Jinja2Templates(directory=KLASOR / "templates")
    sablon.env.globals.update(surum=__version__, Durum=Durum, ETIKET=rapor.ETIKET)
    isler: dict[str, dict] = {}

    def sayfa(request: Request, ad: str, **ctx):
        ctx.setdefault("masaustu", hasattr(request.app.state, "kapat"))
        return sablon.TemplateResponse(request, ad, ctx)

    # ------------------------------------------------------------ panel
    def _yerel():
        try:
            return ag_kesif.yerel_aglar()
        except Exception:
            return []

    @app.get("/", response_class=HTMLResponse)
    def panel(request: Request):
        yerel = _yerel()
        ana = next((a for a in yerel if a.ana), None) or next((a for a in yerel if not a.sanal), None)
        return sayfa(request, "panel.html", son=db.son_tarama(), yerel=yerel, ana=ana, kayitli=db.aglar(), olaylar=db.olaylar(sadece_acik=True, limit=10),
                     taramalar=db.taramalar(10), yontem=varsayilan_yontem,
                     cihaz_sayisi=len(db.cihazlar()),
                     ham_paket=servis.ham_paket_destekleniyor_mu())

    # ------------------------------------------------------------ tarama
    @app.post("/tara")
    def tara_baslat(aralik: str = Form(...), yontem: str = Form(None), sure: float = Form(15)):
        yontem = yontem or varsayilan_yontem
        if yontem not in servis.YONTEMLER:
            raise HTTPException(400, "Geçersiz yöntem")
        try:
            araligi_coz(aralik)
        except ValueError as e:
            raise HTTPException(400, f"Geçersiz aralık: {e}")
        is_id = uuid.uuid4().hex[:8]
        isler[is_id] = {"durum": "calisiyor", "ilerleme": 0.0, "aralik": aralik}

        def calis():
            try:
                r = servis.tara(db, aralik, yontem, sure=max(3.0, min(sure, 120.0)),
                                ilerleme=lambda x: isler[is_id].update(ilerleme=x))
                isler[is_id].update(durum="bitti", ilerleme=1.0, tarama_id=r.tarama_id)
            except Exception as e:  # pragma: no cover - ağ hataları
                isler[is_id].update(durum="hata", hata=str(e))

        threading.Thread(target=calis, daemon=True).start()
        return RedirectResponse(f"/is/{is_id}", status_code=303)

    @app.get("/is/{is_id}", response_class=HTMLResponse)
    def is_sayfasi(request: Request, is_id: str):
        if is_id not in isler:
            raise HTTPException(404)
        return sayfa(request, "is.html", is_id=is_id, is_=isler[is_id])

    @app.get("/api/is/{is_id}")
    def is_durumu(is_id: str):
        if is_id not in isler:
            raise HTTPException(404)
        return isler[is_id]

    @app.get("/tarama/{tarama_id}", response_class=HTMLResponse)
    def tarama_sayfasi(request: Request, tarama_id: int, filtre: str = ""):
        t = db.tarama(tarama_id)
        if not t:
            raise HTTPException(404)
        satirlar = [s for s in t["sonuc"] if not filtre or s["durum"] == filtre]
        return sayfa(request, "tarama.html", t=t, satirlar=satirlar, filtre=filtre,
                     rezerve=db.rezervasyonlar())

    @app.get("/tarama/{tarama_id}/excel")
    def tarama_excel(tarama_id: int):
        t = db.tarama(tarama_id)
        if not t:
            raise HTTPException(404)
        olaylar = [o for o in db.olaylar(limit=1000) if o["tarama_id"] == tarama_id]
        return Response(rapor.tarama_excel(t, olaylar),
                        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": f'attachment; filename="{rapor.dosya_adi("tarama")}"'})

    # ------------------------------------------------------------ boş IP
    @app.get("/bos-ip", response_class=HTMLResponse)
    def bos_ip_formu(request: Request, aralik: str = "", adet: int = 5, gun: int = 30):
        oneriler, hata = [], None
        if aralik:
            try:
                oneriler = servis.bos_ip_bul(db, aralik, adet=min(adet, 50), gecmis_gun=gun,
                                             yontem=varsayilan_yontem)
            except Exception as e:
                hata = str(e)
        return sayfa(request, "bos_ip.html", aralik=aralik, adet=adet, gun=gun, oneriler=oneriler,
                     hata=hata, rezervasyonlar=db.rezervasyonlar())

    @app.post("/rezerve")
    def rezerve(ip: str = Form(...), kime: str = Form(...), aciklama: str = Form(""), geri: str = Form("/bos-ip")):
        db.rezerve_et(ip, kime, aciklama)
        return RedirectResponse(geri if geri.startswith("/") else "/", status_code=303)

    @app.post("/rezerve/{ip}/kaldir")
    def rezerve_kaldir(ip: str):
        db.rezervasyon_kaldir(ip)
        return RedirectResponse("/bos-ip", status_code=303)

    # ------------------------------------------------------------ IP / cihaz
    @app.get("/ip/{ip}", response_class=HTMLResponse)
    def ip_sayfasi(request: Request, ip: str):
        return sayfa(request, "ip.html", bilgi=servis.ip_bilgisi(db, ip))

    @app.get("/ara")
    def ara(q: str = ""):
        q = q.strip()
        try:
            araligi_coz(q)
            if "-" not in q and "/" not in q:
                return RedirectResponse(f"/ip/{q}", status_code=303)
        except ValueError:
            pass
        return RedirectResponse(f"/cihazlar?q={q}", status_code=303)

    @app.get("/cihazlar", response_class=HTMLResponse)
    def cihazlar(request: Request, q: str = ""):
        return sayfa(request, "cihazlar.html", cihazlar=db.cihazlar(q), q=q)

    @app.post("/cihaz/{mac}")
    def cihaz_guncelle(mac: str, cihaz_adi: str = Form(""), sorumlu: str = Form(""), notlar: str = Form("")):
        db.cihaz_guncelle(mac, cihaz_adi or None, sorumlu or None, notlar or None)
        return RedirectResponse("/cihazlar", status_code=303)

    @app.get("/cihazlar/excel")
    def cihazlar_excel():
        return Response(rapor.envanter_excel(db.cihazlar()),
                        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": f'attachment; filename="{rapor.dosya_adi("envanter")}"'})

    # ------------------------------------------------------------ olaylar
    @app.get("/olaylar", response_class=HTMLResponse)
    def olaylar(request: Request, hepsi: bool = False):
        return sayfa(request, "olaylar.html", olaylar=db.olaylar(sadece_acik=not hepsi), hepsi=hepsi)

    @app.post("/olay/{olay_id}/coz")
    def olay_coz(olay_id: int, notu: str = Form(""), izinli: bool = Form(False), ip: str = Form(""),
                 macler: str = Form(""), kim: str = Depends(yetki)):
        if izinli and ip:
            for mac in filter(None, macler.split(",")):
                db.izinli_ekle(ip, mac.strip(), notu or "Olaydan izinli işaretlendi")
        db.olay_coz(olay_id, kim, notu)
        return RedirectResponse("/olaylar", status_code=303)

    # ------------------------------------------------------------ içe aktar
    @app.get("/ice-aktar", response_class=HTMLResponse)
    def ice_aktar_formu(request: Request):
        return sayfa(request, "ice_aktar.html", sonuc=None)

    @app.post("/ice-aktar", response_class=HTMLResponse)
    async def ice_aktar_isle(request: Request, tur: str = Form(...), metin: str = Form(""),
                             dosya: UploadFile | None = None, etiket: str = Form("")):
        icerik = metin
        if dosya and dosya.filename:
            icerik = (await dosya.read()).decode("utf-8-sig", errors="replace")
        if tur == "dhcp":
            gozlemler, isimler = ice_aktar.dhcp_csv_coz(icerik)
        else:
            gozlemler, isimler = ice_aktar.arp_tablosu_coz(icerik), {}
        if not gozlemler:
            return sayfa(request, "ice_aktar.html", sonuc={"hata": "Metinde IP-MAC eşleşmesi bulunamadı."})
        ipler = sorted({g.ip for g in gozlemler})
        r = servis.gozlemleri_isle(db, etiket or f"içe aktarma ({tur})", ipler, gozlemler, isimler, f"ice-aktar:{tur}")
        return RedirectResponse(f"/tarama/{r.tarama_id}", status_code=303)

    # ------------------------------------------------------------ ağlar / VLAN'lar
    @app.get("/aglar", response_class=HTMLResponse)
    def aglar(request: Request, mesaj: str = ""):
        return sayfa(request, "aglar.html", yerel=_yerel(), kayitli=db.aglar(), mesaj=mesaj)

    @app.post("/aglar/ekle")
    def ag_ekle(cidr: str = Form(...), ad: str = Form(""), vlan: str = Form(""), gateway: str = Form("")):
        import ipaddress
        try:
            ag = ipaddress.IPv4Network(cidr.strip(), strict=False)
        except ValueError:
            raise HTTPException(400, "Geçersiz ağ (ör. 10.20.0.0/24)")
        db.ag_ekle(str(ag), ad or None, int(vlan) if vlan.strip().isdigit() else None, gateway or None, "elle")
        return RedirectResponse("/aglar", status_code=303)

    @app.post("/aglar/ice-aktar")
    async def ag_ice_aktar(metin: str = Form(""), dosya: UploadFile | None = None):
        icerik = metin
        if dosya and dosya.filename:
            icerik = (await dosya.read()).decode("utf-8-sig", errors="replace")
        bulunan = ice_aktar.ag_listesi_coz(icerik)
        for a in bulunan:
            db.ag_ekle(a["cidr"], a["ad"], a["vlan"], a["gateway"], a["kaynak"])
        return RedirectResponse(f"/aglar?mesaj={len(bulunan)} ağ eklendi/güncellendi", status_code=303)

    @app.post("/aglar/sil")
    def ag_sil(cidr: str = Form(...)):
        db.ag_sil(cidr)
        return RedirectResponse("/aglar", status_code=303)

    @app.get("/api/aglar")
    def api_aglar():
        return {"yerel": [a.sozluk() for a in _yerel()], "kayitli": db.aglar()}

    # ------------------------------------------------------------ JSON API
    @app.get("/api/ozet")
    def api_ozet():
        son = db.son_tarama()
        return {"son_tarama": son and {k: son[k] for k in ("id", "aralik", "bitis", "ozet")},
                "acik_olay": len(db.olaylar(sadece_acik=True, limit=10000))}

    @app.get("/api/olaylar")
    def api_olaylar(acik: bool = True):
        return db.olaylar(sadece_acik=acik)

    @app.get("/api/ip/{ip}")
    def api_ip(ip: str):
        return servis.ip_bilgisi(db, ip)

    @app.post("/kapat", response_class=HTMLResponse)
    def kapat(request: Request):
        kapat_fn = getattr(request.app.state, "kapat", None)
        if not kapat_fn:
            raise HTTPException(404, "Sunucu modunda kapatılamaz")
        threading.Timer(0.5, kapat_fn).start()
        return HTMLResponse("<body style='font-family:sans-serif;background:#0f1420;color:#e8edf7;padding:40px'>"
                            "<h2>IP Çakışma Önleyici kapatıldı.</h2>Bu sekmeyi kapatabilirsiniz.</body>")

    @app.get("/saglik")
    def saglik():
        return JSONResponse({"durum": "ok", "surum": __version__})

    return app

import pytest
from fastapi.testclient import TestClient

from ipco import servis
from ipco.db import Veritabani
from ipco.web.app import uygulama_olustur


@pytest.fixture
def db(tmp_path):
    return Veritabani(tmp_path / "t.db")


def test_demo_tarama_kaydedilir(db):
    r = servis.tara(db, "192.168.1.0/24", "demo")
    assert r.ozet["CAKISMA"] == 1 and r.ozet["SUPHELI"] == 1
    assert db.son_tarama()["id"] == r.tarama_id
    assert len(db.olaylar(sadece_acik=True)) == 2
    # Aynı çakışma tekrar taranınca yeni olay açılmaz
    servis.tara(db, "192.168.1.0/24", "demo")
    assert len(db.olaylar(sadece_acik=True)) == 2


def test_bos_ip_kullanilan_ve_rezerve_atlanir(db):
    servis.tara(db, "192.168.1.1-12", "demo")  # .1 .10 .11 kullanımda
    db.rezerve_et("192.168.1.2", "yazıcı")
    oneriler = servis.bos_ip_bul(db, "192.168.1.1-12", adet=20, canli_dogrula=False, yontem="demo")
    ipler = [o.ip for o in oneriler]
    assert "192.168.1.1" not in ipler and "192.168.1.10" not in ipler and "192.168.1.2" not in ipler
    assert "192.168.1.3" in ipler


def test_izinli_esleme_cakisma_saymaz(db):
    db.izinli_ekle("192.168.1.45", "18:66:DA:45:00:01")
    db.izinli_ekle("192.168.1.45", "F8:BC:12:45:00:02")
    r = servis.tara(db, "192.168.1.0/24", "demo")
    assert r.ozet["CAKISMA"] == 0 and r.ozet["DISLANMIS"] == 1


def test_web_sayfalari(db, monkeypatch):
    monkeypatch.delenv("IPCO_PAROLA", raising=False)
    c = TestClient(uygulama_olustur(db, "demo"))
    servis.tara(db, "192.168.1.0/24", "demo")
    for yol in ["/", "/tarama/1", "/bos-ip?aralik=192.168.1.0/24", "/ip/192.168.1.45", "/cihazlar",
                "/olaylar", "/ice-aktar", "/tarama/1/excel", "/cihazlar/excel", "/api/ozet"]:
        assert c.get(yol).status_code == 200, yol
    assert c.post("/tara", data={"aralik": "bozuk"}).status_code == 400


def test_web_parola(db, monkeypatch):
    monkeypatch.setenv("IPCO_PAROLA", "gizli")
    c = TestClient(uygulama_olustur(db, "demo"))
    assert c.get("/").status_code == 401
    assert c.get("/", auth=("admin", "gizli")).status_code == 200


def test_aglar_sayfasi_ve_vlan_ice_aktarma(db, monkeypatch):
    monkeypatch.delenv("IPCO_PAROLA", raising=False)
    c = TestClient(uygulama_olustur(db, "demo"))
    assert c.get("/aglar").status_code == 200
    cfg = "interface Vlan20\n description Muhasebe\n ip address 10.20.0.1 255.255.255.0\n"
    assert c.post("/aglar/ice-aktar", data={"metin": cfg}).status_code == 200  # yönlendirme sonrası
    assert db.aglar()[0]["cidr"] == "10.20.0.0/24" and db.aglar()[0]["vlan"] == 20
    assert "10.20.0.0/24" in c.get("/").text
    assert c.post("/aglar/ekle", data={"cidr": "bozuk"}).status_code == 400
    assert c.get("/api/aglar").status_code == 200

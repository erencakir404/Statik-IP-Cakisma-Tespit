from datetime import datetime

from ipco.core.analiz import analiz_et, durum_belirle, olaylari_cikar, ozet
from ipco.core.modeller import Durum, Gozlem, OlayTuru

Z = datetime(2026, 1, 1)
A, B = "18:66:DA:00:00:01", "F8:BC:12:00:00:02"
R = "D2:01:F7:1A:10:E9"  # rastgele MAC


def g(ip, mac):
    return Gozlem(ip, mac, Z)


def test_durumlar():
    assert durum_belirle([])[0] is Durum.BOS
    assert durum_belirle([A])[0] is Durum.AKTIF
    assert durum_belirle([A, A.lower()])[0] is Durum.AKTIF  # biçim farkı çakışma değildir
    assert durum_belirle([A, B])[0] is Durum.CAKISMA
    assert durum_belirle([A, R])[0] is Durum.SUPHELI
    assert durum_belirle([A, B, R])[0] is Durum.CAKISMA
    assert durum_belirle([A, B], izinli_macler={A, B})[0] is Durum.DISLANMIS


def test_analiz_tum_ipleri_sirali_doner():
    ipler = ["10.0.0.10", "10.0.0.2", "10.0.0.1"]
    s = analiz_et(ipler, [g("10.0.0.2", A), g("10.0.0.2", B), g("10.0.0.10", A), g("10.0.0.99", B)])
    assert [x.ip for x in s] == ["10.0.0.1", "10.0.0.2", "10.0.0.10"]  # sayısal sıralama, aralık dışı yok
    assert [x.durum for x in s] == [Durum.BOS, Durum.CAKISMA, Durum.AKTIF]
    o = ozet(s)
    assert o["TOPLAM"] == 3 and o["CAKISMA"] == 1


def test_arp_probe_yok_sayilir():
    s = analiz_et(["0.0.0.0"], [g("0.0.0.0", A)])
    assert s[0].durum is Durum.BOS


def test_olaylar():
    s = analiz_et(["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                  [g("10.0.0.1", A), g("10.0.0.1", B), g("10.0.0.2", B), g("10.0.0.3", "00:11:22:33:44:55")])
    olaylar = olaylari_cikar(s, onceki_ip_mac={"10.0.0.2": A}, bilinen_macler={A, B})
    turler = {(o.tur, o.ip) for o in olaylar}
    assert (OlayTuru.CAKISMA, "10.0.0.1") in turler
    assert (OlayTuru.MAC_DEGISTI, "10.0.0.2") in turler
    assert (OlayTuru.YENI_CIHAZ, "10.0.0.3") in turler


def test_ilk_taramada_yeni_cihaz_gurultusu_yok():
    s = analiz_et(["10.0.0.1"], [g("10.0.0.1", A)])
    assert olaylari_cikar(s, {}, set()) == []


def test_ping_cevabi_mac_olmadan_aktif():
    from ipco.core.modeller import BILINMEYEN_MAC
    s = analiz_et(["10.0.0.1"], [g("10.0.0.1", BILINMEYEN_MAC)])
    assert s[0].durum is Durum.AKTIF and s[0].macler == []

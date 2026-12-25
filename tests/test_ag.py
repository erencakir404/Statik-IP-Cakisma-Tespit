import pytest

from ipco.core.ag import araligi_coz, mac_normalize, rastgele_mac_mi


def test_cidr_ag_ve_yayin_haric():
    ipler = araligi_coz("192.168.1.0/24")
    assert len(ipler) == 254
    assert ipler[0] == "192.168.1.1" and ipler[-1] == "192.168.1.254"


def test_baslangic_bitis_ve_kisa_bitis():
    assert araligi_coz("10.0.0.5-10.0.0.7") == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]
    assert araligi_coz("10.0.0.5-7") == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]
    assert araligi_coz("10.0.0.7-10.0.0.5") == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]


def test_tek_ip_ve_hatalar():
    assert araligi_coz("8.8.8.8") == ["8.8.8.8"]
    with pytest.raises(ValueError):
        araligi_coz("10.0.0.0/8")  # çok büyük
    with pytest.raises(ValueError):
        araligi_coz("abc")


@pytest.mark.parametrize("girdi", ["aa:bb:cc:dd:ee:ff", "AA-BB-CC-DD-EE-FF", "aabb.ccdd.eeff", "AABBCCDDEEFF"])
def test_mac_normalize(girdi):
    assert mac_normalize(girdi) == "AA:BB:CC:DD:EE:FF"


def test_rastgele_mac():
    assert rastgele_mac_mi("D2:01:F7:1A:10:E9")      # staj taramasındaki telefon
    assert not rastgele_mac_mi("54:DD:4F:01:64:38")
    assert not rastgele_mac_mi("bozuk")

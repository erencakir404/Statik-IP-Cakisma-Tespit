from ipco.core.ag_kesif import aglari_olustur
from ipco.tarayicilar.ice_aktar import ag_listesi_coz

KARTLAR = [
    {"arayuz": "Ethernet", "ip": "10.20.0.57", "mask": "255.255.255.0", "mac": "B4-B6-86-11-22-33", "acik": True},
    {"arayuz": "VirtualBox Host-Only Network", "ip": "192.168.56.1", "mask": "255.255.255.0", "mac": "0A-00-27-00-00-05"},
    {"arayuz": "Wi-Fi", "ip": "172.16.5.20", "mask": "255.255.0.0", "mac": "AA-BB-CC-00-00-01"},
    {"arayuz": "Loopback Pseudo-Interface 1", "ip": "127.0.0.1", "mask": "255.0.0.0"},
    {"arayuz": "Ethernet 2", "ip": "169.254.10.3", "mask": "255.255.0.0"},
    {"arayuz": "Kapalı", "ip": "10.99.0.1", "mask": "255.255.255.0", "acik": False},
]


def test_ana_ag_ve_mask_hesabi():
    aglar = aglari_olustur(KARTLAR, gateway="10.20.0.1", gw_kaynak_ip="10.20.0.57")
    assert [a.arayuz for a in aglar] == ["Ethernet", "Wi-Fi", "VirtualBox Host-Only Network"]
    ana = aglar[0]
    assert ana.ana and not ana.sanal
    assert ana.ag == "10.20.0.0/24" and ana.aralik == "10.20.0.1-10.20.0.254" and ana.adres_sayisi == 254
    assert ana.gateway == "10.20.0.1"


def test_sanal_kart_ve_genis_ag_uyarisi():
    aglar = {a.arayuz: a for a in aglari_olustur(KARTLAR, "10.20.0.1", "10.20.0.57")}
    assert aglar["VirtualBox Host-Only Network"].sanal
    wifi = aglar["Wi-Fi"]
    assert wifi.ag == "172.16.0.0/16" and wifi.onerilen_tarama == "172.16.5.0/24" and wifi.uyari


CISCO = """interface Vlan10
 description BT
 ip address 10.10.0.1 255.255.255.0
!
interface Vlan20
 description Muhasebe
 ip address 10.20.0.1 255.255.254.0
!
interface GigabitEthernet1/0/1
 ip address 192.0.2.1 255.255.255.252
"""
ARUBA = """vlan 30
   name "Sunucular"
   ip address 10.30.0.1 255.255.255.0
   exit
"""
HUAWEI = "interface Vlanif40\n description Wi-Fi\n ip address 10.40.0.1 22\n"
DHCP = '#TYPE x\n"ScopeId","SubnetMask","Name","StartRange","EndRange"\n"10.50.0.0","255.255.255.0","Misafir","10.50.0.10","10.50.0.250"\n'


def test_cisco_config():
    a = {x["cidr"]: x for x in ag_listesi_coz(CISCO)}
    assert set(a) == {"10.10.0.0/24", "10.20.0.0/23"}  # fiziksel port VLAN değil
    assert a["10.20.0.0/23"] == {"cidr": "10.20.0.0/23", "ad": "Muhasebe", "vlan": 20,
                                 "gateway": "10.20.0.1", "kaynak": "switch-config"}


def test_aruba_huawei_dhcp_liste():
    assert ag_listesi_coz(ARUBA)[0]["ad"] == "Sunucular"
    assert ag_listesi_coz(HUAWEI)[0]["cidr"] == "10.40.0.0/22"
    d = ag_listesi_coz(DHCP)[0]
    assert d["cidr"] == "10.50.0.0/24" and d["ad"] == "Misafir"
    assert [x["cidr"] for x in ag_listesi_coz("10.60.0.0/24 Kamera\n10.70.0.0 255.255.255.0\n")] == \
        ["10.60.0.0/24", "10.70.0.0/24"]

from ipco.tarayicilar.ice_aktar import arp_tablosu_coz, dhcp_csv_coz

CISCO = """Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  10.20.0.1               -   0011.2233.4455  ARPA   Vlan20
Internet  10.20.0.15             12   a4bb.6d11.2201  ARPA   Vlan20
Internet  10.20.0.16              0   Incomplete      ARPA
"""
WINDOWS = """Interface: 192.168.1.50 --- 0x5
  Internet Address      Physical Address      Type
  192.168.1.1           20-87-ec-6b-65-c1     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
"""
LINUX = "192.168.1.1 dev eth0 lladdr 20:87:ec:6b:65:c1 REACHABLE\n192.168.1.9 dev eth0  FAILED\n"
DHCP = '﻿#TYPE Microsoft.Management.Infrastructure.CimInstance\n"IPAddress","ClientId","HostName"\n"10.30.0.50","54-dd-4f-01-64-38","TEL-AHMET"\n"10.30.0.51","","X"\n'


def test_cisco():
    g = arp_tablosu_coz(CISCO)
    assert [(x.ip, x.mac) for x in g] == [("10.20.0.1", "00:11:22:33:44:55"), ("10.20.0.15", "A4:BB:6D:11:22:01")]


def test_windows_yayin_atlanir():
    g = arp_tablosu_coz(WINDOWS)
    assert [(x.ip, x.mac) for x in g] == [("192.168.1.1", "20:87:EC:6B:65:C1")]


def test_linux_ip_neigh():
    assert len(arp_tablosu_coz(LINUX)) == 1


def test_dhcp_csv():
    g, isimler = dhcp_csv_coz(DHCP)
    assert [(x.ip, x.mac, x.kaynak) for x in g] == [("10.30.0.50", "54:DD:4F:01:64:38", "dhcp")]
    assert isimler == {"10.30.0.50": "TEL-AHMET"}


def test_ping_tarayici(monkeypatch):
    from ipco.core.modeller import BILINMEYEN_MAC, Gozlem
    from ipco.tarayicilar import ping
    from datetime import datetime
    monkeypatch.setattr(ping, "ping", lambda ip, **_: ip in {"10.0.0.1", "10.0.0.2"})
    monkeypatch.setattr(ping, "os_arp_tablosu",
                        lambda: [Gozlem("10.0.0.1", "20:87:EC:6B:65:C1", datetime.now(), "os-arp"),
                                 Gozlem("172.16.0.1", "20:87:EC:6B:65:C2", datetime.now(), "os-arp")])
    g = ping.tara(["10.0.0.1", "10.0.0.2", "10.0.0.3"])
    assert {(x.ip, x.mac) for x in g} == {("10.0.0.1", "20:87:EC:6B:65:C1"), ("10.0.0.2", BILINMEYEN_MAC)}

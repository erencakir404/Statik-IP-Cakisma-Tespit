"""
IP Ağ Tarayıcı — ARALIK TABANLI, RENK KODLU SÜRÜM (v5)
=================================================================
YENİ ÇALIŞMA MANTIĞI (Eren'in isteğiyle):
  - Gateway/Subnet OTOMATİK hesaplama KALDIRILDI.
  - Kullanıcı, BAŞLANGIÇ IP + BİTİŞ IP + Subnet Mask'i
    DOĞRUDAN kendisi girer.
  - Aralıktaki TÜM IP'ler LİSTELENİR:
        🟢 YEŞİL = Aktif çalışan cihaz
        🔵 MAVİ  = Boş IP (kullanılabilir)
        🔴 KIRMIZI = Aynı IP'de BİRDEN FAZLA cihaz
                     tespit edildi (olası çakışma)
  - Hostname/MAC bilgisi, SADECE aktif ve çakışan
    cihazlar için gösterilir (boş IP'ler için gerek yok,
    bu da taramayı HIZLANDIRIR).
  - Npcap GEREKMEZ — sadece Windows'un kendi ping/arp
    komutları kullanılır.

Gereksinim: pip install pyinstaller  (openpyxl SADECE
            "Excel'e Aktar" özelliği için opsiyonel)
"""

import ipaddress
import socket
import re
import subprocess
import threading
import uuid
import queue
import time
import json
import urllib.request
import ctypes

# --- İSTEĞE BAĞLI, OTOMATİK TESPİT EDİLEN GELİŞMİŞ MOD ---
# Eğer Npcap + Scapy KURULUYSA, GERÇEK, HAM ARP isteği göndererek,
# AYNI IP'ye gelen TÜM cevapları (Windows'un tek-girişli önbelleğinden
# BAĞIMSIZ olarak) yakalayabiliriz — bu, ÇAKIŞMA tespitini KESİN hale
# getirir. KURULU DEĞİLSE, program YİNE DE çalışmaya devam eder, sadece
# "en iyi çaba" (best-effort) yöntemine geri döner.
try:
    from scapy.all import ARP, Ether, srp, conf
    _SCAPY_MEVCUT = True
except Exception:
    _SCAPY_MEVCUT = False
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

try:
    import winsound
    SES_AKTIF = True
except ImportError:
    SES_AKTIF = False

import wave
import struct
import io
import math

# ---------------- RENK PALETİ ----------------
# --- KALİ LİNUX BAĞLANTI AYARLARI ---
# Artık arayüzde GÖSTERİLMİYOR — program, DOĞRUDAN, HER ZAMAN bu
# ayarlarla Kali'ye bağlanıp taramayı yapıyor. Kali'nin IP'si
# DEĞİŞİRSE, SADECE burayı güncellemen yeterli.
KALI_IP = "192.168.1.130"
KALI_KULLANICI = "kali"
KALI_SURE_SN = 25

RENK_ARKAPLAN = "#0c1018"
RENK_PANEL = "#1c2434"
RENK_VURGU = "#4d94ff"
RENK_YESIL = "#2fe583"    # Aktif cihaz
RENK_MAVI = "#4ecdf7"      # Boş IP
RENK_KIRMIZI = "#ff3b4e"    # Çakışma — DAHA CANLI, DİKKAT ÇEKİCİ
RENK_METIN = "#ffffff"
RENK_METIN_SOLUK = "#b8c2d8"
FONT_BASLIK = ("Segoe UI", 19, "bold")
FONT_NORMAL = ("Segoe UI", 11)
FONT_BUTON = ("Segoe UI", 11, "bold")

RADAR_ZEMIN = "#0a2e26"
RADAR_HALKA = "#4a8a76"
RADAR_NOKTA = "#5fb098"
RADAR_IBRE = "#baffe8"
RADAR_MERKEZ = "#ffffff"

_GIZLI_PENCERE = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0


# ================================================================
# BÖLÜM: SES EFEKTLERİ
# ================================================================

def _ton_uret(frekans, sure_ms, genlik=0.18, sonme_hizi=9.0):
    ornek_hizi = 44100
    n = int(ornek_hizi * sure_ms / 1000)
    ornekler = []
    for i in range(n):
        t = i / ornek_hizi
        zarf = math.exp(-sonme_hizi * t * 1000 / sure_ms)
        deger = genlik * zarf * math.sin(2 * math.pi * frekans * t)
        ornekler.append(int(deger * 32767))
    return ornekler


def _wav_baytlarina_cevir(ornekler):
    tampon = io.BytesIO()
    with wave.open(tampon, "w") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(44100)
        w.writeframes(b"".join(struct.pack("<h", s) for s in ornekler))
    return tampon.getvalue()


def _ses_cal(frekans, sure_ms, genlik):
    if SES_AKTIF:
        def calar():
            winsound.PlaySound(_wav_baytlarina_cevir(_ton_uret(frekans, sure_ms, genlik)),
                                winsound.SND_MEMORY)
        threading.Thread(target=calar, daemon=True).start()


def ses_tik():
    _ses_cal(220, 45, 0.16)


def ses_basari():
    if SES_AKTIF:
        def calar():
            winsound.PlaySound(_wav_baytlarina_cevir(_ton_uret(260, 90, 0.17)),
                                winsound.SND_MEMORY)
            import time
            time.sleep(0.08)
            winsound.PlaySound(_wav_baytlarina_cevir(_ton_uret(340, 120, 0.17)),
                                winsound.SND_MEMORY)
        threading.Thread(target=calar, daemon=True).start()


def ses_hata():
    if SES_AKTIF:
        def calar():
            winsound.PlaySound(_wav_baytlarina_cevir(_ton_uret(200, 100, 0.19)),
                                winsound.SND_MEMORY)
        threading.Thread(target=calar, daemon=True).start()


# ================================================================
# BÖLÜM: AĞ TARAMA MOTORU — NPCAP GEREKTİRMEZ
# ================================================================

def ip_araligi_uret(baslangic_ip, bitis_ip):
    """Başlangıç-bitiş arasındaki TÜM IP'leri, sıralı bir liste olarak üretir."""
    baslangic = int(ipaddress.IPv4Address(baslangic_ip))
    bitis = int(ipaddress.IPv4Address(bitis_ip))
    if bitis < baslangic:
        baslangic, bitis = bitis, baslangic
    return [str(ipaddress.IPv4Address(sayi)) for sayi in range(baslangic, bitis + 1)]


def _tek_ip_ping(ip):
    """Bir IP'ye tek ping atar. CEVAP GELİP GELMEDİĞİNİ (True/False) döner —
    hem ARP tablosunu 'canlandırmak' hem de PING BAŞARISINI KENDİ BAŞINA
    bir kanıt olarak kullanmak için (bazı cihazlar ARP tablosuna hemen
    yansımayabilir, ama PING'e cevap verir)."""
    try:
        sonuc = subprocess.run(
            ["ping", "-n", "1", "-w", "250", ip],
            capture_output=True, text=True, errors="ignore",
            creationflags=_GIZLI_PENCERE,
        )
        return "TTL=" in sonuc.stdout or "ttl=" in sonuc.stdout.lower()
    except Exception:
        return False


def _ipleri_uyandir(ip_listesi, max_paralel=150, ilerleme_geri_cagirma=None):
    """Tüm IP'lere AYNI ANDA (yüksek paralellik) ping atar — HIZ için.
    ilerleme_geri_cagirma verilirse, HER ping tamamlandığında ÇAĞRILIR
    (ilerleme çubuğunu güncellemek için).
    Döner: cevap veren (ping başarılı olan) IP'lerin kümesi."""
    def _ping_ve_bildir(ip):
        sonuc = _tek_ip_ping(ip)
        if ilerleme_geri_cagirma:
            ilerleme_geri_cagirma()
        return sonuc

    with ThreadPoolExecutor(max_workers=max_paralel) as havuz:
        sonuclar = list(havuz.map(_ping_ve_bildir, ip_listesi))
    return {ip for ip, basarili in zip(ip_listesi, sonuclar) if basarili}


def _kendi_ip_ve_mac_bilgisi():
    """
    Bu bilgisayarın KENDİ yerel IP'sini ve MAC adresini bulur.
    ÖNEMLİ: Bir bilgisayar, KENDİ IP'sini bulmak için ARP KULLANMAZ
    (ARP, sadece BAŞKA cihazları bulmak içindir) — bu YÜZDEN, kendi
    IP'niz, normal ARP taramasında HİÇ GÖRÜNMEZ ve YANLIŞLIKLA "BOŞ"
    sanılabilir. Bu fonksiyon, bu özel durumu AYRICA ele almamızı sağlar.
    """
    try:
        # Gerçekte veri GÖNDERMEDEN, sadece "hangi arayüzden çıkardım"
        # bilgisini almak için küçük bir numara:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        kendi_ip = s.getsockname()[0]
        s.close()
    except Exception:
        kendi_ip = None

    try:
        mac_sayi = uuid.getnode()
        kendi_mac = "-".join(f"{(mac_sayi >> i) & 0xff:02X}" for i in range(40, -8, -8))
    except Exception:
        kendi_mac = "-"

    return kendi_ip, kendi_mac


def _arp_tablosunu_oku(hedef_kume):
    """'arp -a' çıktısını okuyup, SADECE bizim aralığımızdaki IP'ler için {ip: mac} döner."""
    sonuc = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                            errors="ignore", creationflags=_GIZLI_PENCERE)
    eslesmeler = {}
    for satir in sonuc.stdout.splitlines():
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5})", satir)
        if m and m.group(1) in hedef_kume:
            eslesmeler[m.group(1)] = m.group(2).upper()
    return eslesmeler


def ssdp_taramasi(sure=2.0):
    """
    KÖKTEN ÇÖZÜM — TÜM CİHAZ TÜRLERİ İÇİN EK BİR KAYNAK:
    SSDP/UPnP, akıllı TV'ler, yazıcılar, router'lar, ve ÇOĞU MODERN
    Android telefon/tablet (Miracast/Chromecast/DLNA özellikleri
    AÇIKKEN) tarafından DESTEKLENEN, YAYGIN bir "ben buradayım"
    protokolüdür. Npcap GEREKTİRMEZ — normal bir UDP soketiyle,
    TÜM AĞA TEK BİR SORU sorup, CEVAP VERen cihazların isimlerini,
    TEK SEFERDE toplar (IP başına ayrı ayrı SORMAK yerine, bu YÜZDEN
    ÇOK HIZLIDIR).

    Döner: {ip: cihaz_ismi} sözlüğü.
    """
    eslesmeler = {}
    try:
        istek = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 2\r\n"
            "ST: ssdp:all\r\n\r\n"
        ).encode()

        sok = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sok.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sok.settimeout(sure)
        sok.sendto(istek, ("239.255.255.250", 1900))

        baslangic = time.time()
        while time.time() - baslangic < sure:
            try:
                veri, adres = sok.recvfrom(2048)
                ip = adres[0]
                if ip in eslesmeler:
                    continue
                metin = veri.decode(errors="ignore")
                loc_eslesme = re.search(r"LOCATION:\s*(http://[^\r\n]+)", metin, re.IGNORECASE)
                if loc_eslesme:
                    isim = _ssdp_aciklamadan_isim_al(loc_eslesme.group(1))
                    if isim:
                        eslesmeler[ip] = isim
            except socket.timeout:
                break
            except Exception:
                continue
        sok.close()
    except Exception:
        pass
    return eslesmeler


def _ssdp_aciklamadan_isim_al(url):
    """SSDP cihazının 'açıklama URL'sinden, kullanıcı dostu ismini (friendlyName) çeker."""
    try:
        with urllib.request.urlopen(url, timeout=1.5) as yanit:
            icerik = yanit.read(4096).decode(errors="ignore")
        eslesme = re.search(r"<friendlyName>(.*?)</friendlyName>", icerik, re.IGNORECASE)
        if eslesme:
            return eslesme.group(1).strip()
    except Exception:
        pass
    return None


def dhcp_uzerinden_hostname_al(dhcp_sunucu=None):
    """
    GELİŞMİŞ MOD: Eğer ağdaki DHCP sunucusu bir Windows Server ise
    (ve bu bilgisayardan YÖNETİCİ erişimin varsa), TÜM cihazların
    (telefon, tablet DAHİL — çünkü her cihaz IP alırken kendi ismini
    DHCP'ye bildirir) isimlerini, DOĞRUDAN DHCP kayıtlarından,
    NEREDEYSE %100 GÜVENİLİR şekilde çeker.

    dhcp_sunucu: DHCP sunucusunun IP'si/adı. Boş bırakılırsa, BU
                 bilgisayarın kendisi DHCP sunucusu sayılır.

    BAŞARISIZ OLURSA (DHCP rolü yok, yetki yok, ev ağı vb.),
    SESSİZCE boş bir sözlük döner — programın GERİ KALANI, DİĞER
    yöntemlerle (nbtstat, mDNS) çalışmaya DEVAM EDER.
    """
    try:
        bilgisayar_param = f" -ComputerName {dhcp_sunucu}" if dhcp_sunucu else ""
        ps_komutlari = (
            "Import-Module DhcpServer -ErrorAction Stop; "
            f"Get-DhcpServerv4Scope{bilgisayar_param} | "
            f"ForEach-Object {{ Get-DhcpServerv4Lease -ScopeId $_.ScopeId{bilgisayar_param} }} | "
            "Select-Object IPAddress, HostName | ConvertTo-Csv -NoTypeInformation"
        )
        sonuc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_komutlari],
            capture_output=True, text=True, errors="ignore",
            creationflags=_GIZLI_PENCERE, timeout=15,
        )

        eslesmeler = {}
        satirlar = sonuc.stdout.strip().splitlines()
        for satir in satirlar[1:]:  # ilk satır CSV başlığı, atla
            parcalar = [p.strip('"') for p in satir.split(",")]
            if len(parcalar) >= 2 and parcalar[0]:
                eslesmeler[parcalar[0]] = parcalar[1] if parcalar[1] else "-"
        return eslesmeler
    except Exception:
        return {}  # DHCP rolü yok / yetki yok / ev ağı — sessizce vazgeç


def _mdns_ile_isim_sorgula(ip):
    """
    mDNS (multicast DNS) sorgusu gönderir. Bu, Apple cihazları
    (iPhone/iPad) ve birçok MODERN Android/IoT cihazının, ağda
    "ben buradayım, ismim şu" diye YAYINLADIĞI protokoldür.
    Npcap GEREKTİRMEZ — sadece normal bir UDP soketi kullanır.
    """
    try:
        # IP'yi, mDNS'in beklediği "ters" formata çevir (PTR sorgusu)
        parcalar = ip.split(".")
        ters_isim = f"{parcalar[3]}.{parcalar[2]}.{parcalar[1]}.{parcalar[0]}.in-addr.arpa"

        # Basit bir DNS PTR sorgu paketi elle inşa ediyoruz (ek kütüphane gerekmez)
        paket = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        for parca in ters_isim.split("."):
            paket += bytes([len(parca)]) + parca.encode()
        paket += b"\x00\x00\x0c\x00\x01"  # Sorgu tipi: PTR

        sok = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sok.settimeout(0.4)
        sok.sendto(paket, ("224.0.0.251", 5353))  # mDNS standart multicast adresi

        veri, _ = sok.recvfrom(512)
        sok.close()

        # --- DÜZELTME: Önceki sürümde, cevap paketindeki HER metin
        #     parçası "isim" sanılıyordu — bu, kendi SORGUMUZUN metnini
        #     ("...in-addr.arpa") bile YANLIŞLIKLA yakalıyordu.
        #     ŞİMDİ: SADECE ".local" içeren, GERÇEK mDNS isimlerini kabul
        #     ediyoruz; "arpa"/"in-addr" geçen HİÇBİR parçayı KULLANMIYORUZ. ---
        eslesme = re.findall(rb"[\x20-\x7e]{4,}", veri)
        for parca in eslesme:
            metin = parca.decode(errors="ignore")
            metin_kucuk = metin.lower()
            if "arpa" in metin_kucuk or "in-addr" in metin_kucuk:
                continue  # Bu, bizim GÖNDERDİĞİMİZ sorgunun yankısı, ATLA
            if ".local" in metin_kucuk:
                return metin.replace(".local", "").strip()
    except Exception:
        pass
    return None


# MAC adresinin ilk 3 baytı (OUI), cihazın ÜRETİCİSİNİ belirtir.
# Bu, TAM İSİM DEĞİL ama "bu bir Samsung telefonu/Apple cihazı" gibi
# DEĞERLİ bir İPUCU verir — ÖZELLİKLE Android telefonlar gibi, hiçbir
# isim protokolüne (nbtstat/mDNS) CEVAP VERMEYEN cihazlar için.
# NOT: Bu liste, EN YAYGIN üreticileri kapsar; TAM/EKSİKSİZ DEĞİLDİR.
_MAC_URETICI_TABLOSU = {
    "3C-95-09": "Philips", "F8-A2-D6": "Apple", "AC-DE-48": "Apple",
    "A4-C3-61": "Apple", "F0-98-9D": "Apple", "3C-06-30": "Apple",
    "38-D5-7A": "Apple", "8C-85-90": "Apple", "D0-C5-F3": "Apple",
    "5C-95-AE": "Samsung", "8C-71-F8": "Samsung", "C4-73-1E": "Samsung",
    "E8-50-8B": "Samsung", "A0-21-95": "Samsung", "F8-3F-51": "Samsung",
    "D0-22-BE": "Samsung", "34-BE-00": "Samsung", "CC-07-AB": "Samsung",
    "28-6C-07": "Xiaomi", "64-CC-2E": "Xiaomi", "78-11-DC": "Xiaomi",
    "8C-BE-BE": "Xiaomi", "F0-B4-29": "Xiaomi", "9C-99-A0": "Xiaomi",
    "18-19-D6": "Huawei", "00-E0-FC": "Huawei", "48-7B-6B": "Huawei",
    "F4-9F-F3": "Huawei", "D0-7A-B5": "OnePlus/OPPO/vivo (BBK)",
    "AC-C1-EE": "OPPO", "94-65-2D": "vivo", "50-8F-4C": "vivo",
    "3C-BD-D8": "Google (Pixel/Nest)", "F4-F5-D8": "Google",
    "B8-27-EB": "Raspberry Pi", "DC-A6-32": "Raspberry Pi",
    "00-1A-11": "Google/Motorola", "44-07-0B": "Lenovo/Motorola",
    "00-50-56": "VMware (Sanal Makine)", "08-00-27": "VirtualBox (Sanal Makine)",
    "00-1C-42": "Parallels (Sanal Makine)",
    "B0-BE-76": "Intel", "94-C6-91": "Intel", "00-1B-21": "Intel",
    "18-66-DA": "Dell", "F8-BC-12": "Dell", "D4-BE-D9": "Dell",
    "B4-B6-86": "HP", "3C-D9-2B": "HP", "A0-8C-FD": "HP",
    "00-1E-C2": "ASUSTek", "1C-87-2C": "ASUSTek",
    "50-C7-BF": "TP-Link", "C4-6E-1F": "TP-Link", "EC-08-6B": "TP-Link",
    "C0-25-06": "Netgear", "A0-40-A0": "Netgear",
    "CC-CE-1E": "D-Link", "00-1E-58": "D-Link",
    "24-A4-3C": "Ubiquiti", "78-8A-20": "Ubiquiti",
    "00-1B-63": "Amazon (Echo/Kindle)", "68-37-E9": "Amazon",
    "FC-A1-83": "Espressif (ESP32/IoT)", "24-6F-28": "Espressif (ESP32/IoT)",
    "38-2C-4A": "Sonos", "5C-AA-FD": "Sonos",
}


def mac_uretici_bul(mac):
    """MAC adresinin ilk 3 baytından (OUI), üretici markasını tahmin eder.
    Bulunamazsa None döner."""
    if not mac or mac == "-":
        return None
    parcalar = mac.upper().split("-")
    if len(parcalar) < 3:
        return None
    on_ek = "-".join(parcalar[:3])
    return _MAC_URETICI_TABLOSU.get(on_ek)


def hostname_bul(ip):
    """
    Bir IP'den, cihazın (varsa) ismini bulmaya çalışır.
    ÜÇ YÖNTEM sırayla denenir (her biri farklı cihaz türlerini kapsar):
      1) Ters DNS — bazı ağlarda yapılandırılmıştır.
      2) nbtstat — Windows bilgisayarlar için.
      3) mDNS — Apple/birçok Android/IoT cihazı için (telefon, tablet).
    Hiçbiri sonuç vermezse "-" döner (bu, cihazın türüne/ayarına
    bağlı bir sınırlamadır, yazılımsal olarak aşılamaz).
    """
    # --- YÖNTEM 1: Ters DNS ---
    eski = socket.getdefaulttimeout()
    socket.setdefaulttimeout(0.5)
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    finally:
        socket.setdefaulttimeout(eski)

    # --- YÖNTEM 2: nbtstat (Windows) ---
    try:
        sonuc = subprocess.run(
            ["nbtstat", "-A", ip],
            capture_output=True, text=True, errors="ignore",
            creationflags=_GIZLI_PENCERE, timeout=1.5,
        )
        for satir in sonuc.stdout.splitlines():
            if "<00>" in satir and "UNIQUE" in satir:
                isim = satir.strip().split()[0]
                if isim and isim.upper() != "WORKGROUP":
                    return isim
    except Exception:
        pass

    # --- YÖNTEM 3: mDNS (telefon/tablet/IoT) ---
    mdns_sonuc = _mdns_ile_isim_sorgula(ip)
    if mdns_sonuc:
        return mdns_sonuc

    return "-"


def _arp_onbellek_sil(ip):
    """Windows'un, BU BELİRLİ IP İÇİN, ARP önbelleğindeki KAYDINI SİLER —
    böylece bir SONRAKİ ping, ÖNBELLEKTEKİ ESKİ bilgiyi DEĞİL, AĞDAN
    GELEN TAZE bir cevabı almaya ZORLANIR. YÖNETİCİ yetkisi gerektirir."""
    try:
        subprocess.run(["arp", "-d", ip], capture_output=True, text=True,
                        errors="ignore", creationflags=_GIZLI_PENCERE)
    except Exception:
        pass


def _scapy_gercekten_calisiyor_mu():
    """
    ÇOK ÖNEMLİ AYRIM: Scapy'nin "import edilebilmesi" (kütüphane kurulu
    olması) ile "GERÇEKTEN ÇALIŞMASI" (Npcap sürücüsünün fiilen paket
    yakalayabilmesi) AYNI ŞEY DEĞİLDİR. Önceki sürüm, sadece import
    başarılı mı diye bakıp "KESİN mod" diyordu — bu YANILTICIYDI.

    Bu fonksiyon, varsayılan ağ geçidine (gateway) GERÇEK bir ARP isteği
    göndererek, Npcap'in GERÇEKTEN bir cevap yakalayıp yakalayamadığını
    test eder. Gateway, ağdaki NEREDEYSE HER ZAMAN ARP'a cevap veren bir
    cihazdır — bu yüzden güvenilir bir "sağlık testi" oluşturur.
    """
    if not _SCAPY_MEVCUT:
        return False
    try:
        _, gw_ip, _ = conf.route.route("0.0.0.0")
        if not gw_ip or gw_ip == "0.0.0.0":
            return False
        cevaplar = _gercek_arp_ile_tespit(gw_ip, sure=1.5)
        return len(cevaplar) > 0
    except Exception:
        return False


def _gercek_arp_ile_tespit(ip, sure=1.2):
    """
    KESİN YÖNTEM (SADECE Npcap/Scapy KURULUYSA ÇALIŞIR):
    Ham bir ARP broadcast isteği gönderip, Windows'un ARA KATMANI
    OLMADAN, AĞDAN gelen TÜM cevapları DOĞRUDAN yakalar.

    ÖNEMLİ DÜZELTME: Scapy, VARSAYILAN olarak, KENDİ SEÇTİĞİ bir ağ
    arayüzünü (conf.iface) kullanır — bu, BİRDEN FAZLA ağ kartı olan
    bilgisayarlarda (örn. VirtualBox/sanal makine kartları kuruluysa),
    YANLIŞ karttan istek gönderilmesine, ve HİÇ CEVAP ALINAMAMASINA
    sebep olabilir. Bu YÜZDEN, Windows'un KENDİ yönlendirme tablosunu
    SORGULAYIP, o IP için GERÇEKTEN kullanılan DOĞRU arayüzü, Scapy'ye
    AÇIKÇA BELİRTİYORUZ — tıpkı normal "ping" komutunun yaptığı gibi.
    """
    try:
        try:
            dogru_arayuz = conf.route.route(ip)[0]
        except Exception:
            dogru_arayuz = None

        istek = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
        if dogru_arayuz:
            cevaplar = srp(istek, timeout=sure, verbose=False, iface=dogru_arayuz)[0]
        else:
            cevaplar = srp(istek, timeout=sure, verbose=False)[0]
        return {alinan.hwsrc.upper().replace(":", "-") for _, alinan in cevaplar}
    except Exception:
        return set()


def _ip_derin_kontrol(ip, deneme_sayisi=6):
    """
    Bu IP için görülen TÜM farklı MAC adreslerinin kümesini döner.

    EĞER Npcap/Scapy KURULUYSA: Gerçek, KESİN ARP yöntemi kullanılır
    (birkaç kez tekrarlanarak, ağ gecikmesi kaynaklı kaçırma riskini
    de azaltır).

    KURULU DEĞİLSE: "En iyi çaba" yöntemi kullanılır — ARP önbelleği
    zorla silinip, tekrar tekrar sorgulanır. Bu yöntem, Windows'un
    TEK-GİRİŞLİ önbellek yapısı yüzünden, NADİREN de olsa, ikinci bir
    cihazı KAÇIRABİLİR — GARANTİLİ değildir.
    """
    if _SCAPY_MEVCUT:
        gorulen_macler = set()
        for _ in range(3):
            gorulen_macler |= _gercek_arp_ile_tespit(ip)
        if gorulen_macler:
            return gorulen_macler
        # --- YEDEK GÜVENCE: Scapy KURULU olsa bile, HERHANGİ bir sebeple
        #     (yanlış arayüz, geçici ağ sorunu vb.) HİÇ cevap alınamazsa,
        #     programın "hiçbir şey bulamadı" diye SESSİZ KALMASI yerine,
        #     "en iyi çaba" yöntemine OTOMATİK OLARAK GERİ DÜŞÜYORUZ. ---

    # --- Npcap YOKSA (ya da Scapy sonuç veremediyse): en iyi çaba (best-effort) yöntemi ---
    gorulen_macler = set()
    for _ in range(deneme_sayisi):
        _arp_onbellek_sil(ip)
        _tek_ip_ping(ip)
        try:
            sonuc = subprocess.run(["arp", "-a", ip], capture_output=True, text=True,
                                    errors="ignore", creationflags=_GIZLI_PENCERE)
            m = re.search(r"([0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5})", sonuc.stdout)
            if m:
                gorulen_macler.add(m.group(0).upper())
        except Exception:
            pass
    return gorulen_macler


def kali_ile_tara(baslangic_ip, bitis_ip, kali_ip, kali_kullanici, sure=25, ilerleme_geri_cagirma=None):
    """
    KALİ LİNUX MOTORU: Npcap'e HİÇ GEREK KALMADAN, SSH üzerinden
    Kali Linux'a bağlanıp, orada GERÇEK, KANITLANMIŞ (sniff tabanlı)
    çakışma tespiti scriptini çalıştırır ve sonucu JSON olarak geri alır.

    ÖNEMLİ: Windows'un KENDİ, YERLEŞİK "ssh.exe" istemcisini kullanır —
    hiçbir ek kütüphane (paramiko vb.) GEREKMEZ. SSH anahtar tabanlı
    giriş (şifresiz) YAPILANDIRILMIŞ OLMALIDIR — aksi halde, arka planda
    çalışan bu işlem, şifre isteğinde TAKILIR.

    ÖNEMLİ DÜZELTME: Artık "sudo" KULLANILMIYOR — SSH üzerinden çalışan
    komutlar, etkileşimli bir terminal (TTY) olmadığı için, sudo'nun
    şifre istemesi TAKILMAYA sebep oluyordu. Bunun yerine, Kali'de,
    Python'a "setcap" ile KALICI, doğrudan ham paket izni verilmesi
    gerekiyor (bkz. kılavuz) — bu sayede, HİÇ sudo'ya gerek kalmıyor.

    Döner: [{ip, durum, mac, hostname}, ...] — GUI'nin beklediği,
    diğer tarama motorlarıyla (araligi_tara) AYNI formatta.
    """
    uzak_komut = f"python3 cakisma_tespit_kali.py {baslangic_ip}-{bitis_ip} {sure} --json"
    ssh_komutu = [
        "ssh", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=10",
        f"{kali_kullanici}@{kali_ip}", uzak_komut,
    ]

    # --- İlerleme çubuğunu, SSH süreci boyunca, TAHMİNİ olarak
    #     dolduran bir arka plan sayaç (gerçek adım bilgisi SSH
    #     üzerinden anlık gelmediği için, geçen SÜREYE göre yaklaşık
    #     bir ilerleme gösteriyoruz). ---
    durduruldu_bayragi = {"durdu": False}

    def _sayac():
        adim = 0
        while not durduruldu_bayragi["durdu"] and adim < sure:
            time.sleep(1)
            adim += 1
            if ilerleme_geri_cagirma:
                ilerleme_geri_cagirma()

    if ilerleme_geri_cagirma:
        threading.Thread(target=_sayac, daemon=True).start()

    try:
        sonuc = subprocess.run(
            ssh_komutu, capture_output=True, text=True,
            encoding="utf-8", errors="replace",
            timeout=sure + 30, creationflags=_GIZLI_PENCERE,
        )
    finally:
        durduruldu_bayragi["durdu"] = True

    cikti = sonuc.stdout

    if "### JSON_SONUC_BASLANGIC ###" not in cikti:
        hata_detayi = sonuc.stderr.strip() or cikti.strip() or "Bilinmeyen hata"
        raise RuntimeError(
            f"Kali'den geçerli bir sonuç alınamadı.\n\n"
            f"Olası sebepler: SSH bağlantısı kurulamadı, şifre istendi "
            f"(SSH anahtarı kurulu değil), ya da script Kali'de bulunamadı.\n\n"
            f"Ham hata:\n{hata_detayi[:500]}"
        )

    json_metni = cikti.split("### JSON_SONUC_BASLANGIC ###")[1].split("### JSON_SONUC_BITIS ###")[0].strip()
    ham_sonuclar = json.loads(json_metni)

    # --- ÖNEMLİ DÜZELTME: Kali, TARAMAYI YAPAN Windows bilgisayarını da,
    #     sıradan bir cihaz gibi görüp, DNS/mDNS ile isim bulmaya çalışıyordu
    #     — bu genelde BAŞARISIZ oluyordu. Windows programı, KENDİ ismini
    #     zaten (Kali'ye SORMADAN) BİLİYOR — bu bilgiyi burada kullanıyoruz. ---
    kendi_ip, kendi_mac = _kendi_ip_ve_mac_bilgisi()
    kendi_hostname = socket.gethostname() + " (bu bilgisayar)"

    # --- Kali'den gelen sonucu, GUI'nin beklediği, "her çakışan cihaz
    #     ayrı satır" formatına çevir (Windows motoruyla AYNI mantık) ---
    sonuclar = []
    tum_ipler = ip_araligi_uret(baslangic_ip, bitis_ip)
    sozluk = {kayit["ip"]: kayit for kayit in ham_sonuclar}

    for ip in tum_ipler:
        kayit = sozluk.get(ip)

        # Bu, KENDİ bilgisayarımızın IP'si mi? — Kali'nin bulduğu (varsa)
        # ismi GÖRMEZDEN GELİP, kendi bildiğimiz gerçek ismi kullanıyoruz.
        # (Eğer bu IP'de BAŞKA bir cihaz da varsa — yani ÇAKIŞMA varsa —
        # onu da AYRI bir satırda göstermeye devam ediyoruz.)
        if ip == kendi_ip:
            kendi_mac_norm = (kendi_mac or "").upper().replace("-", ":")
            digerleri = set()
            if kayit and kayit.get("macler"):
                digerleri = {m for m in kayit["macler"] if m.upper().replace("-", ":") != kendi_mac_norm}

            if digerleri:
                sonuclar.append({"ip": ip, "durum": "COATISMA", "mac": kendi_mac or "-", "hostname": kendi_hostname})
                for mac in digerleri:
                    sonuclar.append({"ip": ip, "durum": "COATISMA", "mac": mac, "hostname": kayit.get("hostname", "-")})
            else:
                sonuclar.append({"ip": ip, "durum": "AKTIF", "mac": kendi_mac if kendi_mac else "-", "hostname": kendi_hostname})
            continue

        if not kayit or kayit["durum"] == "BOS":
            sonuclar.append({"ip": ip, "durum": "BOS", "mac": "-", "hostname": "-"})
            continue

        macler = kayit["macler"]
        hostname = kayit.get("hostname", "-")

        if kayit["durum"] == "COATISMA":
            for mac in macler:
                sonuclar.append({"ip": ip, "durum": "COATISMA", "mac": mac, "hostname": hostname})
        else:
            sonuclar.append({"ip": ip, "durum": "AKTIF", "mac": macler[0] if macler else "-", "hostname": hostname})

    return sonuclar


def araligi_tara(baslangic_ip, bitis_ip, dhcp_gelismis_mod=False, dhcp_sunucu=None, ilerleme_geri_cagirma=None):
    """
    ANA TARAMA FONKSİYONU — İKİ AŞAMALI:

    AŞAMA 1 — GENİŞ TARAMA: Aralıktaki TÜM IP'lere HIZLICA ping atılır,
    HANGİ IP'lerde CİHAZ OLDUĞU (ping'e cevap veren) tespit edilir.

    AŞAMA 2 — DERİN KONTROL: SADECE cihaz bulunan (aktif) IP'ler için,
    ARP önbelleğini ZORLA SİLİP-YENİDEN SORGULAYARAK, ÇAKIŞMA olup
    olmadığı, ÇOK DAHA GÜVENİLİR şekilde kontrol edilir. Boş IP'ler
    için bu ekstra kontrol YAPILMAZ — bu da taramayı HIZLI tutar.

    dhcp_gelismis_mod=True verilirse, hostname'ler ÖNCELİKLE DHCP
    sunucusu kayıtlarından alınır — telefon/tablet DAHİL TÜM cihaz
    türleri için EN GÜVENİLİR kaynaktır.
    """
    ip_listesi = ip_araligi_uret(baslangic_ip, bitis_ip)

    # --- GELİŞMİŞ MOD: DHCP kayıtlarını EN BAŞTA çek (varsa) ---
    dhcp_isimleri = {}
    if dhcp_gelismis_mod:
        dhcp_isimleri = dhcp_uzerinden_hostname_al(dhcp_sunucu)

    # --- HERKESE AÇIK, EK KURULUM GEREKTİRMEYEN KAYNAK: SSDP/UPnP ---
    ssdp_isimleri = ssdp_taramasi()

    # --- KENDİ BİLGİSAYARININ IP/MAC BİLGİSİNİ AYRICA BUL ---
    kendi_ip, kendi_mac = _kendi_ip_ve_mac_bilgisi()

    # --- AŞAMA 1: GENİŞ TARAMA — kim yaşıyor, kim yaşamıyor ---
    ping_basarili = _ipleri_uyandir(ip_listesi, ilerleme_geri_cagirma=ilerleme_geri_cagirma)
    if kendi_ip:
        ping_basarili.add(kendi_ip)  # Kendi IP'miz, PİNG'E kendi kendine cevap vermeyebilir, YİNE DE "aktif" sayılmalı

    # --- AŞAMA 2: DERİN KONTROL — SADECE aktif IP'lere, ÇOK DAHA
    #     SIKI, ÖNBELLEK-SİLME TABANLI kontrol uygula ---
    def _derin_kontrol_ve_bildir(ip):
        macler = _ip_derin_kontrol(ip)
        if ip == kendi_ip:
            macler.add(kendi_mac)
        if ilerleme_geri_cagirma:
            for _ in range(6):  # derin kontrol İÇ döngüsü kadar, ilerlemeyi de artır
                ilerleme_geri_cagirma()
        return ip, macler

    macler_sozlugu = {}
    if ping_basarili:
        with ThreadPoolExecutor(max_workers=40) as havuz:
            for ip, macler in havuz.map(_derin_kontrol_ve_bildir, ping_basarili):
                macler_sozlugu[ip] = macler

    # --- Hostname'leri, canlı görünen TÜM IP'ler için çözümle ---
    canli_ipler = set(macler_sozlugu.keys())
    if kendi_ip:
        canli_ipler.discard(kendi_ip)

    def _isim_bul(ip):
        if ip in dhcp_isimleri and dhcp_isimleri[ip] != "-":
            return dhcp_isimleri[ip]
        if ip in ssdp_isimleri:
            return ssdp_isimleri[ip]
        return hostname_bul(ip)

    with ThreadPoolExecutor(max_workers=30) as havuz:
        hostnameler = dict(zip(canli_ipler, havuz.map(_isim_bul, canli_ipler)))

    sonuclar = []
    for ip in ip_listesi:
        kendim_burada_mi = (ip == kendi_ip)
        macler = macler_sozlugu.get(ip, set())

        if len(macler) >= 2:
            # --- ÇAKIŞMA: HER cihazı, AYNI IP ile, AYRI, KIRMIZI satır olarak ekle ---
            for tek_mac in sorted(macler):
                if kendim_burada_mi and tek_mac == kendi_mac:
                    isim = f"{socket.gethostname()} (bu bilgisayar)"
                else:
                    isim = hostnameler.get(ip, "-")
                    if isim == "-":
                        uretici = mac_uretici_bul(tek_mac)
                        isim = f"{uretici} cihazı (isim bulunamadı)" if uretici else "-"
                sonuclar.append({"ip": ip, "durum": "COATISMA", "mac": tek_mac, "hostname": isim})
        elif len(macler) == 1:
            tek_mac = next(iter(macler))
            if kendim_burada_mi:
                isim = f"{socket.gethostname()} (bu bilgisayar)"
            else:
                isim = hostnameler.get(ip, "-")
                if isim == "-":
                    uretici = mac_uretici_bul(tek_mac)
                    isim = f"{uretici} cihazı (isim bulunamadı)" if uretici else "-"
            sonuclar.append({"ip": ip, "durum": "AKTIF", "mac": tek_mac, "hostname": isim})
        elif ip in ping_basarili:
            sonuclar.append({
                "ip": ip, "durum": "AKTIF", "mac": "-",
                "hostname": hostnameler.get(ip, "-"),
            })
        else:
            sonuclar.append({"ip": ip, "durum": "BOS", "mac": "-", "hostname": "-"})

    return sonuclar


# ================================================================
# BÖLÜM: ARAYÜZ (GUI)
# ================================================================

class IPTarayiciUygulamasi:
    def __init__(self, kok):
        self.kok = kok
        kok.title("Ağda Statik IP Çakışma Önleyici")
        kok.geometry("1480x760")
        kok.configure(bg=RENK_ARKAPLAN)
        kok.minsize(1300, 620)

        self._son_sonuc = []
        self._sonuc_kuyrugu = queue.Queue()  # Arka plan thread'i İLE ana pencere ARASINDAKİ GÜVENLİ köprü

        self._stil_ayarla()
        self._baslik_alani()
        self._giris_paneli_ust()
        self._giris_paneli_alt()
        self._sonuc_paneli()
        self._alt_bilgi()

    # ---------------- STİL ----------------
    def _stil_ayarla(self):
        stil = ttk.Style()
        stil.theme_use("clam")
        stil.configure("TFrame", background=RENK_ARKAPLAN)
        stil.configure("Panel.TFrame", background=RENK_PANEL)
        stil.configure("TLabel", background=RENK_ARKAPLAN, foreground=RENK_METIN, font=FONT_NORMAL)
        stil.configure("Panel.TLabel", background=RENK_PANEL, foreground=RENK_METIN,
                        font=("Segoe UI", 12, "bold"))
        stil.configure("Baslik.TLabel", background=RENK_ARKAPLAN, foreground="white", font=FONT_BASLIK)
        stil.configure("Soluk.TLabel", background=RENK_ARKAPLAN, foreground=RENK_METIN_SOLUK, font=("Segoe UI", 10))
        stil.configure("TEntry", fieldbackground="#0f1420", foreground=RENK_METIN,
                        insertcolor=RENK_METIN, borderwidth=0, padding=12, font=("Segoe UI", 12))
        stil.configure("Vurgu.TButton", background=RENK_VURGU, foreground="white",
                        font=("Segoe UI", 12, "bold"), borderwidth=0, padding=16)
        stil.map("Vurgu.TButton", background=[("active", "#2b6fe0")])
        stil.configure("Ikincil.TButton", background=RENK_PANEL, foreground=RENK_METIN,
                        font=("Segoe UI", 12, "bold"), borderwidth=1, padding=14)
        stil.map("Ikincil.TButton", background=[("active", "#2a3448")])
        stil.configure("Tehlike.TButton", background="#ff2f45", foreground="white",
                        font=("Segoe UI", 12, "bold"), borderwidth=0, padding=14)
        stil.map("Tehlike.TButton", background=[("active", "#c22b40")])

        # --- Kompakt buton stilleri (üst satırda IP alanlarıyla birlikte
        #     yer alabilmesi için, daha az padding ve daha küçük yazı) ---
        stil.configure("VurguKucuk.TButton", background=RENK_VURGU, foreground="white",
                        font=("Segoe UI", 10, "bold"), borderwidth=0, padding=7)
        stil.map("VurguKucuk.TButton", background=[("active", "#2b6fe0")])
        stil.configure("IkincilKucuk.TButton", background=RENK_PANEL, foreground=RENK_METIN,
                        font=("Segoe UI", 10, "bold"), borderwidth=1, padding=6)
        stil.map("IkincilKucuk.TButton", background=[("active", "#2a3448")])
        stil.configure("TehlikeKucuk.TButton", background="#ff2f45", foreground="white",
                        font=("Segoe UI", 10, "bold"), borderwidth=0, padding=6)
        stil.map("TehlikeKucuk.TButton", background=[("active", "#c22b40")])
        stil.configure("Treeview", background="#0b0f18", fieldbackground="#0b0f18",
                        foreground=RENK_METIN, rowheight=28, font=("Segoe UI", 10.5), borderwidth=0)
        stil.configure("Treeview.Heading", background=RENK_PANEL, foreground="white",
                        font=("Segoe UI", 11, "bold"), borderwidth=0)
        stil.map("Treeview", background=[("selected", RENK_VURGU)])

    # ---------------- BAŞLIK ----------------
    def _baslik_alani(self):
        cerceve = ttk.Frame(self.kok, style="TFrame", padding=(24, 16, 24, 8))
        cerceve.pack(fill="x")
        sol = ttk.Frame(cerceve, style="TFrame")
        sol.pack(side="left", fill="x", expand=True)

        baslik_satiri = ttk.Frame(sol, style="TFrame")
        baslik_satiri.pack(expand=True, anchor="center")
        ttk.Label(baslik_satiri, text="🛡  Ağda Statik IP Çakışma Önleyici", style="Baslik.TLabel").pack(side="left")
        tk.Label(baslik_satiri, text="  —  EREN ÇAKIR", bg=RENK_ARKAPLAN, fg=RENK_KIRMIZI,
                 font=FONT_BASLIK).pack(side="left", padx=(4, 0))

        # --- Scapy/Npcap durumu, ARTIK ARAYÜZDE GÖSTERİLMİYOR — Kali
        #     Linux Motoru, birincil/güvenilir yöntem haline geldiği için,
        #     bu durum bilgisi ve ilgili buton kaldırıldı. Test hâlâ
        #     arka planda çalışıyor (yerel mod fallback'i için gerekli). ---
        self._scapy_calisiyor = _scapy_gercekten_calisiyor_mu()

        sag = ttk.Frame(cerceve, style="TFrame")
        sag.pack(side="right", anchor="n")
        ttk.Button(sag, text="📖  Kılavuz", style="Ikincil.TButton",
                   command=self.kilavuz_goster).pack()

    def _npcap_kurulum_sayfasini_ac(self):
        """Duruma göre, ya kurulum sayfasına yönlendirir, ya da (Npcap
        ZATEN kuruluysa ama çalışmıyorsa) sorun giderme adımlarını gösterir."""
        ses_tik()

        if _SCAPY_MEVCUT:
            messagebox.showwarning(
                "Npcap Sorun Giderme",
                "Npcap kurulu görünüyor ama gerçek bir ARP testi başarısız oldu.\n\n"
                "En sık karşılaşılan sebepler:\n\n"
                "1. Program, YÖNETİCİ olarak çalıştırılmamış olabilir.\n"
                "   -> .exe dosyasına sağ tık > \"Yönetici olarak çalıştır\"\n\n"
                "2. Npcap, kurulumda \"WinPcap API-compatible Mode\"\n"
                "   işaretlenmeden kurulmuş olabilir.\n"
                "   -> Npcap'i kaldırıp, bu kutucuğu işaretleyerek tekrar kurun\n\n"
                "3. Npcap servisi durmuş olabilir.\n"
                "   -> Windows Hizmetler (services.msc) içinde \"npcap\"\n"
                "      servisinin \"Çalışıyor\" durumunda olduğunu kontrol edin\n\n"
                "4. Bilgisayarı Npcap kurulumundan sonra HİÇ yeniden\n"
                "   başlatmadıysanız, şimdi yeniden başlatın."
            )
            return

        import webbrowser
        webbrowser.open("https://npcap.com/#download")
        messagebox.showinfo(
            "Npcap Kurulumu",
            "Tarayıcınızda Npcap indirme sayfası açıldı.\n\n"
            "1. \"Npcap yükleyici\" (installer) linkine tıklayıp indirin\n"
            "2. İndirilen dosyayı çalıştırın\n"
            "3. \"Install Npcap in WinPcap API-compatible Mode\" "
            "kutucuğunun işaretli olduğundan emin olun\n"
            "4. Kurulumu tamamlayıp bilgisayarınızı yeniden başlatın\n"
            "5. Bu programı tekrar, YÖNETİCİ OLARAK açın"
        )

    # ---------------- RADAR ----------------
    def _radar_alani(self, ebeveyn):
        """Radar + ilerleme çubuğunu, VERİLEN ebeveyn içine, KOMPAKT
        boyutta gömer — böylece, giriş satırının İÇİNE (Mask ile
        Temizle butonu arasına) sığabilir."""
        self._math = math
        self.radar_cerceve = ttk.Frame(ebeveyn, style="Panel.TFrame")
        self.radar_cerceve.pack(expand=True, fill="y", anchor="center")

        BOYUT = 76
        self.radar_boyut = BOYUT
        self.radar_canvas = tk.Canvas(self.radar_cerceve, width=BOYUT, height=BOYUT,
                                       bg=RADAR_ZEMIN, highlightthickness=1,
                                       highlightbackground=RADAR_HALKA)
        self.radar_canvas.pack(side="left")
        self._radar_aci = 0.0
        self._alarm_faz = 0.0
        self._radar_ciz_statik()
        self._radar_kare_ciz()

        # --- İlerleme çubuğu, radar'ın SAĞINA, KOMPAKT şekilde ---
        ilerleme_cercevesi = ttk.Frame(self.radar_cerceve, style="Panel.TFrame")
        ilerleme_cercevesi.pack(side="left", padx=(10, 0), anchor="center")

        self.ilerleme_yuzde_etiketi = ttk.Label(ilerleme_cercevesi, text="",
                                                 style="Panel.TLabel", font=("Segoe UI", 11, "bold"))
        self.ilerleme_yuzde_etiketi.pack(anchor="w")

        stil = ttk.Style()
        stil.configure("Kaliteli.Horizontal.TProgressbar",
                        troughcolor=RENK_ARKAPLAN, background=RENK_VURGU,
                        bordercolor=RENK_PANEL, lightcolor=RENK_VURGU, darkcolor=RENK_VURGU,
                        thickness=13)
        self.ilerleme_cubugu = ttk.Progressbar(
            ilerleme_cercevesi, orient="horizontal", length=110,
            mode="determinate", maximum=100, style="Kaliteli.Horizontal.TProgressbar",
        )
        self.ilerleme_cubugu.pack(anchor="w", pady=(2, 0))

        # İlerleme takibi için thread-safe sayaçlar
        self._ilerleme_kilit = threading.Lock()
        self._ilerleme_tamamlanan = 0
        self._ilerleme_toplam = 0
        self._tarama_aktif = False

    def _ilerleme_arttir(self):
        """ARKA PLAN thread'inden ÇAĞRILIR — sadece BASİT bir sayaç artırma,
        Tkinter'a HİÇ dokunmaz, bu yüzden thread-safe'dir."""
        with self._ilerleme_kilit:
            self._ilerleme_tamamlanan += 1

    def _ilerleme_dongusu(self):
        """ANA PENCERE THREAD'İNDE çalışan, düzenli aralıklarla kendini
        tekrar çağıran, GÖRSEL ilerleme çubuğunu güncelleyen döngü."""
        if not self._tarama_aktif:
            self.ilerleme_yuzde_etiketi.config(text="")
            self.ilerleme_cubugu["value"] = 0
            return

        with self._ilerleme_kilit:
            tamam = self._ilerleme_tamamlanan
        toplam = max(self._ilerleme_toplam, 1)
        yuzde = min(100, int(tamam / toplam * 100))

        self.ilerleme_cubugu["value"] = yuzde
        self.ilerleme_yuzde_etiketi.config(text=f"%{yuzde}")
        self.kok.after(150, self._ilerleme_dongusu)

    def _radar_ciz_statik(self):
        c = self.radar_canvas
        b = self.radar_boyut
        merkez = b / 2
        yaricap = b / 2 - 10
        for oran in (1.0, 0.66, 0.33):
            r = yaricap * oran
            c.create_oval(merkez - r, merkez - r, merkez + r, merkez + r, outline=RADAR_HALKA, width=1)
        c.create_line(merkez - yaricap, merkez, merkez + yaricap, merkez, fill=RADAR_HALKA)
        c.create_line(merkez, merkez - yaricap, merkez, merkez + yaricap, fill=RADAR_HALKA)

    def _renk_karistir(self, renk1, renk2, oran):
        r1, g1, b1 = int(renk1[1:3], 16), int(renk1[3:5], 16), int(renk1[5:7], 16)
        r2, g2, b2 = int(renk2[1:3], 16), int(renk2[3:5], 16), int(renk2[5:7], 16)
        r = int(r1 + (r2 - r1) * oran)
        g = int(g1 + (g2 - g1) * oran)
        b = int(b1 + (b2 - b1) * oran)
        return f"#{r:02x}{g:02x}{b:02x}"

    def _radar_kare_ciz(self):
        math_ = self._math
        c = self.radar_canvas
        b = self.radar_boyut
        merkez = b / 2
        yaricap = b / 2 - 10
        c.delete("dinamik")
        for k in range(20, 0, -1):
            aci = self._radar_aci - k * 1.8
            renk = self._renk_karistir(RADAR_IBRE, RADAR_ZEMIN, k / 20)
            rad = math_.radians(aci)
            ux, uy = merkez + yaricap * math_.sin(rad), merkez - yaricap * math_.cos(rad)
            c.create_line(merkez, merkez, ux, uy, fill=renk, width=1, tags="dinamik")
        rad = math_.radians(self._radar_aci)
        ux, uy = merkez + yaricap * math_.sin(rad), merkez - yaricap * math_.cos(rad)
        c.create_line(merkez, merkez, ux, uy, fill=RADAR_IBRE, width=2, tags="dinamik")
        c.create_oval(merkez - 3, merkez - 3, merkez + 3, merkez + 3, fill=RADAR_MERKEZ, outline="", tags="dinamik")
        self._radar_aci = (self._radar_aci + 3.2) % 360
        self.kok.after(35, self._radar_kare_ciz)

    # ---------------- GİRİŞ PANELİ (ÜST): IP alanları + butonlar ----------------
    def _giris_paneli_ust(self):
        panel = ttk.Frame(self.kok, style="Panel.TFrame", padding=(20, 5, 20, 5))
        panel.pack(fill="x", padx=24, pady=(6, 0))
        self._ust_panel = panel

        satir1 = ttk.Frame(panel, style="Panel.TFrame")
        satir1.pack(fill="x")
        ttk.Label(satir1, text="Başlangıç:", style="Panel.TLabel", width=9).pack(side="left")
        self.baslangic_giris = ttk.Entry(satir1, font=FONT_NORMAL, width=13)
        self.baslangic_giris.pack(side="left", padx=(0, 10))

        ttk.Label(satir1, text="Bitiş:", style="Panel.TLabel", width=6).pack(side="left")
        self.bitis_giris = ttk.Entry(satir1, font=FONT_NORMAL, width=13)
        self.bitis_giris.pack(side="left", padx=(0, 10))

        ttk.Label(satir1, text="Mask:", style="Panel.TLabel", width=6).pack(side="left")
        self.mask_giris = ttk.Entry(satir1, font=FONT_NORMAL, width=12)
        self.mask_giris.pack(side="left", padx=(0, 10))

        # --- İSTENEN: Radar + ilerleme çubuğu, Mask alanı İLE 
        #     butonlar ARASINDAKİ boşlukta, ORTALANMIŞ şekilde ---
        radar_bosluk = ttk.Frame(satir1, style="Panel.TFrame")
        radar_bosluk.pack(side="left", fill="both", expand=True)
        self._radar_alani(radar_bosluk)

        # --- İSTENEN DEĞİŞİKLİK: Butonlar, Subnet Mask ile AYNI satıra,
        #     sağa yaslı olarak taşındı (kompakt stil ile) ---
        ttk.Button(satir1, text="🔍 Tara", style="VurguKucuk.TButton",
                   command=self.tarama_baslat).pack(side="right")
        ttk.Button(satir1, text="📄 Excel'e Aktar", style="IkincilKucuk.TButton",
                   command=self.excel_aktar).pack(side="right", padx=(0, 6))
        ttk.Button(satir1, text="🧹 Temizle", style="TehlikeKucuk.TButton",
                   command=self.ekrani_temizle).pack(side="right", padx=(0, 6))

        ttk.Label(panel, text="Örn: Başlangıç 192.168.1.1  —  Bitiş 192.168.1.254  —  Mask 255.255.255.0",
                  style="Soluk.TLabel").pack(anchor="w", pady=(6, 0))

    # ---------------- GİRİŞ PANELİ (ALT): Kali Motoru + Lejant ----------------
    def _giris_paneli_alt(self):
        # --- SADECE renk lejantı — Kali Linux Motoru artık HER ZAMAN,
        #     OTOMATİK olarak kullanılıyor, arayüzde ayrı bir seçenek
        #     olarak GÖSTERİLMİYOR (KALI_IP/KALI_KULLANICI, dosyanın
        #     başındaki sabitlerden okunuyor). ---
        panel = ttk.Frame(self.kok, style="Panel.TFrame", padding=(20, 6, 20, 6))
        panel.pack(fill="x", padx=24, pady=(6, 0))

        lejant = ttk.Frame(panel, style="Panel.TFrame")
        lejant.pack(expand=True, anchor="center")
        for renk, metin in ((RENK_YESIL, "Aktif IP"), (RENK_MAVI, "Boş IP"), (RENK_KIRMIZI, "Çakışan IP")):
            kutu = tk.Frame(lejant, bg=renk, width=14, height=14)
            kutu.pack(side="left", padx=(0, 6))
            ttk.Label(lejant, text=metin, style="Panel.TLabel").pack(side="left", padx=(0, 18))

    # ---------------- SONUÇ TABLOSU ----------------
    def _sonuc_paneli(self):
        """
        KÖKTEN DEĞİŞİKLİK: Önceki sürümlerde kullanılan ttk.Treeview,
        BAZI Windows sistemlerinde, satırların "neredeyse sıfır
        yükseklikte" çizilmesi gibi, GÜVENİLMEZ bir davranış
        gösterebiliyordu (özellikle DPI ölçekleme + özel tema
        kombinasyonlarında). Bu YÜZDEN, ÇOK DAHA BASİT ve SAĞLAM
        bir bileşen olan tk.Listbox'a geçildi — bu, Tkinter'ın EN
        TEMEL, ttk temasından BAĞIMSIZ, en güvenilir bileşenlerinden
        biridir.
        """
        cerceve = ttk.Frame(self.kok, style="TFrame", padding=(24, 4, 24, 6))
        cerceve.pack(fill="both", expand=True)

        # --- Sabit başlık satırı (Listbox'ın kendi başlığı olmadığı için, elle çiziyoruz) ---
        basliklar_cercevesi = tk.Frame(cerceve, bg=RENK_PANEL)
        basliklar_cercevesi.pack(fill="x")
        self._sutun_formati = "{:<19}{:<23}{:<32}{:<12}"
        baslik_metni = self._sutun_formati.format("IP Adresi", "MAC Adresi", "Hostname", "Durum")
        # ÖNEMLİ: Başlık ve satırlar, TAM OLARAK AYNI font (aile+boyut) kullanmalı,
        # aksi halde sütunlar (aynı format string'i kullansalar bile) HİZASIZ görünür.
        tk.Label(basliklar_cercevesi, text=baslik_metni, bg=RENK_PANEL, fg="white",
                 font=("Consolas", 12, "bold"), anchor="w", padx=12, pady=12).pack(fill="x")

        # --- Sonuç listesi (Listbox + kaydırma çubuğu) ---
        liste_cercevesi = tk.Frame(cerceve, bg="#0b0f18")
        liste_cercevesi.pack(fill="both", expand=True)

        kaydirma = tk.Scrollbar(liste_cercevesi, orient="vertical")
        self.tablo = tk.Listbox(
            liste_cercevesi, font=("Consolas", 12), bg="#0b0f18", fg=RENK_METIN,
            selectbackground=RENK_VURGU, activestyle="none", borderwidth=0,
            highlightthickness=0, yscrollcommand=kaydirma.set,
        )
        kaydirma.config(command=self.tablo.yview)
        # Listbox'ın sol iç boşluğu, başlığın "padx=12" değeriyle EŞLEŞSİN diye,
        # Listbox'ı da AYNI miktarda sağa kaydırıyoruz (sağ/sol dış boşluk KORUNARAK).
        self.tablo.pack(side="left", fill="both", expand=True, padx=(12, 0))
        kaydirma.pack(side="right", fill="y")

    def _satir_ekle(self, ip, mac, hostname, durum_yazi, renk):
        """Listbox'a, HİZALANMIŞ, TEK BİR satır ekler ve o satırın rengini AYARLAR."""
        metin = self._sutun_formati.format(ip, mac, hostname, durum_yazi)
        self.tablo.insert(tk.END, metin)
        self.tablo.itemconfig(tk.END, foreground=renk)

    # ---------------- ALT DURUM ----------------
    def _alt_bilgi(self):
        alt = ttk.Frame(self.kok, style="TFrame", padding=(24, 6))
        alt.pack(fill="x", side="bottom")
        self.spinner_etiketi = ttk.Label(alt, text="", style="Soluk.TLabel", font=("Segoe UI", 11))
        self.spinner_etiketi.pack(side="left", padx=(0, 8))
        self.durum_etiketi = ttk.Label(alt, text="Hazır.", style="Soluk.TLabel")
        self.durum_etiketi.pack(side="left")
        self._spinner_calisiyor = False
        self._spinner_kareler = ["◐", "◓", "◑", "◒"]
        self._spinner_index = 0

    def _spinner_baslat(self):
        self._spinner_calisiyor = True
        self._spinner_adimi()

    def _spinner_adimi(self):
        if not self._spinner_calisiyor:
            self.spinner_etiketi.config(text="")
            return
        self.spinner_etiketi.config(text=self._spinner_kareler[self._spinner_index % 4], foreground=RENK_VURGU)
        self._spinner_index += 1
        self.kok.after(140, self._spinner_adimi)

    def _spinner_durdur(self):
        self._spinner_calisiyor = False
        self.spinner_etiketi.config(text="")

    # ---------------- TARAMA İŞLEVİ ----------------

    def tarama_baslat(self):
        ses_tik()
        baslangic = self.baslangic_giris.get().strip()
        bitis = self.bitis_giris.get().strip()
        mask = self.mask_giris.get().strip()

        if not baslangic or not bitis or not mask:
            messagebox.showwarning("Eksik Bilgi", "Lütfen Başlangıç IP, Bitiş IP ve Subnet Mask alanlarının hepsini doldurun.")
            ses_hata()
            return

        try:
            ipaddress.IPv4Address(baslangic)
            ipaddress.IPv4Address(bitis)
            ipaddress.IPv4Address(mask)
        except ValueError:
            messagebox.showwarning("Geçersiz Format", "Girdiğiniz IP/Mask adreslerini kontrol edin (örn. 192.168.1.1).")
            ses_hata()
            return

        self.tablo.delete(0, tk.END)

        self.durum_etiketi.config(text="Ağ taranıyor, lütfen bekleyin...")
        self._spinner_baslat()
        self.kok.update_idletasks()

        gelismis_mod = False  # DHCP Gelişmiş Mod arayüzden kaldırıldı (Kali motoru tek/otomatik yöntem)
        dhcp_sunucu = None

        # --- Kali Linux Motoru, ARTIK HER ZAMAN, OTOMATİK olarak
        #     kullanılıyor — dosyanın başındaki sabit değerlerden okunur ---
        kali_mod = True
        kali_ip = KALI_IP
        kali_kullanici = KALI_KULLANICI
        kali_sure = KALI_SURE_SN

        # --- İlerleme çubuğunu SIFIRLA ve BAŞLAT ---
        self._ilerleme_tamamlanan = 0
        self._ilerleme_toplam = kali_sure
        self._tarama_aktif = True
        self.kok.after(150, self._ilerleme_dongusu)

        threading.Thread(target=self._tarama_calistir,
                          args=(baslangic, bitis, gelismis_mod, dhcp_sunucu,
                                kali_mod, kali_ip, kali_kullanici, kali_sure), daemon=True).start()

        # ÖNEMLİ: Kuyruk dinleme, ANA PENCERENİN KENDİ İÇİNDEN başlatılıyor
        # (arka plan thread'inden DEĞİL) — bu, Tkinter'ın thread-safety
        # kuralına TAM UYUM sağlıyor.
        self.kok.after(100, self._kuyrugu_kontrol_et)

    def _tarama_calistir(self, baslangic, bitis, gelismis_mod=False, dhcp_sunucu=None,
                          kali_mod=False, kali_ip=None, kali_kullanici="kali", kali_sure=25):
        """
        BU FONKSİYON, ARKA PLAN THREAD'İNDE ÇALIŞIR.
        ÇOK ÖNEMLİ KURAL: Bu fonksiyon, ARAYÜZE (self.tablo, self.kok vb.)
        HİÇBİR ŞEKİLDE DOĞRUDAN DOKUNMAZ — SADECE, sonucu, THREAD-SAFE
        olan bir "kuyruğa" (queue) BIRAKIR. Arayüzü GÜNCELLEME işini,
        ANA PENCERE, KENDİ THREAD'İNDEN, KUYRUĞU DİNLEYEREK yapar.
        """
        try:
            if kali_mod:
                sonuc = kali_ile_tara(baslangic, bitis, kali_ip, kali_kullanici, sure=kali_sure,
                                       ilerleme_geri_cagirma=self._ilerleme_arttir)
            else:
                sonuc = araligi_tara(baslangic, bitis, dhcp_gelismis_mod=gelismis_mod, dhcp_sunucu=dhcp_sunucu,
                                      ilerleme_geri_cagirma=self._ilerleme_arttir)
            self._sonuc_kuyrugu.put(("basarili", sonuc))
        except Exception as hata:
            self._sonuc_kuyrugu.put(("hata", str(hata)))

    def _kuyrugu_kontrol_et(self):
        """
        ANA PENCERENİN KENDİ THREAD'İNDE ÇALIŞAN, DÜZENLİ ARALIKLARLA
        (100ms) KENDİNİ TEKRAR ÇAĞIRAN bir KONTROL DÖNGÜSÜ. Kuyrukta
        bir sonuç BEKLEDİĞİ SÜRECE, sessizce KONTROL ETMEYE DEVAM eder;
        sonuç GELİNCE, TABLOYU GÜVENLE (aynı thread içinden) doldurur.
        """
        try:
            tur, veri = self._sonuc_kuyrugu.get_nowait()
        except queue.Empty:
            # Henüz sonuç yok — 100ms sonra TEKRAR kontrol et
            self.kok.after(100, self._kuyrugu_kontrol_et)
            return

        if tur == "basarili":
            self._tarama_aktif = False
            self._sonuclari_goster(veri)
        else:
            self._tarama_aktif = False
            self._hata_goster(veri)

    def _sonuclari_goster(self, sonuc):
        self._spinner_durdur()
        self._son_sonuc = sonuc

        aktif_sayisi = sum(1 for s in sonuc if s["durum"] == "AKTIF")
        bos_sayisi = sum(1 for s in sonuc if s["durum"] == "BOS")
        coatisma_sayisi = sum(1 for s in sonuc if s["durum"] == "COATISMA")

        for s in sonuc:
            if s["durum"] == "AKTIF":
                renk, durum_yazi = RENK_YESIL, "AKTİF"
            elif s["durum"] == "COATISMA":
                renk, durum_yazi = RENK_KIRMIZI, "ÇAKIŞMA"
            else:
                renk, durum_yazi = RENK_MAVI, "BOŞ"

            self._satir_ekle(s["ip"], s["mac"], s["hostname"], durum_yazi, renk)

        # Tanı amaçlı: listede GERÇEKTEN kaç satır olduğunu, durum
        # yazısına da ekliyoruz — bu, "veri var ama görünmüyor" durumunu,
        # "veri de yok" durumundan AYIRT ETMEMİZİ sağlıyor.
        gercek_satir_sayisi = self.tablo.size()

        ses_hata() if coatisma_sayisi > 0 else ses_basari()
        self.durum_etiketi.config(
            text=f"Tamamlandı — {len(sonuc)} IP tarandı ({gercek_satir_sayisi} satır listede): "
                 f"{aktif_sayisi} aktif, {bos_sayisi} boş, {coatisma_sayisi} çakışma.")

        self.kok.after(300, self._kaydetme_sorusu_sor, len(sonuc))

    def _kaydetme_sorusu_sor(self, ip_sayisi):
        kaydet_mi = messagebox.askyesno(
            "Sonuçları Kaydet",
            f"Tarama tamamlandı ({ip_sayisi} IP).\n\n"
            "Bu sonuçları Excel dosyası olarak kaydetmek ister misiniz?"
        )
        if kaydet_mi:
            self.excel_aktar()

    def ekrani_temizle(self):
        """Listedeki TÜM satırları temizler, yeni bir tarama için hazır hale getirir."""
        ses_tik()
        self.tablo.delete(0, tk.END)
        self._son_sonuc = []
        self.durum_etiketi.config(text="Ekran temizlendi. Yeni bir tarama başlatabilirsiniz.")

    def _hata_goster(self, mesaj):
        self._spinner_durdur()
        ses_hata()
        self.durum_etiketi.config(text="Hata oluştu.")
        messagebox.showerror("Hata", f"İşlem sırasında bir hata oluştu:\n\n{mesaj}")

    # ---------------- EXCEL'E AKTAR ----------------
    def excel_aktar(self):
        ses_tik()
        if not self._son_sonuc:
            messagebox.showinfo("Sonuç Yok", "Önce bir tarama gerçekleştirin.")
            return
        try:
            from openpyxl import Workbook
        except ImportError:
            messagebox.showerror("Eksik Kütüphane", "Excel'e aktarmak için 'openpyxl' kurulu olmalı.\n\npip install openpyxl")
            return

        dosya_yolu = filedialog.asksaveasfilename(
            defaultextension=".xlsx", filetypes=[("Excel Dosyası", "*.xlsx")],
            initialfile=f"tarama_sonucu_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
        )
        if not dosya_yolu:
            return

        wb = Workbook()
        ws = wb.active
        ws.title = "Tarama Sonucu"
        ws.append(["IP Adresi", "MAC Adresi", "Hostname", "Durum"])
        for s in self._son_sonuc:
            durum_yazi = {"AKTIF": "AKTİF", "COATISMA": "ÇAKIŞMA", "BOS": "BOŞ"}[s["durum"]]
            ws.append([s["ip"], s["mac"], s["hostname"], durum_yazi])

        # --- DÜZELTME: Sütunları, İÇERİĞE GÖRE otomatik genişlet.
        #     openpyxl, VARSAYILAN olarak bunu YAPMIYOR — az önce
        #     fark ettiğin "kelimeler sığmıyor" sorunu BUNDAN kaynaklanıyordu. ---
        for sutun_hucreleri in ws.columns:
            en_uzun = max((len(str(hucre.value)) for hucre in sutun_hucreleri if hucre.value is not None), default=10)
            sutun_harfi = sutun_hucreleri[0].column_letter
            ws.column_dimensions[sutun_harfi].width = en_uzun + 4  # biraz ekstra boşluk pay bırak

        wb.save(dosya_yolu)

        ses_basari()
        messagebox.showinfo("Kaydedildi", f"Sonuçlar kaydedildi:\n\n{dosya_yolu}")

    # ---------------- KILAVUZ ----------------
    def kilavuz_goster(self):
        ses_tik()
        pencere = tk.Toplevel(self.kok)
        pencere.title("Kullanım Kılavuzu")
        pencere.geometry("620x560")
        pencere.configure(bg=RENK_ARKAPLAN)

        ttk.Label(pencere, text="📖  Kullanım Kılavuzu", style="Baslik.TLabel",
                  padding=(20, 16, 20, 6)).pack(anchor="w")

        cerceve = ttk.Frame(pencere, style="TFrame", padding=(20, 0, 10, 16))
        cerceve.pack(fill="both", expand=True)
        kaydirma = ttk.Scrollbar(cerceve, orient="vertical")
        metin = tk.Text(cerceve, wrap="word", bg="#0f1420", fg=RENK_METIN, font=("Segoe UI", 10),
                         relief="flat", padx=14, pady=12, yscrollcommand=kaydirma.set, borderwidth=0)
        kaydirma.config(command=metin.yview)
        kaydirma.pack(side="right", fill="y")
        metin.pack(side="left", fill="both", expand=True)

        metin.tag_configure("baslik", font=("Segoe UI", 11, "bold"), foreground=RENK_VURGU, spacing1=10, spacing3=4)
        metin.tag_configure("normal", font=("Segoe UI", 10), foreground=RENK_METIN, spacing3=2)

        icerik = [
            ("baslik", "PROGRAM NE YAPAR?"),
            ("normal", "Girdiğiniz Başlangıç IP ile Bitiş IP arasındaki TÜM adresleri tarar. "
                       "Her IP'yi, aktif/boş/çakışma durumuna göre renklendirerek listeler.\n"),

            ("baslik", "RENKLERİN ANLAMI"),
            ("normal", "🟢 YEŞİL (Aktif) — Bu IP'de, şu an çalışan bir cihaz var.\n"
                       "🔵 MAVİ (Boş) — Bu IP, kimse tarafından kullanılmıyor, atanabilir.\n"
                       "🔴 KIRMIZI (Çakışma) — Bu IP'de, tarama sırasında BİRDEN FAZLA farklı "
                       "MAC adresi tespit edildi; bu, olası bir IP çakışmasının işareti olabilir.\n"),

            ("baslik", "ÇAKIŞMA TESPİTİ NASIL ÇALIŞIR — ÖNEMLİ NOT"),
            ("normal", "Program, Npcap gibi ek bir sürücü kurulumu GEREKTİRMEZ; bunun yerine "
                       "Windows'un kendi ping ve arp komutlarını iki kez art arda çalıştırıp "
                       "sonuçları karşılaştırır. Bu, pratik ve etkili bir yöntemdir, ancak "
                       "profesyonel ağ analiz araçları (Wireshark gibi) kadar KESİN garanti "
                       "vermez — kırmızı işaretli bir IP'yi, ağ yöneticinizle birlikte "
                       "doğrulamanız önerilir.\n"),

            ("baslik", "NEDEN HOSTNAME/MAC SADECE BAZI SATIRLARDA VAR?"),
            ("normal", "Boş IP'ler için hostname/MAC aranmaz — çünkü orada zaten bir cihaz "
                       "yoktur. Bu, taramayı belirgin şekilde HIZLANDIRIR.\n"),

            ("baslik", "🖥️ KENDİ BİLGİSAYARINIZIN IP'Sİ NEDEN ÖZEL?"),
            ("normal", "Bir bilgisayar, KENDİ IP adresini bulmak için ARP protokolünü "
                       "KULLANMAZ (ARP, sadece BAŞKA cihazları bulmak içindir). Bu yüzden, "
                       "önceki sürümlerde, kendi bilgisayarınızın IP'si YANLIŞLIKLA \"boş\" "
                       "görünebiliyordu. Artık program, kendi IP'nizi AYRI bir yöntemle tespit "
                       "edip, listede doğru şekilde \"(bu bilgisayar)\" notuyla gösteriyor.\n\n"
                       "Ayrıca, artık bir IP'nin ARP tablosunda MAC'i görünmese bile, PING'e "
                       "cevap veriyorsa AKTİF sayılıyor — bazı cihazlar (güvenlik duvarı "
                       "ayarları yüzünden) ARP'a hemen yansımayabiliyor, ping ise daha "
                       "güvenilir bir ilk gösterge.\n"),

            ("baslik", "NEDEN BAZI AKTİF CİHAZLARDA BİLE HOSTNAME BOŞ ÇIKABİLİR?"),
            ("normal", "Program üç farklı yöntemi (ters DNS, nbtstat, mDNS) sırayla dener, "
                       "ama bazı cihazlar HİÇBİRİNE cevap vermeyebilir — bu, cihazın kendi "
                       "ayarlarına bağlı, yazılımsal olarak aşılamayan bir sınırlamadır. Bu "
                       "durumda, Kali Linux Motorunun (SSH ile) tespit ettiği MAC üzerinden "
                       "üretici bilgisini kullanmak, en güvenilir yaklaşımdır.\n\n"
                       "mDNS yöntemi güncellendi: önceki sürümde, cevap paketindeki bazı "
                       "metin parçaları (örn. \"in-addr\") yanlışlıkla isim sanılabiliyordu; "
                       "artık sadece GERÇEK \".local\" isimleri kabul ediliyor, yanlış "
                       "sonuçlar üretilmiyor.\n"),

            ("baslik", "🔒 NEDEN KENDİ ARACIMIZ, NPCAP OLMADAN ÇAKIŞMAYI KESİN TESPİT EDEMİYOR?"),
            ("normal", "Windows, güvenlik gereği, normal programların ham ağ paketlerini "
                       "(iki cihazın aynı IP için gönderdiği rakip ARP cevaplarını) doğrudan "
                       "görmesine izin vermez. Bu, kod kalitesiyle ilgili bir sınırlama değil, "
                       "işletim sisteminin bilinçli olarak koyduğu bir güvenlik duvarıdır. "
                       "Npcap, bu duvardan resmi olarak geçmenin tek standart yoludur; başka "
                       "bir yazılımsal alternatif mevcut değildir. Program, bu yüzden Npcap "
                       "kuruluysa KESİN, kurulu değilse EN İYİ ÇABA modunda çalışır — ve "
                       "eksikse, sağ üstteki buton ile Npcap kurulumuna tek tıkla "
                       "yönlendirilirsiniz.\n"),

            ("baslik", "⚠️ ÇAKIŞMA TESPİTİ — İKİ FARKLI MOD (DÜRÜST AÇIKLAMA)"),
            ("normal", "Windows'un kendi ağ araçları (ping, arp), teknik olarak, aynı IP'yi "
                       "paylaşan iki cihazı KESİN olarak ayırt edemez — çünkü Windows, "
                       "\"arp -a\" ile size SADECE TEK BİR, İŞLETİM SİSTEMİ TARAFINDAN "
                       "SEÇİLMİŞ sonucu gösterir; gelen TÜM cevapları değil. Bu, kalıcı, "
                       "teknik bir sınırlamadır.\n\n"
                       "Bu YÜZDEN, program artık İKİ FARKLI modda çalışabiliyor:\n\n"
                       "✅ KESİN MOD — Eğer bilgisayarınızda Npcap (Wireshark/Nmap ile birlikte "
                       "gelen, ücretsiz bir sürücü) kuruluysa, program bunu OTOMATİK olarak "
                       "tespit eder ve GERÇEK, HAM ARP sorguları kullanarak, çakışan TÜM "
                       "cihazları KESİN olarak yakalar.\n\n"
                       "⚠️ EN İYİ ÇABA MODU — Npcap kurulu değilse, program yine çalışır, "
                       "ARP önbelleğini tekrar tekrar zorlayarak çakışma tespit etmeye "
                       "çalışır, ama bu yöntem GARANTİLİ DEĞİLDİR; bazı durumlarda "
                       "(özellikle iki cihaz da tutarlı biçimde birbirine çok yakın "
                       "zamanlamayla cevap veriyorsa) çakışmayı kaçırabilir.\n\n"
                       "Hangi modda olduğunuz, ekranın üst kısmında, başlığın altında "
                       "gösterilir. IT ekibi gibi, KESİN sonuç isteyen kullanıcıların, "
                       "nmap.org/npcap adresinden Npcap'i (ücretsiz, tek seferlik) kurmaları "
                       "önerilir.\n\n"
                       "Kendi bilgisayarınız dahil, ağdaki HİÇBİR cihaz istisna değildir. "
                       "Çakışma tespit edilirse, HER cihaz, AYNI IP adresiyle, AYRI, KIRMIZI "
                       "bir satır olarak listelenir.\n"),

            ("baslik", "📱 ANDROID/TELEFON İSİMLERİ İÇİN — ÜRETİCİ TESPİTİ"),
            ("normal", "Bazı telefonlar (özellikle Android), hiçbir isim protokolüne "
                       "(nbtstat, mDNS, SSDP) cevap vermez. Bu durumda program, cihazın "
                       "MAC adresinin ilk 3 baytından (üretici kodu - OUI) yararlanarak, "
                       "\"Samsung cihazı\", \"Xiaomi cihazı\" gibi bir İPUCU gösterir. Bu, "
                       "GERÇEK bir isim değildir ama cihazın hangi MARKA olduğunu anlamanıza "
                       "yardımcı olur. Bu üretici listesi, en yaygın markaları kapsar; "
                       "TAM/EKSİKSİZ DEĞİLDİR.\n"),

            ("baslik", "📡 İLERLEME ÇUBUĞU"),
            ("normal", "Radar animasyonunun sağında, taramanın YÜZDE kaçının tamamlandığını "
                       "gösteren bir ilerleme çubuğu bulunur. Bu, özellikle geniş IP "
                       "aralıklarını (örn. 254 adres) tararken, ne kadar süre kaldığını "
                       "tahmin etmenize yardımcı olur.\n"),

            ("baslik", "🎨 ARAYÜZ — DAHA BÜYÜK, DAHA NET, DAHA CANLI"),
            ("normal", "Yazı tipleri, butonlar ve giriş kutuları büyütüldü; renkler "
                       "(özellikle çakışma kırmızısı) daha canlı hale getirildi — özellikle "
                       "IP/MAC/Hostname bilgileri ve buton yazıları artık çok daha kolay "
                       "okunuyor.\n"),

            ("baslik", "🔧 ARAYÜZ GÖRÜNMEME SORUNU — KÖKTEN DÜZELTİLDİ"),
            ("normal", "Önceki sürümlerde, tarama sonuçları Excel'e kaydedilebiliyor ama "
                       "ekranda görünmüyordu. Yapılan derin analiz sonucunda, sorunun "
                       "\"ttk.Treeview\" adlı tablo bileşeninin, bazı Windows sistemlerinde "
                       "(özellikle ekran ölçekleme ayarlarıyla birlikte) satırları neredeyse "
                       "sıfır yükseklikte çizmesinden kaynaklandığı tespit edildi. Bu sorunu "
                       "kökten çözmek için, tablo bileşeninin kendisi, çok daha basit ve "
                       "güvenilir bir yapı olan \"Listbox\" ile değiştirildi. Bu, aynı bilgiyi "
                       "(IP, MAC, Hostname, Durum — hizalanmış sütunlar halinde) gösterir, "
                       "ama Treeview'in yaşadığı türden görsel sorunlara girmez.\n"),

            ("baslik", "TELEFON/TABLET İSİMLERİ İÇİN — ÜÇ EK KAYNAK DAHA"),
            ("normal", "Hostname bulma artık BEŞ farklı yöntemi sırayla dener:\n"
                       "1) DHCP sunucu kaydı (Gelişmiş Mod açıksa — EN GÜVENİLİR)\n"
                       "2) SSDP/UPnP — TV, yazıcı, router ve birçok telefon/tabletin "
                       "(Chromecast/DLNA/Miracast özellikleri açıkken) yayınladığı isim\n"
                       "3) Ters DNS\n"
                       "4) nbtstat (Windows bilgisayarlar)\n"
                       "5) mDNS (Apple cihazları, Linux/avahi, bazı Android cihazları)\n\n"
                       "DÜRÜST BİR NOT: Bazı telefonlar (özellikle güç tasarrufu modunda "
                       "veya ağ paylaşım özellikleri kapalıyken), HİÇBİR PASİF protokole "
                       "cevap vermeyebilir — bu, cihazın kendi ayarına bağlı bir durumdur, "
                       "yazılımsal olarak %100 aşılamaz. Bu durumda EN KESİN çözüm, "
                       "Gelişmiş Mod ile DHCP sunucusundan sorgulamaktır (çünkü telefon, "
                       "IP alırken kendi ismini DHCP'ye zaten bildirmiştir).\n"),

            ("baslik", "🐧 KALİ LİNUX MOTORU — TEK VE OTOMATİK TARAMA YÖNTEMİ"),
            ("normal", "Windows'ta Npcap sürücüsü güvenilmez davrandığı için, program artık "
                       "HER ZAMAN, otomatik olarak, aynı ağdaki bir Kali Linux makinesine "
                       "(VirtualBox içinde çalışan bir sanal makine olabilir) SSH üzerinden "
                       "bağlanıp, GERÇEK, KANITLANMIŞ bir yöntemle (belirli bir süre boyunca "
                       "ağı hem dinleyip hem sorgulayarak) çakışma tespiti yapıyor. Bu, "
                       "arayüzde ayrı bir seçenek DEĞİL — programın TEK, standart çalışma "
                       "biçimi.\n\n"
                       "Kali'nin IP adresi, kullanıcı adı ve dinleme süresi, programın "
                       "koduna (KALI_IP, KALI_KULLANICI, KALI_SURE_SN sabitleri) yazılıdır. "
                       "Kali'nin IP'si değişirse, sadece bu sabitleri güncellemeniz yeterlidir.\n"),

            ("baslik", "⚙️ KALİ TARAFI KURULUM — TEK SEFERLİK"),
            ("normal", "1) Kali'de SSH servisi açık olmalı: sudo systemctl enable --now ssh\n"
                       "2) Windows'tan Kali'ye, ŞİFRESİZ (anahtar tabanlı) SSH girişi "
                       "yapılandırılmış olmalı.\n"
                       "3) cakisma_tespit_kali.py dosyası, Kali'nin ev dizininde bulunmalı.\n"
                       "4) EN ÖNEMLİSİ: Program artık \"sudo\" KULLANMIYOR (SSH üzerinden "
                       "sudo'nun şifre istemesi sorun çıkarıyordu). Bunun yerine, Kali'de, "
                       "ŞU KOMUTU BİR KEZ çalıştırarak, Python'a KALICI, doğrudan ham paket "
                       "izni verin:\n\n"
                       "   sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))\n\n"
                       "Bu komuttan sonra, script, sudo OLMADAN, hiçbir şifre sorunu yaşamadan "
                       "çalışır.\n"),

            ("baslik", "BUTONLAR NE İŞE YARAR?"),
            ("normal", "🔍 Taramayı Başlat — Girilen aralığı tarar, sonuçları tabloya renkli "
                       "şekilde listeler.\n\n"
                       "🧹 Ekranı Temizle — Tablodaki mevcut sonuçları temizler, yeni bir "
                       "tarama için hazır hale getirir. Önceki sonuçları KAYDETMEDEN "
                       "temizlerse, o veriler kaybolur.\n\n"
                       "📄 Excel'e Aktar — Mevcut tablo sonuçlarını, .xlsx dosyası olarak "
                       "bilgisayarınıza kaydeder. Sütun genişlikleri, içeriğe göre OTOMATİK "
                       "ayarlanır; hücrelerde kesilen/sığmayan yazı olmaz.\n\n"
                       "📖 Kılavuz (üst sağ köşede) — Bu açıklama penceresini açar.\n"),

            ("baslik", "TARAMA BİTİNCE — KAYDETME SORUSU"),
            ("normal", "Her tarama tamamlandığında, program size \"Bu sonuçları Excel "
                       "olarak kaydetmek ister misiniz?\" diye sorar. \"Evet\" derseniz, "
                       "kayıt konumu seçmenizi ister; \"Hayır\" derseniz, sonuçlar sadece "
                       "ekranda kalır, dosyaya yazılmaz (dilerseniz sonra 📄 Excel'e Aktar "
                       "butonuyla da kaydedebilirsiniz).\n"),

            ("baslik", "ÖNEMLİ"),
            ("normal", "Program sadece bağlı olduğunuz yerel ağı tarar, hiçbir cihaza müdahale "
                       "etmez. Sadece kendi yetkiniz dahilindeki ağlarda kullanınız.\n"),
        ]
        for etiket, yazi in icerik:
            metin.insert("end", yazi + ("\n" if etiket == "baslik" else ""), etiket)
        metin.config(state="disabled")

        ttk.Button(pencere, text="Kapat", style="Ikincil.TButton",
                   command=lambda: (ses_tik(), pencere.destroy())).pack(pady=(0, 16))


if __name__ == "__main__":
    # --- KÖK SEBEBE YÖNELİK DÜZELTME: Windows'un "Yüksek DPI Ölçekleme"
    #     özelliği, PyInstaller ile paketlenmiş, DPI-FARKINDA OLMAYAN
    #     uygulamalarda, pencerenin Windows tarafından "bulanık şekilde
    #     gerdirilmesine" sebep olabiliyor. Bu, SABİT elemanları (başlık,
    #     butonlar) etkilemese de, TABLOYA SONRADAN EKLENEN satırların
    #     görünmemesi gibi tuhaf sorunlara yol açabiliyor.
    #     Bu çağrı, Tk PENCERESİ OLUŞTURULMADAN ÖNCE, Windows'a "BEN
    #     DPI'YI KENDİM YÖNETİYORUM" diyerek, bu sorunu KÖKTEN önlüyor. ---
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass  # Windows dışı bir sistemdeyiz ya da eski bir Windows sürümü — sorun değil

    kok = tk.Tk()
    uygulama = IPTarayiciUygulamasi(kok)
    kok.mainloop()

# =================================================================
# NOT (Eren için) — .exe'ye çevirme:
#   pip install pyinstaller openpyxl
#   python -m PyInstaller --onefile --windowed --name "IPAgTarayici" ip_cakisma_onleyici.py
#   Npcap KURULUMU GEREKMEZ.
# =================================================================

25L de Coca Cola + Mentos… ¿Qué Podría Salir Mal? 💀
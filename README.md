# Statik IP Çakışma Tespit

[![CI](https://github.com/erencakir404/Statik-IP-Cakisma-Tespit/actions/workflows/ci.yml/badge.svg)](https://github.com/erencakir404/Statik-IP-Cakisma-Tespit/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)

Kurumsal ağlarda **IP çakışmalarını tespit eden**, statik atama için **güvenli boş IP öneren** ve
**IP-MAC envanterini geçmişiyle tutan** bir ağ yönetim aracı. Ağ, sistem ve siber güvenlik
ekiplerinin günlük işini kolaylaştırmak için tasarlandı.

> **English Overview:** *Statik IP Çakışma Tespit (`ipco`)* is an open-source enterprise network tool for **ARP-based IP conflict detection** (active + passive raw ARP sniffing via Scapy), **randomized MAC filtering** (separating Android/iOS private Wi-Fi addresses from true conflicts), **safe free-IP recommendation** with SQLite history, multi-VLAN ARP/DHCP import, a **FastAPI web dashboard**, Docker support, and color-coded Excel reporting.

> Coşkunöz Holding BT Sistem ve Altyapı departmanındaki stajda geliştirilen aracın
> (bkz. `staj_surumu/`) geliştirilmiş ve yeniden tasarlanmış sürümüdür.

### Ekran Görüntüsü (Staj Sürümü Arayüzü)
![IP Çakışma Önleyici Arayüzü](docs/staj_surumu_arayuz.jpg)

## Ne işe yarar?

| İhtiyaç | Araçta karşılığı |
|---|---|
| "Bu IP'yi kim kullanıyor, daha önce kim kullandı?" | **IP sorgulama**: IP'nin tüm MAC geçmişi, üretici, hostname, sorumlu |
| "Yeni cihaza statik IP vereceğim, hangisi gerçekten boş?" | **Boş IP bulucu**: son N günde hiç görülmemiş, rezerve edilmemiş ve şu an cevap vermeyen adresler + rezervasyon |
| "Ağda çakışma var mı?" | **ARP taraması** (aktif + pasif dinleme): aynı IP'ye cevap veren tüm MAC'leri ayrı ayrı yakalar |
| "Bu alarm gerçek mi?" | **Rastgele MAC ayrımı**: Android/iOS'un "özel Wi-Fi adresi" kaynaklı sahte çakışmaları *Şüpheli* olarak ayırır; HSRP/VRRP gibi bilinçli paylaşımlar *İzinli* işaretlenebilir |
| "Diğer VLAN'ları da görmek istiyorum" | **İçe aktarma**: Cisco/HP/Aruba `show arp`, Windows/Linux `arp -a`, DHCP kira CSV'si yapıştır, aynı analizden geçsin |
| "Yöneticiye rapor lazım" | Renkli **Excel raporu** (tarama + olaylar) ve envanter dışa aktarımı |
| "İzleme sistemimize bağlayalım" | JSON API (`/api/...`) ve çakışmada `2` dönen CLI çıkış kodu |

## Hızlı başlangıç

### Windows (en kolay yol)
1. Python yoksa: PowerShell ya da cmd'de `winget install Python.Python.3.12`
2. Klasördeki **`IP Cakisma Onleyici.pyw`** dosyasına çift tıklayın. İlk açılışta gerekli paketleri
   kurar (bir kaç dakika), sonra panel tarayıcıda açılır. Kapatmak için paneldeki **Kapat** düğmesi.

Çift tıklama çalışmazsa, klasörde adres çubuğuna `cmd` yazıp:
```bat
py -m pip install --user -e .
py -m ipco.baslat
```

> **Akıllı Uygulama Denetimi (Smart App Control) hakkında:** Windows 11 internetten indirilen
> imzasız `.bat` ve `.exe` dosyalarını engeller. `.pyw` başlatıcı ve `py -m ...` komutları,
> Microsoft imzalı Python yorumlayıcısı üzerinden çalıştığı için engellenmez. GitHub Actions'ın
> ürettiği `.exe`'nin şirketlerde engellenmeden dağıtılabilmesi için kod imzalama sertifikası
> gerekir; kurumsal dağıtımda Linux sunucu + web paneli yöntemi önerilir. `baslat_windows.bat`
> bu denetimin kapalı olduğu bilgisayarlar için duruyor.

> **Npcap hakkında:** Windows'ta kesin çakışma tespiti (ham ARP) için ücretsiz
> [Npcap](https://npcap.com) gerekir. Kurulu değilse araç otomatik olarak *ping + ARP tablosu*
> yöntemine geçer: aktif/boş IP, envanter ve boş IP bulucu çalışır, ancak **aynı anda**
> gerçekleşen çakışmalar görülemez (işletim sisteminin ARP önbelleği IP başına tek MAC tutar).
> Kurumsal ortamda en iyi yöntem aracı bir Linux sunucuda/VM'de çalıştırmaktır.

### Linux sunucu (ekipçe kullanım, önerilen)
```bash
docker compose up -d          # http://SUNUCU_IP:8080  (parolayı docker-compose.yml'de değiştirin)
```
Docker olmadan:
```bash
pip install .
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f "$(which python3)")"   # ya da sudo ile çalıştırın
IPCO_PAROLA=gizli ipco web --host 0.0.0.0 --port 8080
```

### Komut satırı
```bash
ipco tara 192.168.1.0/24              # varsayılan 15 sn dinleme, çakışma varsa çıkış kodu 2
ipco tara 10.0.20.1-200 -s 60 --excel rapor.xlsx
ipco bos-ip 10.0.20.0/24 -n 5 -g 30   # son 30 günde görülmemiş 5 boş IP
ipco ip 10.0.20.45                    # IP geçmişi
ipco oui-guncelle                     # IEEE üretici listesini indir (~35.000 kayıt)
ipco tara 192.168.1.0/24 -y demo      # ağ olmadan demo (sunum için)
```

## Ağ, subnet mask ve VLAN'lar nasıl bulunur?

Kullanıcının mask ya da aralık girmesine gerek yoktur:

1. **Bu bilgisayarın ağı otomatik algılanır.** İşletim sisteminin ağ kartı bilgileri okunur
   (IP, subnet mask, varsayılan gateway); gerçek ağ adresi ve kullanılabilir aralık hesaplanır.
   VirtualBox/VMware/Hyper-V/Docker/VPN gibi sanal kartlar ayrılır, internete çıkılan kart
   "ana ağ" seçilir. `/22`'den büyük ağlarda önce kendi `/24` bloğunuz önerilir.
   Panel açıldığında tarama kutusu bu ağla dolu gelir; komut satırında `ipco tara` aralıksız çalışır.
2. **Diğer VLAN'lar içe aktarılır.** Bir bilgisayar yalnızca bağlı olduğu VLAN'ı doğrudan görebilir
   (ARP, router'dan geçmez). Diğer VLAN'lar için **Ağlar** sayfasına core switch yapılandırması
   (Cisco `interface VlanX`, Aruba/HP `vlan X`, Huawei `Vlanif`) ya da Windows DHCP kapsam listesi
   yapıştırılır; VLAN numarası, adı, ağ adresi, mask ve gateway otomatik çıkarılır.
3. **Diğer VLAN'lardaki cihazlar** router/core switch ARP tablosu ya da DHCP kiraları
   **İçe Aktar** sayfasından yüklenerek envantere ve analize katılır.

```bash
ipco aglar        # algılanan ağlar ve kayıtlı VLAN'lar
ipco tara         # bu bilgisayarın ağını tara
```

## Tarama yöntemleri

| Yöntem | Gereksinim | Çakışma tespiti |
|---|---|---|
| `arp` | Linux: root/`cap_net_raw` · Windows: Npcap | **Kesin**: aynı IP'ye gelen tüm ARP cevapları ayrı ayrı görülür; tarama süresince pasif dinleme aralıklı çakışmaları da yakalar |
| `ping` | Hiçbiri | Yalnızca zaman içindeki MAC değişimi (*MAC değişti* olayı) |
| `ice-aktar` | Router/switch ya da DHCP çıktısı | Tüm VLAN'lar için envanter + MAC değişimi; DHCP kiraları ile ARP'ın uyuşmazlığı çakışma olarak görünür |
| `demo` | Hiçbiri | Benzetim (sunum ve test) |
| `otomatik` | — | Ham paket destekleniyorsa `arp`, değilse `ping` |

## Durumlar ve olaylar

- **Aktif**: tek MAC · **Boş**: cevap yok · **Çakışma**: ≥2 farklı donanım MAC'i
- **Şüpheli**: birden fazla MAC var ama en az biri rastgele (yerel yönetilen) MAC — çoğunlukla aynı telefon
- **İzinli**: yöneticinin onayladığı paylaşım (HSRP/VRRP sanal IP, yük dengeleyici)
- Olaylar: `CAKISMA`, `SUPHELI`, `MAC_DEGISTI` (IP başka cihaza geçti), `YENI_CIHAZ` (envanterde ilk kez görülen MAC). Aynı olay tekrar taramalarda çoğaltılmaz; ekip üyesi notla "çözüldü" işaretler.

## Mimari

```
ipco/
├── core/            # Ağdan bağımsız, birim testli çekirdek
│   ├── ag.py        #   aralık ayrıştırma, MAC normalizasyonu, rastgele MAC tespiti
│   ├── analiz.py    #   gözlem → durum/olay kararı (tek karar noktası)
│   ├── oui.py       #   üretici tespiti (çekirdek liste + IEEE)
│   └── modeller.py
├── tarayicilar/     # Gözlem kaynakları: arp (Scapy), ping, ice_aktar, demo
├── db.py            # SQLite: cihaz, ip_mac_gecmis, tarama, olay, izinli, rezervasyon
├── servis.py        # Tarayıcı + analiz + veritabanını birleştirir
├── rapor.py         # Excel
├── cli.py           # ipco komutu
├── baslat.py        # Windows çift tıklama / .exe giriş noktası
└── web/             # FastAPI + Jinja2 panel, JSON API
```
Tüm kaynaklar ortak `Gozlem(ip, mac, zaman, kaynak)` biçimine çevrilir; karar `core/analiz.py`
içinde tek yerde verilir. Yeni bir kaynak (SNMP, syslog) eklemek yalnızca yeni bir tarayıcı yazmaktır.

## Test
```bash
pip install -e ".[test]"
pytest -q
```
GitHub Actions her değişiklikte testleri Linux ve Windows'ta çalıştırır ve Windows `.exe` üretir.

## Güvenlik notları
- Araç yalnızca **yetkili olduğunuz** ağlarda kullanılmalıdır; ARP taraması kurumsal IDS/NAC'larda görünür.
- Araç **tespit eder, müdahale etmez** (ARP zehirleme / engelleme yapmaz).
- Panel ekipçe açılacaksa `IPCO_PAROLA` ayarlayın ve mümkünse ters vekil (reverse proxy) ile HTTPS kullanın.

## Yol haritası
- SNMP ile switch/router ARP ve MAC tablolarını otomatik okuma (tüm VLAN'lar, switch portu tespiti)
- Syslog dinleyici: Cisco `%IP-4-DUPADDR`, Windows olay 4199 (IP çakışması) gibi kayıtları yakalama
- Zamanlanmış tarama ve e-posta / Microsoft Teams bildirimi
- Kullanıcı rolleri ve denetim kaydı

## Lisans
GNU GPL v3.0 (bkz. `LICENSE`)

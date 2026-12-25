# Bitirme Projesi Rapor Planı

**Başlık önerisi:** Kurumsal Ağlarda ARP Tabanlı IP Çakışması Tespiti ve Rastgele MAC Kaynaklı Yanlış Alarmların Ayrıştırılması

## Bölümler
1. **Giriş** — Problem: statik/DHCP karışık kurumsal ağlarda IP çakışmaları, kesinti ve güvenlik (ARP spoofing ile karışma) riski. Staj deneyimi ve motivasyon.
2. **Kuramsal arka plan** — IPv4 adresleme, ARP (RFC 826), Gratuitous ARP, ARP probe (RFC 5227), DHCP (RFC 2131), OUI ve yerel yönetilen MAC (IEEE 802), MAC rastgeleleştirme (Android 10+, iOS 14+).
3. **Literatür ve mevcut araçlar** — arpwatch, XArp, Nmap, NAC ürünleri (Genian, Cisco ISE), IPAM ürünleri (phpIPAM, NetBox). Karşılaştırma tablosu: kesin tespit, rastgele MAC ayrımı, VLAN kapsamı, kurulum kolaylığı, maliyet.
4. **Gereksinim analizi** — Stajdaki BT ekibinin iş akışları (NAC'ta boş IP atama, çakışma şikayeti inceleme). İşlevsel/işlevsel olmayan gereksinimler.
5. **Tasarım** — Katmanlı mimari, ortak gözlem modeli, karar algoritması (durum_belirle), veritabanı şeması (ER diyagramı), olay yaşam döngüsü.
6. **Uygulama** — Staj sürümünden (tek dosya, Windows + Kali SSH) bu sürüme geçiş, karşılaşılan sorunlar (Windows ARP önbelleği, Npcap, TLS inspection).
7. **Deney ve bulgular**
   - Ortam: VirtualBox/GNS3'te aynı L2 ağda 4–6 VM, biri bilinçli olarak çakışan IP ile.
   - Senaryolar: (a) sürekli çakışma, (b) aralıklı çakışma (cihaz her X sn'de bir açılır), (c) rastgele MAC ile yeniden bağlanan telefon, (d) HSRP/VRRP.
   - Ölçütler: tespit oranı, yanlış alarm oranı, tespit süresi; dinleme süresine (5/15/30/60 sn) göre grafik.
   - Karşılaştırma: `ping` yöntemi vs `arp` yöntemi vs arpwatch.
8. **Sonuç ve gelecek çalışmalar** — SNMP, syslog, otomatik bildirim, NAC entegrasyonu.

## Ekler
Kullanım kılavuzu (README), API listesi, test çıktıları, ekran görüntüleri.

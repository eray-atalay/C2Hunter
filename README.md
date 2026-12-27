# C2Hunter — Modüler C2 Altyapı Avcılığı (Threat Hunting) Aracı

**C2Hunter**, internete açık aktif Command & Control (C2) sunucularını (Cobalt Strike, Sliver, Mythic vb.) pasif OSINT verileri, otomatik HTTP hash pivoting, çoklu sinyal güven skorlaması, tehdit istihbaratı zenginleştirmesi ve çevrimdışı PCAP analizi kullanarak tespit eden modüler bir **Go CLI** aracıdır.

> **Pasif-Varsayılan (Passive-by-Default) OpSec Prensibi:** C2Hunter varsayılan olarak hedef IP adreslerine hiçbir aktif paket veya tarama göndermez. Aktif Nmap NSE modülü yalnızca açık bayraklar ve onay mekanizmasıyla çalışır.

---

## Özellikler

- **Koddan Bağımsız YAML İmzaları (`signatures/`):** JARM hash'leri, varsayılan SSL sertifikaları/seri numaraları, Cobalt Strike Watermark ID'leri, HTTP yanıt hash'leri, HASSH parmak izleri ve şüpheli ISP kuralları.
- **Eşzamanlı Pasif Toplayıcılar:** Worker pool + rate limiter ile **Shodan** ve **GreyNoise (HASSH)** sorguları.
- **Otomatik HTTP Hash Pivoting:** Doğrulanmış C2 bulgularından benzersiz `http.headers_hash` ve sıfır olmayan `http.html_hash` değerlerini çıkarır; `product:` filtresini kaldırarak gizli/etiketlenmemiş C2 sunucularını keşfeder.
- **Çoklu Sinyal Korelasyonu & False Positive Koruması:** Tek bir sinyale bakarak kesin C2 etiketi basmaz; aynı IP üzerindeki bağımsız kuralları tekilleştirip ağırlıklı **Güven Skoru (Confidence Score)** üretir.
- **Tehdit İstihbaratı Zenginleştirme:** **VirusTotal**, **AbuseIPDB** ve **GreyNoise** itibar sorguları; dış kaynaklarda henüz zararlı görünmeyen yüksek skorlu bulguları `Yeni Keşfedilen / Potansiyel C2` olarak işaretler.
- **Saf Go PCAP Analizörü (CGO / libpcap gerektirmez):** `.pcap` dosyalarından GREASE filtreli **JA3 / JA3S** hesaplama ve Cobalt Strike **DNS `0.0.0.0`** beacon anomalisi tespiti.
- **OpSec Korumalı Aktif Tarama:** `--active-scan`, `--i-accept-opsec-risk`, `/24` alt ağ sınırı ve `--proxy` desteğiyle izole Nmap `grab_beacon_config.nse` entegrasyonu.
- **Çoklu Rapor Formatı:** JSON, Markdown ve SIEM/tablo uyumlu CSV çıktıları.

---

## Dizin Yapısı

```text
C2Hunter/
├── cmd/c2hunter/            # Cobra CLI giriş noktası (scan, pivot, enrich, pcap-analyze)
├── config/
│   └── config.example.yaml  # Yapılandırma şablonu (config.yaml .gitignore içindedir)
├── signatures/              # Güncellenebilir YAML imza kuralları
│   ├── jarm.yaml
│   ├── ssl.yaml
│   ├── watermarks.yaml
│   ├── http.yaml
│   ├── hassh.yaml
│   └── isp.yaml
├── internal/
│   ├── config/              # YAML + ortam değişkeni yapılandırma yükleyici
│   ├── models/              # Host, Signature, Signal, Finding, Enrichment, Report
│   ├── signatures/          # YAML imza yükleyici ve doğrulayıcı
│   ├── collectors/          # Shodan & GreyNoise pasif API istemcileri
│   ├── pivoting/            # http.headers_hash & http.html_hash otomatik iz sürme
│   ├── correlator/          # Çoklu sinyal birleştirme ve Güven Skoru motoru
│   ├── enricher/            # VirusTotal, AbuseIPDB & GreyNoise zenginleştirici
│   ├── network/             # Saf Go PCAP (JA3/JA3S, DNS 0.0.0.0) & OpSec Nmap NSE
│   └── reporter/            # JSON, Markdown ve CSV rapor üreticisi
└── go.mod
```

---

## Kurulum ve Derleme

Gereksinim: **Go 1.22+**

```powershell
# Bağımlılıkları indir ve derle
go build -o c2hunter.exe ./cmd/c2hunter

# Birim testlerini çalıştır
go test -v ./...
```

---

## Yapılandırma

1. `config/config.example.yaml` dosyasını `config/config.yaml` olarak kopyalayıp API anahtarlarınızı girin **veya** doğrudan ortam değişkenlerini kullanın (ortam değişkenleri YAML değerlerini ezer):

```powershell
$env:SHODAN_API_KEY     = "your-shodan-key"
$env:GREYNOISE_API_KEY  = "your-greynoise-key"
$env:VIRUSTOTAL_API_KEY = "your-virustotal-key"
$env:ABUSEIPDB_API_KEY  = "your-abuseipdb-key"
```

---

## Kullanım Örnekleri

### 1. Pasif Tarama (`scan`)
```powershell
# API çağrısı yapmadan yapılandırma ve imzaları doğrula
.\c2hunter.exe scan --dry-run

# Shodan (+ tanımlıysa GreyNoise HASSH) ile pasif tarama ve JSON/MD/CSV raporlama
.\c2hunter.exe scan --output reports --format all

# Tek komutta: Pasif Tarama + Otomatik HTTP Pivoting + TI Zenginleştirme
.\c2hunter.exe scan --pivot --enrich --workers 4 --max-pages 1 --output reports --format all
```

### 2. Otomatik Pivoting (`pivot`)
Mevcut bir tarama JSON raporundan benzersiz `http.headers_hash` ve sıfır olmayan `http.html_hash` değerlerini ayıklayarak gizli C2 IP'lerini arar:

```powershell
# Üretilecek pivot sorgularını önizle (API çağrısı yapmaz)
.\c2hunter.exe pivot --input reports\c2hunter-20261227-120000.json --dry-run

# Pivot sorgularını çalıştır ve yeni keşfedilen C2'leri raporla
.\c2hunter.exe pivot --input reports\c2hunter-20261227-120000.json --min-seed-score 50 --output reports --format all
```

### 3. Tehdit İstihbaratı Zenginleştirme (`enrich`)
```powershell
.\c2hunter.exe enrich --input reports\c2hunter-20261227-120000.json --output reports --format all
```

### 4. Çevrimdışı PCAP Analizi ve OpSec Korumalı Nmap NSE (`pcap-analyze`)
```powershell
# Tamamen pasif PCAP analizi (JA3/JA3S + DNS 0.0.0.0 anomalileri)
.\c2hunter.exe pcap-analyze --pcap capture.pcap --output reports --format all

# OpSec onaylı, proxy üzerinden Nmap NSE komut doğrulaması (dry-run)
.\c2hunter.exe pcap-analyze `
  --active-scan `
  --i-accept-opsec-risk `
  --targets 203.0.113.50 `
  --proxy socks4://127.0.0.1:9050 `
  --nse-script grab_beacon_config.nse `
  --dry-run
```

---

## Güven Skoru (Confidence Scoring) Mantığı

| Puan | Sinyal Tipi |
|---:|---|
| **+50** | Bilinen Cobalt Strike Watermark ID (`0`, `987654321`, `305419896`, `1359593325`, `1580103814`) veya `product:"Cobalt Strike Beacon"` |
| **+30** | JARM eşleşmesi (Cobalt Strike, Sliver, Mythic), SSL Serial `146473198`, varsayılan SSL Subject, GreyNoise HASSH veya PCAP JA3/JA3S / DNS `0.0.0.0` |
| **+25** | Otomatik HTTP Hash Pivot eşleşmesi (`headers_hash` / `html_hash`) |
| **+15** | `port:50050` + boş `html_hash:0`, varsayılan HTTP HTML hash veya şüpheli ISP üzerinde 443 portu |

**False Positive Koruması:**
- **Critical (`>= 80` ve en az 2 sinyal):** `Confirmed C2 (Multi-Signal)`
- **High (`>= 60` ve en az 2 sinyal):** `High-Confidence C2`
- **Medium (`>= 30` veya tekil sinyal):** `Potential C2 (Single Signal - Needs Corroboration)`
- **Low (`< 30`):** `Low-Confidence / Possible False Positive`

---

## Yeni İmza Ekleme

`signatures/` altındaki herhangi bir YAML dosyasına (veya yeni bir `.yaml` dosyasına) kural eklemeniz yeterlidir; kod değişikliği gerekmez:

```yaml
category: jarm
signatures:
  - id: jarm-custom-c2
    name: Custom C2 JARM Fingerprint
    source: shodan
    query: 'ssl.jarm:<62-char-jarm-hash>'
    match_value: "<62-char-jarm-hash>"
    score: 30
    c2_family: CustomC2
    tags: [jarm, custom]
```

---

## Yasal ve OpSec Uyarısı

Bu araç yalnızca **savunma amaçlı tehdit avcılığı (Threat Hunting)**, tehdit istihbaratı araştırması ve yetkili güvenlik operasyonları için geliştirilmiştir. `--active-scan` özelliği yalnızca yasal yetkinizin bulunduğu hedeflerde ve uygun OpSec izolasyonuyla kullanılmalıdır.

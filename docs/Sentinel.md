# Sentinel — Rust Security Toolkit

> **Tagline:** Know Your Security.  
> **Language:** Rust  
> **Project Type:** Modular Security Toolkit / CLI  
> **Current Version:** v1.0.0  
> **Status:** In Development  
> **License:** MIT

---

## 1. Project Overview

Sentinel, web uygulamalarının temel güvenlik yapılandırmalarını analiz etmek ve geliştiricilere anlaşılır güvenlik raporları sunmak amacıyla geliştirilen modüler bir Rust Security Toolkit projesidir.

Temel hedef, güvenlik kontrollerini tek bir CLI aracı altında toplamak ve ilerleyen sürümlerde genişletilebilir bir modül sistemi oluşturmaktır.

### Fark Yaratan Nokta

Piyasada header ve TLS kontrolü yapan birçok araç var (securityheaders.com, Mozilla Observatory, testssl.sh, sslyze, nuclei). Sentinel'in farkı sadece "Rust ile yazıldı" olması değildir. Fark şudur:

> Her bulgu üç şeyi söylemeli: **Ne eksik?** → **Neden önemli?** → **Nasıl düzeltilir?** (kopyalanıp yapıştırılabilir örnek satırla birlikte)

Bu üçlü, her `Finding` (bulgu) modelinin zorunlu alanıdır.

### Core Principles

- Clear Security Reports (açıklayan, çözüm gösteren raporlar)

- Modular Architecture (modül sistemi baştan vardır)

- Memory Safety

- Developer Friendly

- Justified Dependencies (her bağımlılığın bir gerekçesi olmalı)

- Performance

---

## 2. Technology Stack

|Technology|Purpose|Ne zaman|
|---|---|---|
|Rust|Core development|v0.1|
|Clap|CLI argument parsing|v0.1|
|Thiserror|Hata türleri|v0.1|
|Serde|Serialization|v0.1|
|Tracing|Logging|v0.1|
|Tokio|Async runtime|v0.2|
|Reqwest (rustls)|HTTP client (v0.13)|v0.2|
|Owo-colors|Renkli terminal çıktısı|v0.2|
|Async-trait|`dyn Check` içinde async fonksiyon (TLS kontrolü için)|v0.2|
|Url|URL ayrıştırma ve doğrulama|v0.2|
|Enable-ansi-support|Eski Windows konsollarında renkler (yalnızca Windows)|v0.2|
|Tokio-rustls|TLS el sıkışması, sertifikaya erişim|v0.3|
|X509-parser|Sertifika alanlarını okuma|v0.3|
|Rustls-platform-verifier|Sertifikanın güvenilir olup olmadığını işletim sisteminin sertifika deposuna sormak (`reqwest` ile aynı kontrol)|v0.3|
|Rcgen (yalnızca test)|TLS testleri için geçici sertifika üretmek|v0.3|
|Serde JSON|JSON raporları|v0.4|

**Not:** `reqwest` tek başına sertifikanın içini (kim verdi, ne zaman bitiyor) göstermez. Bu yüzden TLS aşamasında `tokio-rustls` ve `x509-parser` eklenir. Bu, "gereksiz bağımlılık" değil, gerekçeli bağımlılıktır.

**Bilinçli olarak dışarıda bırakılanlar:** Ratatui (bkz. Future Ideas). Renkli çıktı için hafif bir paket yeterlidir.

---

## 3. Project Architecture

```
sentinel/
├── Cargo.toml
├── README.md
├── LICENSE
├── .gitignore
├── .github/
│   └── dependabot.yml
│
├── src/
│   ├── main.rs
│   ├── cli/
│   │   ├── mod.rs
│   │   └── commands.rs
│   │
│   ├── core/
│   │   ├── mod.rs
│   │   ├── check.rs        # Check trait (her kontrolün ortak arayüzü)
│   │   ├── context.rs      # ScanContext, HttpResponse (kontrollerin okuduğu veri)
│   │   ├── finding.rs      # Finding, Severity (ortak sonuç modeli)
│   │   ├── target.rs       # Doğrulanmış hedef URL
│   │   ├── engine.rs       # Kontrolleri çalıştırır, her kontrolün sonucunu tutar
│   │   └── error.rs        # SentinelError (thiserror)
│   │
│   ├── checks/
│   │   ├── mod.rs          # Varsayılan kontrol listesi
│   │   ├── http.rs         # https-redirect, http-status
│   │   ├── headers.rs      # 6 güvenlik header'ı (her biri küçük bir fonksiyon)
│   │   └── tls.rs          # sertifika kontrolü
│   │
│   ├── http/
│   │   ├── mod.rs
│   │   └── client.rs       # Timeout, redirect, rate limit
│   │
│   ├── reports/
│   │   ├── mod.rs
│   │   ├── terminal.rs     # Renkli terminal raporu
│   │   ├── json.rs         # JSON raporu
│   │   └── summary.rs      # Özet sayıları ve bulgu sıralaması (ortak)
│   │
│   └── config/
│       ├── mod.rs
│       └── settings.rs     # Varsayılan tarama ayarları
│
├── tests/
└── docs/
```

_Bu yapı başlangıç hedefidir; geliştirme ilerledikçe yeniden düzenlenebilir._

### Ana Fikir: Check Trait'i

Her güvenlik kontrolü aynı arayüzü uygular. Motor, kontrollerin içinde ne olduğunu bilmez; sadece çalıştırır.

```rust
// Gerçek hali: src/core/check.rs
#[async_trait]
pub trait Check: Send + Sync {
    fn name(&self) -> &'static str;
    async fn run(&self, ctx: &ScanContext) -> Result<Vec<Finding>, SentinelError>;
}

// Kontroller isteği kendileri atmaz; HTTP isteğini tarama başında bir kez yapılır
// ve sonuç ScanContext içinde kontrollere verilir.
pub struct ScanContext {
    pub target: Target,
    pub response: HttpResponse,
}

pub struct Finding {
    pub check: String,
    pub severity: Severity,  // Info / Low / Medium / High
    pub title: String,       // Ne eksik?
    pub why: String,         // Neden önemli?
    pub fix: String,         // Nasıl düzeltilir?
}
```

Bu iki yapı (`Check` ve `Finding`) en başta kurulur. Header kontrolleri, TLS kontrolü ve sonraki her şey bunların üzerine yazılır. Böylece modüler motor sonradan "eklenen" bir şey değil, temeldir.

---

## 4. Development Roadmap

## Phase 1 — Foundation

**Version: v0.1.0**

Amaç: Projenin iskeletini ve ortak kurallarını (trait + sonuç modeli) oluşturmak.

- Cargo projesini oluştur.
- GitHub repository oluştur.
- Cargo.toml bağımlılıklarını yapılandır (sadece v0.1 sütunundakiler).
- CLI giriş noktasını oluştur.
- Clap ile komut satırı argümanlarını tanımla (`sentinel scan <url>` iskeleti).
- `SentinelError` ile temel hata yönetimini oluştur.
- `Finding` ve `Severity` modelini tasarla.
- `Check` trait'ini tasarla.
- Tracing ile temel loglamayı kur.
- İlk terminal çıktısını hazırla.
- README.md oluştur.

**Release Goal:** Sentinel terminal üzerinden çalışmalı; sahte (dummy) bir kontrolü `Check` trait'i üzerinden çalıştırıp bir `Finding` basabilmeli.

## Phase 2 — HTTP Scanner + Security Headers (İlk Kullanılabilir Sürüm)

**Version: v0.2.0**

Amaç: `sentinel scan https://site.com` komutunun gerçekten işe yarar bir rapor üretmesi.

HTTP altyapısı:

- Tokio ve Reqwest entegrasyonu.
- URL doğrulama sistemi.
- HTTP response analizi (status code).
- Redirect analizi.
- Connection timeout yönetimi.
- HTTP hata yönetimi.
- Rate limiting (varsayılan olarak temkinli: istekler arasında 500 ms bekleme).
- Yalnızca aynı siteye giden redirect'ler takip edilir (`www` farkı sayılmaz). Başka host'a giden redirect takip edilmez, raporda belirtilir; çünkü kullanıcı yalnızca yazdığı host için izinlidir.
- Tarama başlamadan önce izin uyarısı gösterme ("Yalnızca sahibi olduğun veya izin aldığın sistemleri tara").

Security header kontrolleri (her biri bir `Check`):

- Strict-Transport-Security
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy
- Eksik header tespiti.
- Sonuçları önem seviyesine göre sınıflandırma.

Rapor:

- Renkli terminal çıktısı.
- Her bulguda: ne eksik, neden önemli, nasıl düzeltilir.

**Release Goal:** Kullanıcının izinli olarak belirttiği bir hedefe istek gönderip header'larını analiz eden, açıklamalı ve renkli rapor veren çalışan bir araç.

## Phase 3 — TLS Analysis

**Version: v0.3.0**

Amaç: TLS yapılandırması hakkında anlaşılır bilgiler sunmak.

- HTTPS kontrolü (site HTTP'de mi kalıyor, HTTPS'e yönleniyor mu).
- `tokio-rustls` ile bağlantı kurup sertifikayı alma.
- `x509-parser` ile sertifika bilgilerini inceleme (veren, konu, tarihler).
- Sertifika geçerlilik kontrolü.
- Sertifika süresi kontrolü (bitmeye yakınsa uyarı).
- Sertifika doğrulama hatalarını raporlama.
- TLS kontrolü de bir `Check` olarak yazılır.

**Uygulama notları (v0.3.0):**

- Tek bağlantı yeterli: doğrulayıcı sertifikayı reddetmez ama işletim sisteminin kararını not eder. Böylece süresi dolmuş, kendi imzalı veya yanlış isimli sertifikanın da içi okunur.
- Sertifika sağlıklıysa kontrol sessiz geçer (PASS). Bir sorun varsa, ilk sertifika bulgusunun açıklamasına kime verildiği, kimin verdiği ve tarihler de eklenir (v0.6.1: eskiden ayrı bir INFO bulgusuydu).
- Süre uyarısı: 30 gün veya daha az kala MEDIUM, 7 gün veya daha az kala HIGH. Süresi dolmuşsa veya henüz başlamamışsa HIGH.
- Bağlantı kurulamazsa veya el sıkışma başarısız olursa bu hata değil `Finding` olarak döner, böylece tarama yarıda kesilmez.
- Sayfa sertifika yüzünden hiç yüklenemezse (`reqwest` reddeder), CLI TLS kontrolünü tek başına çalıştırıp nedeni gösterir.
- Testler: tarih hesapları saf birim testlerle, bağlantı senaryoları yerel bir TLS sunucusuyla (internet gerekmez) sınanır.

**Release Goal:** TLS yapılandırması hakkında anlaşılır sonuçlar sunabilmek.

## Phase 4 — Reporting System

**Version: v0.4.0**

Amaç: Tarama sonuçlarını dışarı aktarabilmek.

- `Finding` modeli zaten ortak olduğu için JSON'a çevirmek kolaydır.
- JSON raporlama (Serde JSON).
- Özet rapor sistemi (kaç High, kaç Medium vb.).
- Warning ve Error sınıflandırması.
- Tarama zamanını ve hedefi rapora kaydetme.
- Rapor dosyası oluşturma (`--output report.json`).

**Uygulama notları (v0.4.0):**

- `--output report.json` JSON raporu yazar; terminal raporu yine basılır. Var olan dosyanın üzerine yazılır.
- Rapor: sürüm, hedef, tarama zamanı (UTC, RFC 3339), yanıt bilgisi, özet (High/Medium/Low/Info sayıları), çalışan kontroller, bulgular (en ciddi önce) ve `errors`.
- Warning/Error ayrımı: `findings` hedefteki güvenlik sorunlarıdır (ciddiyet zaten `Severity` ile belirtilir). `errors` taramanın kendisindeki sorunlardır (sayfa yüklenemedi, kontrol çalışamadı). `errors` boşsa tarama eksiksiz bitmiştir.
- Tarama başarısız olsa da rapor yazılır (`response: null`, `errors` dolu). Rapor yazılamazsa asıl hata gizlenmez.
- Tarih biçimi için ayrı bir kütüphane eklenmedi, tek fonksiyon yeterli.
- Terminal ve JSON aynı özet ve sıralama kodunu kullanır (`reports/summary.rs`), böylece sayılar birbirinden ayrılmaz.

**Release Goal:** Tarama sonuçlarını JSON olarak kaydedebilmek.

## Phase 5 — Modular Engine

**Version: v0.5.0**

Amaç: Baştan var olan modül yapısını kullanıcıya açmak ve olgunlaştırmak.

- Kontrol kayıt sistemini (`registry`) tamamlama.
- Kontrolleri etkinleştirme/devre dışı bırakma (`--only`, `--skip`).
- Kontrol bazlı sonuç yönetimi.
- Kontrol bağımlılıklarını yönetme (örn. TLS kontrolü HTTPS gerektirir).
- Yeni kontrol eklemeyi kolaylaştırma ve bunu `docs/` içinde anlatma.

**Uygulama notları (v0.5.0):**

- Kayıt: `checks::registry()` tüm kontrolleri bilir, yeni kontrol için tek satır eklenir. `checks::select()` `--only` ve `--skip` ile seçim yapar. Bilinmeyen isim, geçerli isimleri listeleyen bir hatadır ve hedefe istek atılmadan önce yakalanır.
- `--only` ve `--skip` birlikte kullanılamaz. Virgülle ayrılır, büyük/küçük harf fark etmez, çalışma sırası her zaman kayıt sırasıdır. Her kontrol elenirse hata verir. Grup desteği yok, yalnızca tek tek isimler.
- Her kontrolün sonucu ayrı tutulur: `Ran`, `Skipped(neden)`, `Failed(neden)`. Hata veren kontrol artık taramayı durdurmaz, diğerleri çalışır. Hata verenler olursa tarama "eksik" sayılır ve program hata koduyla çıkar. Atlanan kontrol PASS ya da FAIL sayılmaz, raporda SKIP olarak görünür.
- Bağımlılık: `Check::needs()` ya `Needs::Page` (varsayılan) ya `Needs::Nothing` döner. Sayfa yüklenemediyse (`ScanContext.response` boştur) sayfa isteyen kontroller atlanır. TLS kontrolü `Nothing` olduğu için çalışır. Eski `tls_only` özel yolu kalktı. Sayfa yalnızca bağlantı hatasında (bozuk sertifika gibi) yüklenemediyse tarama sayfasız devam eder; zaman aşımı gibi hatalarda başka bir şey denenmez.
- Planda "TLS HTTPS gerektirir" örneği vardı, ama TLS kontrolü `http://` hedeflerinde de 443'ü dener. Bu yüzden "HTTPS gerekli" gibi bir şart eklenmedi; sadece "sayfa gerekli / gerekmez" ayrımı var.
- JSON: `checks` girdilerinde `status` ve `reason`, `errors` girdilerinde `check` alanı eklendi.
- Rehber: `docs/adding-a-check.md`. İçindeki örnek kod derlenip testleri çalıştırılarak doğrulandı.

**Release Goal:** Yeni güvenlik kontrolleri ana motoru değiştirmeden eklenebilmeli. (Bu zaten v0.1'den beri hedeflenen yapıdır; burada sadece cilalanır.)

## Phase 6 — Testing & Optimization

**Version: v0.6.0**

Amaç: Stabilite ve performans.

- Unit testler (her `Check` ayrı test edilir).
- Integration testler (yerel sahte sunucu ile).
- Hata senaryoları.
- Timeout testleri.
- Bellek kullanımını inceleme.
- Gereksiz bağımlılıkları kaldırma.
- Kod kalitesi kontrolleri.
- Clippy ve Rustfmt.

**Uygulama notları (v0.6.0):**

- Unit testler: her kontrol (`https-redirect`, `http-status`, 6 başlık kontrolü, `tls`) ayrı test edilir; motor, kayıt/seçim, rapor, ayarlar ve renk kuralları için de testler var. Toplam 55 unit test.
- Integration testler (`tests/cli.rs`, 19 test): gerçek `sentinel` programı, kendi makinedeki sahte bir web sunucusuna karşı çalıştırılır; internet gerekmez. Kapsam: temiz site, eksik başlıklar, yönlendirmeler (başka host, aynı host, döngü), 500 ms bekleme, zaman aşımı, kapalı port, çözülemeyen host, hatalı hedef ve bayraklar, `--only`/`--skip`, JSON raporu (başarılı ve başarısız tarama), yazılamayan rapor yolu, `--help`.
- Testlerin gerçekten bir şey yakaladığı, koda bilerek hata sokularak doğrulandı: bekleme süresi sıfırlanınca ve gövde indirilmeye başlanınca ilgili testler kırmızıya döndü.
- Zaman aşımı: ilk bayt gelmeyen sunucu `--timeout` süresinde bırakılır. Başlıkları gönderip gövdeyi hiç göndermeyen sunucuda tarama beklemez.
- Bellek: ölçüldü (Linux, release). Tarama en fazla yaklaşık 6,5 MB kullanıyor; 500 MB'lık bir gövde sunulsa bile aynı. Sebep: yalnızca yanıt başlıkları okunuyor, gövde hiç indirilmiyor. Bunu bir integration test de korur.
- Bağımlılıklar: hepsinin kullanıldığı kontrol edildi. `owo-colors`'ın `supports-colors` özelliği kaldırıldı (iki ayrı renk-algılama kütüphanesi getiriyordu); renk kuralı (`NO_COLOR`, `FORCE_COLOR`, `TERM=dumb`, terminal mi) artık `reports/terminal.rs` içinde ve testli. Ağaçtaki paket sayısı 179'dan 175'e indi. `tracing-subscriber`'ın varsayılan özellikleri bilerek bırakıldı: `tracing-log` kaldırılırsa `RUST_LOG=debug` ile rustls günlükleri kaybolur, kazanç ise ihmal edilebilir.
- Release profili: `lto = "thin"`, `codegen-units = 1`, `strip = true`. Program 9,4 MB'tan 6,8 MB'a indi. Derleme süresi yaklaşık 4 dakika (çoğu `aws-lc-sys`'ten).
- Kod kalitesi: `cargo fmt --check` ve `cargo clippy --all-targets -- -D warnings` temiz. `.github/workflows/ci.yml` bunları ve testleri her push ve pull request'te çalıştırır.
- Not: `src/checks/demo.rs` v0.1'den kalma, hiçbir yerden çağrılmıyor; dokunulmadı.

**Gerçek siteler üzerinde deneme ve v0.6.1 düzeltmeleri:**

Sürüm gerçek sitelerde denendi (`self-signed.badssl.com`, `wrong.host.badssl.com`, kendi siteleri). Sonuçlar doğruydu, ama üç şey düzeltildi:

- `https-redirect`, `https://` adresinde yalnızca verilen adresin yönlendirme zincirine bakıyordu; bu yüzden PASS, `http://` adresinin https'e yönlendiğini kanıtlamıyordu. Artık `https://` hedeflerinde aynı host'un düz `http://` adresi de denenir (yol ve sorgu atılır, yalnızca varsayılan port). Port 80 kapalıysa host yalnızca HTTPS konuşuyordur ve bu bir bulgu değildir. Bu, "kontroller istek atmaz" kuralının TLS'ten sonraki ikinci istisnasıdır; istek 500 ms bekleme kuralına uyar.
- Sertifika bilgisi ayrı bir INFO bulgusu olarak "nothing to fix here" diyerek görünüyordu ve kontrolü gereksiz yere FAIL gösteriyordu. Artık bilgi ilk sertifika bulgusunun içinde.
- Bağlantı hatası mesajı kısaltıldı: yalnızca en derindeki neden gösterilir (örneğin `invalid peer certificate: UnknownIssuer`). Adres zaten mesajın başında yazıyor.

**v0.6.2 (Windows'ta gerçek sitede bulunan takılma):**

`expired.badssl.com` taramasında aynı sertifika bazen 2,5 saniyede doğru raporlanıyor, bazen de takılıp zaman aşımına uğruyordu (`curl` ise anında "süresi dolmuş" diyordu). En olası neden: Windows'un sertifika kontrolü bazen yavaş (örneğin ağdan iptal bilgisi sorgularken). Bu tahmin kanıtlanmadı; düzeltme, nedenden bağımsız olarak takılmanın hiçbir şeyi gizlememesini sağlıyor:

- TLS kontrolü iki adıma ayrıldı. 1) Okuma: el sıkışma işletim sistemine hiçbir şey sormadan biter ve sertifika zinciri alınır. 2) Yargılama: zincir, ayrı bir iş parçacığında ve kendi süre sınırıyla (bağlantı süresi, varsayılan 5 sn) işletim sisteminin güven kontrolüne verilir. Yetişmezse "Could not tell in time whether the certificate is trusted" (LOW) bulgusu çıkar; tarihler ve süre dolumu kendi kodumuzla okunduğu için yine raporlanır.
- İş parçacığı için `spawn_blocking` yerine düz `std::thread` kullanıldı: engellenmiş bir çağrı iptal edilemez ve çalışma zamanı program kapanırken onu beklerdi.
- Sayfa `https://` adresinde zaman aşımına uğrarsa TLS kontrolü yine çalışır (bağlantı hatasında zaten çalışıyordu). Sayfa kontrolleri `SKIP` olur.
- Zaman aşımı mesajı artık "while connecting" veya "while waiting for the response" der. Bağlantı süresi ile toplam süre eşitken (`--timeout 5` veya daha az) hangisinin önce bittiği belirsiz olabilir; varsayılan ayarlarda doğrudur.
- Sertifika konu adı: eski CA'lar `*.example.com` gibi isimleri TeletexString olarak saklıyor. Okunamayınca tam isim basılıyordu (`OU=..., CN=...`); artık yalnızca ortak ad görünür.
- Yeni testler: yavaş sistem kontrolünde süre dolumunun yine bulunması, süre sınırı yardımcısı, eski usul isimler ve takılan bağlantı kurulumunda TLS kontrolünün çalışması (entegrasyon).

**Release Goal:** Stabil ve güvenilir bir sürüm adayı.

## Phase 7 — Stable Release

**Version: v1.0.0**

- README son düzenlemeleri.
- Kurulum dokümantasyonu.
- Kullanım örnekleri.
- CLI yardım ekranı.
- Lisans kontrolü.
- GitHub Releases.
- İlk stabil sürüm.

**Uygulama notları (v1.0.0):**

- README baştan yazıldı: kurulum (hazır program ya da kaynaktan, gereken Rust sürümü ve C derleyicisi), hızlı başlangıç, seçenekler, kontrol tablosu, sonucu okuma (PASS/FAIL/SKIP/ERROR ve çıkış kodları), JSON raporu, "ne gönderir, ne gizler" ve kararlılık sözü.
- Yardım ekranı: `sentinel scan --help` artık tüm kontrol adlarını, örnekleri ve çıkış kodlarını gösterir. Bir test, kayıttaki her kontrolün bu listede olmasını zorunlu kılar.
- Lisans kontrolü: Sentinel MIT. 208 bağımlılığın hepsi izin verici lisanslı (MIT, Apache-2.0, ISC, BSD, Zlib, Unicode, CC0, Unlicense, CDLA-Permissive). `r-efi` yalnızca bir seçenek olarak LGPL sunuyor, MIT/Apache ile de alınabiliyor. Liste `THIRD_PARTY_LICENSES.md` içinde (yalnızca liste; lisans metinlerinin kendisi her paketin kaynağında).
- Minimum Rust sürümü: 1.88 (bağımlılıkların istediği en yüksek sürüm; 1.89 ve 1.91 ile derlendiği denendi, 1.85 reddediliyor). `Cargo.toml`'da `rust-version` olarak yazıldı.
- GitHub Releases: `.github/workflows/release.yml`, `v*` etiketi gönderilince Windows, Linux ve macOS için testleri çalıştırır, programı derler, `.zip` paketler (program, LICENSE, README, THIRD_PARTY_LICENSES, CHANGELOG), `SHA256SUMS.txt` üretir ve yayınlar. Etiket `Cargo.toml` sürümüyle uyuşmuyorsa durur. Tire içeren etiket (`v1.0.0-rc.1`) ön sürüm olur. Bu iş akışı GitHub'da henüz denenmedi; önce bir `-rc.1` etiketiyle denenmesi önerilir.
- `CHANGELOG.md`: v0.1.0'dan v1.0.0'a sürüm notları.
- Kararlılık sözü (README): 1.x içinde komut satırı seçenekleri, çıkış kodları, kontrol adları ve JSON raporunun düzeni (`schema_version: 1`) uyumlu kalır. Yeni kontroller eklenebilir.

**Güvenlik ve etik maddelerinin gözden geçirilmesi (bölüm 5):**

| Madde | Durum |
|---|---|
| Yetkisiz tarama yapılmamalı | Araç yalnızca yazılan adresi tarar, başka host'a yönlendirmeyi izlemez. İzin kullanıcının sorumluluğu; README ve yardım ekranı bunu söyler. |
| Tarama istekleri kontrollü olmalı | Evet: en çok 5 yönlendirme, zaman aşımları, gövde indirilmez (testle korunur). |
| Rate limiting uygulanmalı | Evet: aynı host'a istekler arasında 500 ms (TLS bağlantısı ve `http://` sınaması dahil). |
| Tarama başlamadan önce izin uyarısı gösterilmeli | Evet (standart hataya yazılır, raporu kirletmez). Hatalı `--only` adı gibi tarama hiç başlamadan biten durumlarda gösterilmez. |
| Hassas veriler raporlarda maskelenmeli | v1.0.0'da yapıldı. Daha önce adresteki `?token=...` terminale, JSON raporuna ve hata mesajlarına olduğu gibi çıkıyordu. Artık sorgu değerleri, parça (`#...`) ve kullanıcı adı/parola gizlenir. Sınır: yolun içindeki sırlar (`/reset/abc123`) tanınamaz. |
| Kullanıcıya yapılan kontroller açıkça gösterilmeli | Evet: her taramada "Checks" listesi; atlanan ve hata veren kontroller nedeniyle görünür. |
| Varsayılan ayarlar güvenli olmalı | Evet: 10 sn zaman aşımı, 5 sn bağlantı, 5 yönlendirme, 500 ms bekleme. |

**Release Goal:** Sentinel v1.0.0 public release.

---

# 5. Security & Ethics

Sentinel yalnızca kullanıcının sahip olduğu veya açıkça test izni aldığı sistemlerde kullanılmalıdır.

- Yetkisiz tarama yapılmamalı.
- Tarama istekleri kontrollü olmalı.
- Rate limiting uygulanmalı.
- Tarama başlamadan önce izin uyarısı gösterilmeli.
- Hassas veriler raporlarda maskelenmeli.
- Kullanıcıya yapılan kontroller açıkça gösterilmeli.
- Varsayılan ayarlar güvenli olmalı.

---

# 6. Future Ideas

v1.0 sonrasına bırakılan özellikler:

- **Configuration Analyzer (ayrı iş):** Yerel projelerde yapılandırma dosyalarını inceleme (hassas veri kalıpları, hardcoded secret uyarıları, güvensiz varsayılanlar, yanlış pozitifleri azaltma, hassas değerleri maskeleme). Bu, "uzaktaki siteyi tara" işinden farklıdır; "yerel dosyalarda ara" işidir. v1.0 sonrasında ya yeni bir `Check` grubu olarak eklenir ya da ayrı bir araç olarak yapılır.
- Terminal UI (Ratatui): Canlı ilerleme ekranı, modül durumları, dashboard. Yalnızca gerçekten canlı bir ekrana ihtiyaç duyulursa.
- HTML report generation.
- Custom security checks.
- Plugin SDK.
- Configuration profiles.
- CI/CD integration.
- GitHub Actions integration.
- SARIF report support.
- Multi-target authorized scanning.

---

# 7. Development Rules

1. Her sürüm kendi başına çalışabilir olmalı.
2. Her bağımlılığın yazılı bir gerekçesi olmalı; gerekçesi yoksa eklenmemeli.
3. Her kontrol (`Check`) test edilebilir olmalı.
4. Hatalar sessizce geçiştirilmemeli.
5. Performans kadar kod okunabilirliği de önemli.
6. Yeni özellik eklemeden önce mimari değerlendirilmelidir.
7. Her sürüm GitHub üzerinde açıklanarak yayınlanmalıdır.
8. Her `Finding` üç şeyi içermeli: ne eksik, neden önemli, nasıl düzeltilir.
9. `Check` trait'i ve `Finding` modeli v0.1'de belirlenir; sonradan kırıcı değişiklik yapmaktan kaçınılır.

---

# 8. Current Progress

|Version|Konu|Status|
|---|---|---|
|v0.1.0|Foundation + Check trait + Finding modeli|Done|
|v0.2.0|HTTP Scanner + Security Headers (ilk kullanılabilir sürüm)|Done|
|v0.3.0|TLS Analysis|Done|
|v0.4.0|Reporting (JSON)|Done|
|v0.5.0|Modular Engine|Done|
|v0.6.0|Testing & Optimization|Done|
|v1.0.0|Stable Release|Done|

---

**Project Vision**

Sentinel should become a lightweight, modular and reliable security toolkit built with Rust.

Not just another scanner. A toolkit designed around clarity, performance and extensibility.

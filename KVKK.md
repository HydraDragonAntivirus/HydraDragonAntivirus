# 6698 Sayılı Kişisel Verilerin Korunması Kanunu (KVKK) Kapsamında Ayrıntılı Aydınlatma Metni

**Yürürlük ve Son Güncelleme Tarihi:** 22 Aralık 2026  
**Sürüm:** 1.0 (Kapsamlı Madde Bazlı Metin)  
**Web Yayını:** <https://viruskov.com/kvkk.html>  
**İlişkili Belgeler:** [Bulut Tarama EULA](https://viruskov.com/eula.html) · [OpenEDR EULA](https://viruskov.com/openedr-eula.html) · [Açık Kaynak Deposu](https://github.com/HydraDragonAntivirus/HydraDragonAntivirus)

Bu Aydınlatma Metni, **6698 sayılı Kişisel Verilerin Korunması Kanunu ("KVKK")**'nun 10. maddesi ile **Aydınlatma Yükümlülüğünün Yerine Getirilmesinde Uyulacak Usul ve Esaslar Hakkında Tebliğ** uyarınca hazırlanmıştır. Bu belge bir özet değildir; VirusKov / HydraDragonAntivirus ekosistemi kapsamında gerçekleştirilen tüm kişisel veri işleme faaliyetleri, teknik mekanizmalar, anonimleştirme yöntemleri, hukuki sebepler, aktarımlar, saklama/imha esasları, güvenlik tedbirleri ve ilgili kişi hakları aşağıda **madde madde ve eksiksiz olarak** açıklanmaktadır.

---

## Madde 1 — Veri Sorumlusunun Kimliği ve İletişim Bilgileri

1. **Veri Sorumlusu:** Emirhan Uçan (VIRUSKOV / HydraDragonAntivirus açık kaynak siber güvenlik projesi kurucusu ve proje lideri).
2. **İletişim ve Resmi KVKK Başvuru E-Posta Adresi:** `viruskov@viruskov.com`
3. **Web Portalı:** `https://viruskov.com`
4. **Açık Kaynak Kod ve Şeffaflık Deposu:** `https://github.com/HydraDragonAntivirus/HydraDragonAntivirus`
5. **Kapsam İçi Sunucu Altyapısı:** `viruskov.com` alan adı ve bağlı REST/WebSocket uç noktaları üzerinden işletilen bulut zararlı yazılım tarama ve tehdit istihbaratı sunucusu (`multron_server_rs`).

Veri sorumlusu, yürütülen veri işleme faaliyetlerinin şeffaflığını sağlamak amacıyla istemci ve sunucu bileşenlerinin kaynak kodlarını kamu denetimine açık şekilde yukarıdaki depoda yayımlamaktadır.

---

## Madde 2 — Aydınlatma Metninin Kapsamı ve Kapsanan Ürün/Hizmetler

Bu Aydınlatma Metni, `viruskov.com` bulut altyapısı ile etkileşime giren aşağıdaki **tüm masaüstü istemcileri, uç nokta koruma bileşenleri, web arayüzleri ve API uç noktalarını** kapsar:

1. **Multron Win Cleaner:** Windows işletim sistemi üzerinde çalışan sistem temizleme ve isteğe bağlı bulut zararlı yazılım tarama istemcisi (arka plan EDR ajanıyla entegrasyon dahil).
2. **Multron Download Manager:** İndirilen dosyaların veya bağlantıların güvenlik kontrolünü ve sürüm/itibar etkileşimini `viruskov.com` üzerinden yürütebilen masaüstü indirme yöneticisi.
3. **OpenEDR / OpenEDR Cloud (`edrsvc`, Ring-0 çekirdek sürücüsü, `edrgui`, OwlyShield davranış ve fidye yazılımı motoru, `openedr_cloud` bulut istemcisi):** Gerçek zamanlı süreç, dosya, kayıt defteri ve ağ izleme ile otomatik müdahale ve bulut itibar/telemetri iletişimini sağlayan uç nokta algılama ve müdahale yazılımı.
4. **HydraDragon Antivirus ve VirusKov for ReactOS:** Yerel ve bulut tabanlı zararlı yazılım tarama istemcileri ile imza/itibar sorgu bileşenleri.
5. **VirusKov Web Portalı ve Alt Uygulamaları:**
   - `https://viruskov.com/` (ana portal ve hash sorgulama),
   - `/scan` (Canlı Dosya ve URL Tarayıcı),
   - `/alyzer` (**VirusKovAlyzer** — tarayıcı tabanlı/bulut destekli dosya ve davranış analiz arayüzü; kullanıcının kendi yüklediği dosyaları ücretsiz incelemesine yönelik erişim dahil),
   - `/console` (**VirusKov Console** — uzaktan yönetim ve cihaz eşleştirme paneli),
   - `/stats` (toplu tehdit istihbaratı ve anonim program kullanım istatistikleri),
   - `/feed` (günlük zararlı ve şüpheli hash listesi),
   - `/file` (dosya detay ve statik analiz raporu sayfaları).
6. **REST ve WebSocket API Uç Noktaları:** İstemci tarama protokolleri (`hello`, hash sorgulama, dosya yükleme, `report_url`), EDR telemetri uç noktaları, araştırmacı API anahtarı ile korunan uç noktalar ve herkese açık istatistik uç noktası (`GET /api/v1/stats/apps`, isteğe bağlı `POST /api/v1/stats/ping`).

---

## Madde 3 — İşlenen Kişisel Veri Kategorileri ve Somut Veri Öğeleri

Her bir veri kategorisi, kaynağından sunucu üzerindeki depolama şekline kadar aşağıda ayrı ayrı dökülmüştür:

### 3.1. Dosya ve Üst Veri (Metadata) Bilgileri

- **Özet (hash) değerleri:** Dosyanın `SHA-256`, `SHA-1`, `MD5` ve benzerlik (`TLSH`) özet değerleri.
- **Temel dosya bilgileri:** Dosyanın adı ve bayt cinsinden boyutu.
- **Klasör yolları (iki biçimde):**
  - *Tam dosya yolu:* Masaüstü istemcileri (Multron Win Cleaner, OpenEDR ve VirusKov for ReactOS) bir cihazdaki birden fazla kullanıcı profilini ayırt edebilmek ve zararlı yazılım gizlenme konumlarını analiz edebilmek amacıyla dosyanın cihazdaki tam yolunu (ör. `C:\Users\<kullanıcı_adı>\Downloads\ornek.exe`) gönderir. **Bu yol Windows kullanıcı adınızı içerebilir.**
  - *Normalleştirilmiş (yer tutuculu) yol:* Kullanıcı klasörü ve standart Windows dizinlerinin `%USERPROFILE%\Downloads`, `%APPDATA%` gibi yer tutucularla değiştirildiği kısa biçim.
  - Web sitesinden (`/scan`, `/alyzer`) doğrudan yüklenen dosyalar için istemcinin yerel klasör yolu gönderilmez.
- **Dosya içeriği (koşullu yükleme):** Önce dosyanın hash değeri sorgulanır. Dosyanın tam içeriği **yalnızca sunucu ilgili hash değerini henüz bilmiyorsa** ve dosya izin verilen üst boyut sınırını (web arayüzlerinde **100 MB**, masaüstü istemcilerinde kullanıcının belirlediği veya en fazla 100 MB sınırını) aşmıyorsa yüklenir.
- **Statik analiz çıktıları:** PE/ELF başlık bilgileri, içe/dışa aktarılan fonksiyonlar (import/export), entropi değerleri, bölüm (section) bilgileri, dijital imza ve sertifika zinciri bilgileri ile ikili (binary) dosyalarda tespit edilen metin dizileri (strings).
- **Varsayılan filtre ve kişisel dosyalar:** Masaüstü ve web arayüzlerinde varsayılan olarak **"Yalnızca çalıştırılabilir dosyalar ve betikler"** (`.exe`, `.dll`, `.sys`, `.scr`, `.msi`, `.bat`, `.cmd`, `.ps1`, `.vbs`, `.js` vb.) filtresi açıktır. Bu filtre açıkken fotoğraf, video, müzik ve genel ofis belgeleri gönderilmez. Kullanıcı masaüstünde bu filtreyi kapatırsa veya web sitesine/VirusKovAlyzer'a kişisel belge yüklerse ilgili içerikler bulutta işlenir.
- **Metin dosyalarında string koruması:** Betik, yapılandırma ve UTF-8 metin içeren ikili olmayan dosyalarda tespit edilen stringler dosyanın kendi içeriğini oluşturabildiğinden ve kişisel veri barındırabildiğinden **web arayüzünde veya herkese açık API yanıtlarında yayımlanmaz**; yalnızca yetkili analistler ve geçerli API anahtarına sahip araştırmacılar tarafından teknik inceleme kapsamında görüntülenebilir.

### 3.2. Ağ, Bağlantı ve İşlem Güvenliği Verileri

- **Bağlantı IP adresi:** Sunucuya erişim sağlayan istemcinin IP adresi (`CF-Connecting-IP`, `X-Forwarded-For` proxy başlıkları veya doğrudan TCP bağlantı adresi üzerinden elde edilir).
- **Zaman damgaları ve istek kayıtları:** Bağlantının ve dosya/hash gönderiminin ilk ve son zaman damgaları, istek sayısı ve bağlantı günlükleri.
- **Dosya görülme kayıtları (sightings):** Gönderilen her dosya hash'iyle ilişkilendirilerek; dosyanın gönderildiği IP adresi, tam klasör yolu, ilgili adresten kaç kez gönderildiği ve ilk/son görülme zamanları. Bu kayıtlar yaygın temiz yazılımları zararlılardan ayırt etmek ve otomatik bot yüklemelerini tespit etmek amacıyla tutulur.
- **Hız sınırlama (rate-limit) ve engelleme kayıtları:** Hizmeti kötüye kullanan, aşırı istek gönderen veya yetkisiz erişim deneyen IP adreslerine ilişkin geçici/kalıcı engelleme kayıtları.
- **HTTP ve WebSocket üst bilgileri:** `User-Agent`, `Origin`, `Referer`, `X-App-Name` ve WebSocket `hello.client` alanları (istemci türünü tanımak ve anonim kullanım istatistiği sınıflandırması yapmak amacıyla kullanılır).
- **API anahtarı kullanım ve kota verileri:** API anahtarı atanmış kullanıcı/araştırmacılar için anahtar seviyesi, kota kullanımı, istek sayıları ve anahtar durum kayıtları.

### 3.3. Uç Nokta Algılama ve Müdahale (EDR) Telemetrisi

OpenEDR ve Multron Win Cleaner'ın arka plan EDR ajanı etkin olduğu sürece aşağıdaki olay kayıtları üretilebilir ve `viruskov.com` sunucusuna iletilebilir:

- **Kalıcı makine kimliği (`MachineGuid` / `machine_id`):** Windows işletim sisteminin bilgisayara atadığı kalıcı makine tanımlayıcısı; aynı uç noktadan gelen olayların korelasyonu ve saldırı zinciri analizi için kullanılır.
- **Davranış kayıtları:** Davranış motoru bir işlemi zararlı veya şüpheli bularak sonlandırdığında veya işaretlediğinde; işlem adı, tam dosya yolu (Windows kullanıcı adı dahil), komut satırı argümanları, işlem ve üst işlem kimlikleri (`PID` / `PPID`) ile adları, `SHA-256` hash değeri, tespit adı, risk puanı, tetiklenen davranış göstergeleri ve dosya okuma/yazma/yeniden adlandırma sayılarının özeti. **Önemli uyarı:** Bir işlemin komut satırı argümanları kullanıcı veya program tarafından verilen her şeyi (dosya adları, ağ adresleri ve nadir hallerde parola veya erişim anahtarı gibi hassas diziler) içerebilir.
- **Ağ akışları (Firewall / Netmon):** Güvenlik duvarı bileşeni çalışırken işlemlerin kurduğu ağ bağlantıları belirli aralıklarla toplu olarak iletilebilir: işlem adı ve `PID`, yerel ve uzak IP adresi ile port numarası, protokol ve biliniyorsa uzak sunucunun alan adı. Bu veri cihazın hangi sunuculara ve alan adlarına bağlandığını gösterebilir.
- **Sistem tanılama raporları:** Tanılama raporu oluşturulduğunda bilgisayar adı (hostname), Windows sürüm bilgisi ve izlenen işlemlerin listesi (ad, yol, komut satırı, okuma/yazma sayıları ve tespitler).
- **Karantina bildirimleri:** Bir dosya karantinaya alındığında hash değeri, dosya adı, özgün tam yolu ve tespit adı; sunucu dosyayı henüz bilmiyorsa (ve boyut sınırı uygunsa) dosyanın kendisi.
- **Windows Olay Günlükleri (EVTX) ve bellek dökümleri:** Sigma/Hayabusa kurallarıyla tehdit avcılığı yapıldığında taranan EVTX günlük dosyaları sunucuya gönderilebilir. Bu günlükler kullanıcı adları, bilgisayar adları, IP adresleri ve çalıştırılan komut satırlarını içerebilir. Güvenilmeyen işlemlerin belleği yerelde dökülebilir (dump) ve bellekte çözülen içerik diğer dosyalar gibi yerelde veya gerektiğinde bulutta taranabilir.
- **Şüpheli kayıt defteri ve URL sorguları:** Şüpheli kayıt defteri anahtar/değer yolları ile ziyaret edilen veya raporlanan URL'ler (`report_url` dahil) itibar ve oltalama değerlendirmesi için sunucuya iletilebilir.
- **İsteğe bağlı Eğitim Telemetrisi (`TRAINING_MODE`):** Varsayılan olarak **kapalıdır**. Yalnızca kullanıcı tarafından açıkça etkinleştirilirse davranış olayları (işlem yolları, dosya/kayıt defteri hedefleri, API çağrıları) kill-chain yükleyicisi aracılığıyla model eğitimi için gönderilir.

### 3.4. Anonim Program Kullanım İstatistikleri (`app_usage.db`)

Ekosistemdeki her bir ürünün (Multron Win Cleaner, Multron Download Manager, OpenEDR Cloud, HydraDragon Antivirus, VirusKov Web ve Diğerleri) kaç tekil cihaz/oturum tarafından kullanıldığını anonim olarak sayabilmek için sunucuda ayrı bir `app_usage.db` veritabanı işletilir:

- **Kullanılan mevcut kaynaklar:**
  1. WebSocket `hello.client` mesajı ve bağlantı IP adresi,
  2. `report_url` çağrıları,
  3. OpenEDR telemetri uç noktalarındaki `machine_id`,
  4. Uygulama devreye alındığında mevcut `edr_telemetry.db` kayıtlarından yapılan tek seferlik geçmiş aktarımı (backfill),
  5. Herkese açık HTTP isteklerindeki istemci başlıkları (`X-App-Name`, `Origin`, `Referer`, `User-Agent`) ve proxy IP adresi,
  6. İsteğe bağlı `POST /api/v1/stats/ping` uç noktası (web tarayıcısında yerel `localStorage` içinde tutulan rastgele `vk_anon_id` tanımlayıcısı veya istemci kimliği ile).
- **Veri minimizasyonu ve tek yönlü özetleme:** Ham IP adresi, ham `MachineGuid`, dosya yolu, bilgisayar adı veya kullanıcı adı `app_usage.db` veritabanına **kesinlikle yazılmaz**. İlgili tanımlayıcı, sunucunun kendi diskinde oluşturup sakladığı kriptografik olarak rastgele bir yerel tuz (`salt`) ile `SHA-256(salt + ":" + kimlik)` işleminden geçirilerek **128-bit kısaltılmış tek yönlü bir `anon_id` özetine** dönüştürülür. Veritabanında yalnızca `(uygulama_kimliği, anon_id, ilk_görülme_zamanı, son_görülme_zamanı)` bilgileri tutulur.
- **Yazma kısıtı:** Performans ve veri küçültme amacıyla aynı `(uygulama, anon_id)` çifti için en fazla **600 saniyede (10 dakikada) bir** güncelleme yapılır.
- **Kamuya açık çıktı:** `GET /api/v1/stats/apps` uç noktası ve `https://viruskov.com/stats.html` sayfası **yalnızca** ürün bazlı toplu sayısal verileri (`active24h`, `active7d`, `active30d`, `total`) yayımlar.

### 3.5. Uzaktan Yönetim Paneli (VirusKov Console) Verileri

`/console` eşleştirme sürecinde tarayıcıda oluşturulan **ECDSA P-256 açık anahtarı (`VKPUB`)** ve cihaz/oturum eşleştirmesini doğrulayan kriptografik belirteçler işlenir. Özel anahtar tarayıcıda kalır; sunucuya gönderilmez.

### 3.6. İletişim ve Başvuru Verileri

`viruskov@viruskov.com` adresine yanlış pozitif bildirimi, KVKK/GDPR veri talebi, API anahtarı başvurusu veya teknik destek için e-posta gönderildiğinde; gönderen e-posta adresi, mesajda paylaşılan ad-soyad/iletişim bilgileri, talep içeriği ve isteğe bağlı ekler (ör. incelenmesi talep edilen dosya veya hash bilgisi) işlenir.

### 3.7. Kesinlikle Toplanmayan veya Yerelde Kalan Veriler

- **Fidye yazılımı koruma ön-görüntü (pre-image) yedekleri** yalnızca kullanıcının kendi diskinde geçici olarak saklanır; buluta yüklenmez.
- **Yerel karantina klasöründeki kopyalar** (sunucunun hash üzerinden bilmediği ve boyut sınırındaki çalıştırılabilir/şüpheli dosyalar hariç) cihazda kalır.
- Varsayılan "Yalnızca çalıştırılabilir dosyalar ve betikler" filtresi açıkken **fotoğraf, video, müzik ve genel ofis belgeleri** istemci tarafından buluta gönderilmez.
- Web sitesinde **reklam, profil çıkarma veya üçüncü taraf pazarlama amaçlı takip çerezleri** kullanılmaz.

---

## Madde 4 — Kişisel Verilerin İşlenme Amaçları

Toplanan kişisel veriler, KVKK m. 4'te yer alan *hukuka ve dürüstlük kurallarına uygunluk, doğruluk ve güncellik, belirli/açık/meşru amaçlar, amaçla bağlantılı/sınırlı/ölçülü olma ve gerekli süre kadar muhafaza edilme* ilkelerine uygun olarak aşağıdaki amaçlarla işlenir:

1. **Gerçek zamanlı zararlı yazılım tespiti ve itibar analizi:** İstemciler veya web arayüzleri üzerinden sunulan dosya, hash, kayıt defteri yolu ve URL'lerin zararlı, şüpheli veya temiz olup olmadığının belirlenmesi ve sonucun kullanıcıya/cihaza geri bildirilmesi.
2. **Tespit imzaları ve kural geliştirme:** Doğrulanan zararlı ve temiz örneklerden YARA, ClamAV, HydraDragonSig, TLSH benzerlik ve XOR-filter imzalarının üretilmesi, test edilmesi ve saklanan örnekler üzerinde geriye dönük tarama yapılarak tespit sonuçlarının güncellenmesi.
3. **Makine öğrenimi ve sinir ağı modellerinin eğitilmesi:** Dosya meta verileri, klasör konum kalıpları (yer tutuculu/tam yol) ve davranış özelliklerinin kötü amaçlı yazılım tespit modellerinin eğitilmesi ve doğrulanmasında kullanılması. **Eğitilen modeller ve dağıtılan imzalar kullanıcıların ham dosyalarını, kullanıcı adlarını veya IP adreslerini içermez.**
4. **Yanlış pozitif / yanlış negatif incelemesi ve saldırı zinciri analizi:** Analistlerin şüpheli tespitleri inceleyerek temiz yazılımlara verilen hatalı alarmları düzeltmesi ve EDR olay kayıtları üzerinden saldırı zincirlerinin anlaşılması.
5. **Ağ ve hizmet güvenliği, hız sınırlama ve kötüye kullanım önleme:** IP adresleri ve dosya görülme kayıtları (`sightings`) aracılığıyla bot yüklemelerinin, DDoS girişimlerinin, yetkisiz erişim denemelerinin ve kaynak tüketim suistimallerinin engellenmesi.
6. **Anonim program kullanım istatistiklerinin üretilmesi:** Ekosistemdeki her bir yazılımın kaç aktif kullanıcı/cihaz tarafından kullanıldığının gizlilik odaklı, tek yönlü tuzlu hashleme yöntemiyle toplu sayısal olarak hesaplanması ve `stats.html` sayfasında şeffaf biçimde paylaşılması.
7. **API erişimi ve kota yönetimi:** Güvenlik araştırmacıları ve kurumsal/bireysel API kullanıcılarının anahtar seviyelerinin, istek kotalarının ve yetki sınırlarının yönetilmesi.
8. **İletişim ve destek süreçlerinin yürütülmesi:** Yanlış pozitif itirazlarının, teknik destek sorularının, API anahtarı başvurularının ve KVKK/GDPR kapsamındaki ilgili kişi başvurularının değerlendirilip yanıtlanması.
9. **Yasal yükümlülüklerin yerine getirilmesi:** Yürürlükteki mevzuat gereğince yetkili yargı mercileri veya idari makamlar tarafından usulüne uygun şekilde talep edilen bilgilerin sağlanması ve hukuki uyuşmazlıklarda savunma hakkının kullanılması.

---

## Madde 5 — Kişisel Verilerin Toplanma Yöntemi ve Hukuki Sebepleri

### 5.1. Toplanma Yöntemi

Kişisel verileriniz;
- **Tamamen veya kısmen otomatik yöntemlerle:** TLS şifreli HTTPS ve WebSocket (`WSS`) bağlantıları, masaüstü istemcilerin (`Multron Win Cleaner`, `Multron Download Manager`, `HydraDragon Antivirus`, `OpenEDR`) arka plan servis çağrıları, HTTP başlıkları, `/scan`, `/alyzer`, `/console` web arayüzü yüklemeleri ve API çağrıları aracılığıyla;
- **Otomatik olmayan/manuel yöntemlerle:** `viruskov@viruskov.com` adresine doğrudan gönderdiğiniz e-postalar ve ekleri aracılığıyla

toplanmaktadır.

### 5.2. Hukuki Sebepler (KVKK m. 5 ve m. 6)

İşleme faaliyetlerimiz, niteliğine göre aşağıdaki hukuki sebeplere dayanmaktadır:

| KVKK Maddesi | Hukuki Sebep | Kapsadığı Başlıca İşleme Faaliyetleri |
| :--- | :--- | :--- |
| **m. 5/2-c** | Bir sözleşmenin kurulması veya ifasıyla doğrudan doğruya ilgili olması | Kullanıcının başlattığı dosya/hash/URL taramaları, VirusKovAlyzer dosya analizi, OpenEDR ve Multron bulut koruma hizmetinin sağlanması, VirusKov Console eşleştirmesi (`VKPUB`) ve API anahtarı hizmetinin ifası. |
| **m. 5/2-ç** | Veri sorumlusunun hukuki yükümlülüğünü yerine getirebilmesi | Yetkili adli/idari makamların bağlayıcı taleplerinin karşılanması ve bilişim/güvenlik mevzuatından (ör. 5651 sayılı Kanun kapsamındaki erişim/bağlantı güvenliği ilkeleri) doğan yükümlülükler. |
| **m. 5/2-e** | Bir hakkın tesisi, kullanılması veya korunması | Siber saldırı, hizmet suistimali, yetkisiz erişim, yanlış tespit uyuşmazlıkları ve yasal taleplerde delil muhafazası ve savunma hakkının kullanılması. |
| **m. 5/2-f** | İlgili kişinin temel hak ve özgürlüklerine zarar vermemek kaydıyla meşru menfaat | Zararlı yazılım yayılımının önlenmesi, dosya görülme sıklığı (`IP sightings`) ile temiz yazılım/zararlı ayrımı, hız sınırlama ve bot önleme, imza/ML modeli geliştirme, yanlış pozitif düzeltme ve tek yönlü tuzlu hashleme ile anonim aktif kullanıcı istatistiği üretilmesi. *(Denge değerlendirmesi: Ham veriler yayımlanmaz, satılmaz, üçüncü kişilere reklam amaçlı verilmez; erişim analistlerle sınırlıdır ve teknik güvenlik tedbirleri uygulanır.)* |
| **m. 5/1** | İlgili kişinin açık rızası | Varsayılan "yalnızca çalıştırılabilir dosyalar ve betikler" filtresinin kullanıcı tarafından kapatılması; fotoğraf/belge/metin dosyalarının kullanıcı tarafından web veya masaüstü üzerinden manuel olarak yüklenmesi; varsayılan olarak kapalı olan `TRAINING_MODE` eğitim telemetrisinin kullanıcı tarafından açıkça etkinleştirilmesi. |

### 5.3. Özel Nitelikli Kişisel Veriler Hakkında Uyarı (KVKK m. 6)

VirusKov ve OpenEDR hizmetleri; sağlık, cinsel hayat, biyometrik/genetik veri, ırk, etnik köken, siyasi düşünce, felsefi inanç, din, mezhep, dernek/vakıf/sendika üyeliği veya ceza mahkûmiyeti gibi **özel nitelikli kişisel verileri toplamak veya işlemek amacıyla tasarlanmamıştır.** Lütfen bu tür verileri içeren belge, fotoğraf, betik veya kayıt dosyalarını buluta yüklemeyiniz ve varsayılan dosya filtresini bu dosyaları kapsayacak biçimde kapatmayınız. Özel nitelikli kişisel verilerin sehven yüklenmesi halinde derhal `viruskov@viruskov.com` adresine başvurarak silinmesini talep edebilirsiniz.

---

## Madde 6 — Anonim Program Kullanım İstatistikleri ve Anonimleştirme Tekniği

**KVKK m. 3/1-b** uyarınca kişisel verilerin anonim hale getirilmesi, verilerin başka verilerle eşleştirilerek dahi hiçbir surette kimliği belirli veya belirlenebilir bir gerçek kişiyle ilişkilendirilemeyecek hale getirilmesidir. `multron_server_rs` bünyesindeki `app_usage.db` sayaç altyapısı bu ilkeye uygun olarak **tasarımdan gelen gizlilik (privacy by design)** yaklaşımıyla geliştirilmiştir:

1. **Rastgele yerel tuz (`salt`):** Sunucu ilk kurulumda işletim sisteminin kriptografik rastgele sayı üreteci (`BCryptGenRandom` / `/dev/urandom`) ile 256-bit rastgele bir tuz üretir ve bunu yalnızca yerel veritabanında saklar. Bu tuz hiçbir API yanıtında veya dış ortamda paylaşılmaz.
2. **Tek yönlü özetleme:** İstemciden gelen geçici veya kalıcı kaynak tanımlayıcı (ör. `MachineGuid`, tarayıcı `vk_anon_id` veya bağlantı IP'si) bellekte anlık olarak `SHA-256(salt + ":" + kimlik)` fonksiyonundan geçirilir ve çıktının ilk 128 biti `anon_id` olarak kullanılır. Ham tanımlayıcı işlem sonrasında bellekte tutulmaz ve `app_usage.db`'ye **asla yazılmaz**.
3. **Sınırlı veri kümesi:** `app_usage.db` yalnızca ürün kimliğini (`multron-wincleaner`, `multron-download-manager`, `openedr-cloud`, `viruskov-web`, `hydradragon-antivirus`, `other`), `anon_id` özetini ve Unix zaman damgalarını (`first_seen`, `last_seen`) içerir.
4. **Yazma kısıtı (throttle):** Aynı `(ürün, anon_id)` için veritabanına yazma sıklığı 10 dakikada (600 saniyede) en fazla bir kez olacak şekilde bellek içinde sınırlandırılır.
5. **Geçmiş verilerin dönüşümü:** Sistemin ilk devreye alınışında mevcut `edr_telemetry.db` kayıtlarında bulunan cihaz kimlikleri tek seferlik bir işlemle aynı tuzlu tek yönlü özetlemeye tabi tutularak `app_usage.db`'ye sayım amacıyla aktarılmıştır.
6. **Toplulaştırılmış yayın:** Herkese açık `GET /api/v1/stats/apps` uç noktası ve `https://viruskov.com/stats.html` sayfası hiçbir `anon_id` değerini döndürmez; yalnızca ürün bazlı toplu sayıları (`active24h`, `active7d`, `active30d`, `total`) yayımlar. Bu veriler KVKK m. 28/1-b kapsamında istatistik amaçlı toplu çıktılardır.
7. **Durdurma:** Bir masaüstü istemcisinde bulut taraması/telemetrisi devre dışı bırakıldığında veya web sitesi kullanılmadığında ilgili istemci artık bu sayaca yeni etkinlik göndermez.

---

## Madde 7 — Kişisel Verilerin Yurt İçi ve Yurt Dışı Aktarımı (KVKK m. 8 ve m. 9)

Toplanan kişisel veriler, aşağıdaki alıcı gruplarına ve sınırlarla sınırlı olmak üzere aktarılabilir:

1. **Ağ Güvenliği ve İletim Altyapısı (Cloudflare Edge / Tunnel):** `viruskov.com` web sitesi ve API uç noktalarına gelen trafik, DDoS koruması, TLS sonlandırması ve güvenli tünel yönlendirmesi amacıyla Cloudflare altyapısı üzerinden geçer. Bu hizmet sağlayıcının sunucuları yurt dışında konumlanabildiğinden teknik iletim (transit) kapsamında **KVKK m. 9** anlamında yurt dışına aktarım gerçekleşebilir.
2. **Comodo FLS (File Lookup Service):** Yalnızca **OpenEDR** istemcisi kullanıldığında ve bulut itibar sorgusu açıkken, dosyaların **SHA-1** özet değerleri itibar sorgusu için Comodo Security Solutions, Inc.'in sunucularına (yurt dışı) iletilebilir. Dosya içeriği, klasör yolu veya kullanıcı adı Comodo FLS'e gönderilmez. Bu sorgular Comodo'nun kendi hizmet ve gizlilik koşullarına tabidir.
3. **Güvenlik Araştırmacıları ve Antivirüs Üreticileri (Koşullu Paylaşım):** Yalnızca **zararlı veya şüpheli** olarak sınıflandırılan dosya örnekleri ile teknik analiz verileri (ve metin dosyalarında erişim yetkili string çıktıları), geçerli ve onaylanmış bir VirusKov API anahtarına sahip güvenlik araştırmacıları ve antivirüs üreticileriyle siber savunma, araştırma ve tespit imzası geliştirme amacıyla paylaşılabilir. Bu alıcılar yurt dışında yerleşik olabilir.
   - **Temiz (clean) dosyalar paylaşılmaz.**
   - **IP adresleri, Windows kullanıcı adı içeren tam klasör yolları, EDR davranış kayıtları, ağ akışları ve sistem tanılama raporları** diğer kullanıcılarla veya araştırmacılarla **asla paylaşılmaz** ve web sitesinde/API'de yayımlanmaz.
4. **Yetkili Kamu Kurum ve Kuruluşları (KVKK m. 8/2-a):** Yürürlükteki kanunların açıkça öngördüğü hallerde ve usulüne uygun resmi talep bulunması durumunda yetkili adli merciler ve kamu kurumları.
5. **Satış ve Reklam Yasağı:** Hiçbir kişisel veri, yüklenen dosya içeriği, klasör yolu, IP adresi veya EDR telemetrisi üçüncü taraflara **satılmaz, kiralanmaz veya reklam/pazarlama amacıyla paylaşılmaz.**

---

## Madde 8 — Kişisel Verilerin Saklama Süreleri, Silme, Yok Etme ve Anonim Hale Getirme (KVKK m. 7)

Kişisel veriler, işlenme amaçlarının gerektirdiği süre boyunca ve ilgili mevzuatta öngörülen zamanaşımı sürelerini aşmamak kaydıyla muhafaza edilir:

| Veri Kategorisi | Saklama İlkesi ve Süresi | İmha / Anonimleştirme Yöntemi |
| :--- | :--- | :--- |
| **Zararlı / şüpheli dosya örnekleri ve hash/analiz kayıtları** | Tehdit istihbaratı, imza regresyon testi, ML modeli doğrulaması ve yanlış pozitif incelemesi devam ettiği sürece. | Analiz veya yasal gereklilik ortadan kalktığında ya da haklı silme talebi onaylandığında disk ve veritabanından kalıcı silme. |
| **Temiz / bilinmeyen yüklemeler ve `private_samples`** | Tespit doğrulaması ve yanlış pozitif/negatif karşılaştırması için gerekli makul süre boyunca; kullanıcının haklı talebi halinde daha erken. | Yetkili işlemle kalıcı dosya silme ve ilişkili üst veri temizliği. |
| **Dosya görülme kayıtları (IP sightings) ve bağlantı/rate-limit logları** | Kötüye kullanımın önlenmesi, bot tespiti ve istatistiksel güvenilirlik amacıyla sınırlı erişimli veritabanlarında; aktif güvenlik ihtiyacı sona erdiğinde veya haklı silme talebiyle. | Kayıtların silinmesi veya IP adresinin geri döndürülemez şekilde anonimleştirilmesi. |
| **EDR telemetri olayları (davranış, ağ akışı, sistem raporu, EVTX)** | Yanlış alarm düzeltme, saldırı zinciri analizi ve olay incelemesi süresi boyunca; sınırlı erişimli analist veritabanında. | Süre sonunda veya talep üzerine veritabanından kalıcı silme. |
| **Anonim kullanım sayaçları (`app_usage.db`)** | Ham kişisel veri içermez; tuzlu tek yönlü `anon_id` özetleri yalnızca toplu aktif kullanıcı pencere hesaplamaları (`24s`/`7g`/`30g`/`toplam`) için tutulur. | Gerektiğinde tuz yenileme (salt rotation) veya tablo sıfırlama ile geçmiş ilişkilendirme tamamen koparılır. |
| **İletişim ve KVKK başvuru e-postaları** | Başvurunun sonuçlandırılması ve olası hukuki uyuşmazlıklara ilişkin zamanaşımı süresi boyunca. | Süre sonunda e-posta ve eklerinin kalıcı olarak silinmesi. |
| **Yerel karantina ve fidye yazılımı ön-görüntü yedekleri** | Sunucuda değil, yalnızca kullanıcının kendi cihaz diskinde saklanır. | Kullanıcı tarafından yazılım içinden veya doğrudan diskten elle silinebilir. |

Yazılımı bilgisayarınızdan kaldırmanız veya bulut taramasını kapatmanız, kaldırma tarihinden önce gönderilmiş ve yukarıdaki amaçlarla halihazırda saklanan verilerin derhal otomatik silineceği anlamına gelmez; önceden gönderilen verilerin silinmesi için **Madde 11**'de açıklanan başvuru yolunu kullanabilirsiniz.

---

## Madde 9 — Veri Güvenliğine İlişkin Teknik ve İdari Tedbirler (KVKK m. 12)

Veri sorumlusu, kişisel verilerin hukuka aykırı olarak işlenmesini ve erişilmesini önlemek ile verilerin muhafazasını sağlamak amacıyla aşağıdaki teknik ve idari tedbirleri uygulamaktadır:

1. **İletim Güvenliği:** İstemciler, tarayıcılar ve `viruskov.com` sunucuları arasındaki tüm trafik TLS şifrelemeli HTTPS ve WSS protokolleri üzerinden aktarılır.
2. **Erişim Kontrolü ve Yetkilendirme:** Yönetici ve analist panelleri (`/dashboard` ve iç API uç noktaları) güçlü kimlik doğrulama ve kısıtlı erişim kontrolleriyle korunur. `private_samples` ve hassas rapor/dosya indirme uç noktalarına yetkisiz veya API anahtarsız erişim teknik olarak engellenir.
3. **Metin İçeriği Gizleme:** Betik, yapılandırma ve UTF-8 metin dosyalarından çıkarılan metin dizileri (strings) web arayüzünde ve herkese açık API'de gizlenir.
4. **Kriptografik Tedbirler:** Oturum belirteçleri ve API anahtarları kriptografik olarak güvenli rastgele sayı üreteçleri (`CSPRNG`) ile üretilir; `app_usage.db` tanımlayıcıları yerel rastgele tuzlu tek yönlü `SHA-256` ile özetlenir; VirusKov Console eşleştirmesinde açık anahtarlı `ECDSA P-256` kullanılır.
5. **Kötüye Kullanım ve Enjeksiyon Korumaları:** Web yüklemelerinde 100 MB boyut sınırı, IP tabanlı hız sınırlama (rate-limit), otomatik engelleme, dinamik HTML çıktılarında XSS kaçış/sanitizasyon kontrolleri ve parametreli SQL sorguları uygulanır.
6. **En Az Veri ve Varsayılan Gizlilik:** Masaüstü ve web istemcilerinde yalnızca çalıştırılabilir/betik dosyalarını gönderen filtre varsayılan olarak açıktır; `TRAINING_MODE` eğitim telemetrisi varsayılan olarak kapalıdır; fidye yazılımı ön-görüntü yedekleri yerelde kalır.
7. **Veri Ayrımı ve Yayımlamama İlkesi:** IP adresleri, kullanıcı adı içeren tam yollar ve EDR telemetrisi yalnızca kısıtlı analist görünümünde tutulur; herkese açık dosya sayfalarına, günlük tehdit listesine (`/feed`), istatistik sayfasına (`/stats`) ve genel API'ye dahil edilmez.
8. **Açık Kaynak Şeffaflık:** İstemci ve sunucu güvenlik mekanizmaları bağımsız güvenlik incelemesine açık olacak şekilde GitHub deposunda yayımlanır.

---

## Madde 10 — İlgili Kişinin KVKK Madde 11 Kapsamındaki Hakları

KVKK'nın 11. maddesi uyarınca, veri sorumlusuna başvurarak aşağıdaki hakların **tamamını** kullanabilirsiniz:

- **(a)** Kişisel verilerinizin işlenip işlenmediğini öğrenme,
- **(b)** Kişisel verileriniz işlenmişse buna ilişkin bilgi talep etme,
- **(c)** Kişisel verilerinizin işlenme amacını ve bunların amacına uygun kullanılıp kullanılmadığını öğrenme,
- **(ç)** Yurt içinde veya yurt dışında kişisel verilerinizin aktarıldığı üçüncü kişileri bilme,
- **(d)** Kişisel verilerinizin eksik veya yanlış işlenmiş olması hâlinde bunların düzeltilmesini isteme (ör. hatalı etiketlenen veya yanlış pozitif verilen dosya kayıtlarının düzeltilmesi),
- **(e)** KVKK'nın 7. maddesinde öngörülen şartlar çerçevesinde kişisel verilerinizin silinmesini veya yok edilmesini isteme,
- **(f)** (d) ve (e) bentleri uyarınca yapılan işlemlerin, kişisel verilerin aktarıldığı üçüncü kişilere bildirilmesini isteme,
- **(g)** İşlenen verilerin münhasıran otomatik sistemler vasıtasıyla analiz edilmesi suretiyle kendiniz aleyhine bir sonucun ortaya çıkmasına itiraz etme (ör. otomatik statik/ML/davranış motorlarının temiz bir yazılımı zararlı olarak işaretlemesine insan incelemesi talep ederek itiraz etme),
- **(ğ)** Kişisel verilerinizin kanuna aykırı olarak işlenmesi sebebiyle zarara uğramanız hâlinde zararın giderilmesini talep etme.

*Not:* Yalnızca tuzlu tek yönlü `SHA-256` özeti ve toplu sayı olarak tutulan anonim istatistik kayıtları (`app_usage.db`), ek bir tanımlayıcı olmadan belirli bir kişiye bağlanamadığından ilgili kişinin talebi üzerine tekil satır olarak geri aranması teknik olarak mümkün olmayabilir.

---

## Madde 11 — Veri Sorumlusuna Başvuru Usulü ve KVK Kurulu'na Şikâyet Hakkı

1. **Başvuru Kanalı:** KVKK m. 11 kapsamındaki haklarınıza ilişkin taleplerinizi, **Veri Sorumlusuna Başvuru Usul ve Esasları Hakkında Tebliğ** uyarınca aşağıdaki adrese e-posta göndererek iletebilirsiniz:
   - **E-Posta:** `viruskov@viruskov.com`
   - **Önerilen Konu Başlığı:** `[KVKK-BASVURU] <Talep Türü>` (ör. `[KVKK-BASVURU] Veri Silme Talebi`)
2. **Başvuruda Bulunması Gereken Bilgiler:** Talebinizin sağlıklı ve güvenli biçimde doğrulanıp sonuçlandırılabilmesi için başvurunuzda;
   - Adınız ve soyadınız,
   - Yanıt gönderilebilecek iletişim e-posta adresiniz veya tebligata esas adresiniz,
   - Açık ve anlaşılır talep konunuz,
   - Talebiniz belirli bir dosya veya cihaza ilişkinse (varsa) ilgili `SHA-256` hash değeri, dosya adı, gönderim tarihi/saati veya `MachineGuid` bilgisi (tüm cihaz bilgilerini paylaşmak istemiyorsanız yalnızca eşleştirme için gerekli asgari tanımlayıcı)
   yer almalıdır. Başkasının verisine yetkisiz erişim veya silme girişimlerini önlemek amacıyla makul kimlik/sahiplik doğrulaması talep edilebilir.
3. **Yanıt Süresi ve Ücret:** Başvurular, talebin niteliğine göre en kısa sürede ve **en geç 30 (otuz) gün** içinde **ücretsiz** olarak sonuçlandırılır. İşlemin ayrıca bir maliyet gerektirmesi hâlinde Kişisel Verileri Koruma Kurulu tarafından belirlenen tarifedeki ücret alınabilir. Başvuru veri sorumlusunun hatasından kaynaklanmışsa alınan ücret iade edilir.
4. **KVK Kurulu'na Şikâyet Hakkı (KVKK m. 14):** Başvurunun reddedilmesi, verilen cevabın yetersiz bulunması veya süresinde başvuruya cevap verilmemesi hâllerinde, veri sorumlusunun cevabını öğrendiğiniz tarihten itibaren otuz ve her hâlde başvuru tarihinden itibaren altmış gün içinde **Kişisel Verileri Koruma Kurulu'na** (`https://www.kvkk.gov.tr`) şikâyette bulunma hakkınız saklıdır.

---

## Madde 12 — Yürürlük, İlişkili Belgeler ve Güncellemeler

1. Bu Aydınlatma Metni **22 Aralık 2026** tarihinde yürürlüğe girmiştir.
2. Hizmet kapsamında yeni bir veri işleme faaliyeti başlaması, mevzuat değişiklikleri veya KVK Kurulu kararları doğrultusunda bu metin güncellenebilir. Güncel sürüm her zaman `https://viruskov.com/kvkk.html` adresinde ve GitHub deposundaki `KVKK.md` dosyasında yayımlanır.
3. Bu metin; [Bulut Tarama Son Kullanıcı Lisans Sözleşmesi (EULA)](https://viruskov.com/eula.html) ve [OpenEDR Son Kullanıcı Lisans Sözleşmesi (EULA)](https://viruskov.com/openedr-eula.html) ile birlikte değerlendirilmelidir. Sözleşme hükümlerindeki hiçbir ifade, KVKK veya GDPR gibi emredici veri koruma mevzuatından doğan kanuni haklarınızı ortadan kaldırmaz veya sınırlandırmaz.

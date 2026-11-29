# AGFO Vault

Şifre, bağlantı bilgisi ve API anahtarlarını tutan, PIN ile açılan yerel kasa (Windows).

- Solda kategori ve kayıt listesi, sağda seçili kaydın içeriği.
- Metin dosyalarını (veya klasörleri) pencereye sürükleyip bırakın; klasör adı kategori olur. Bir kategorinin üzerine bırakılan dosya o kategoriye girer.
- Eklemeden sonra diskteki şifresiz orijinalleri silmeyi önerir (üzerine rastgele veri yazılarak silinir).
- İçerik yazarken otomatik kaydedilir.

## Kurulum
`Derle-ve-Kur.cmd` çalıştırın. EXE bu bilgisayarda derlenir (SmartScreen uyarısı çıkmaz), `%LOCALAPPDATA%\Programs\AGFO-Vault` altına kurulur, Başlat menüsü ve masaüstü kısayolu oluşturulur. Yönetici izni gerekmez. Python 3.10+ gerekir.

Kaldırma: `Kaldir.cmd` (kasa dosyası silinmez).

## Güvenlik
- Anahtar: scrypt (N=2^17, r=8) ile PIN + Windows DPAPI ile korunan 32 baytlık bir sırdan türetilir. İçerik AES-256-GCM ile şifrelenir; kayıt adları da şifrelidir.
- Kasa dosyası bu Windows kullanıcısına bağlıdır: başka bilgisayara veya kullanıcıya kopyalanırsa açılamaz, PIN kaba kuvvetle denenemez.
- 3 hatalı denemeden sonra bekleme süresi katlanarak artar (en fazla 5 dk).
- Otomatik kilit (varsayılan 5 dk), Ctrl+L ile elle kilit.
- Kopyalanan değer 30 sn sonra panodan silinir ve Windows pano geçmişine (Win+V) / bulut panosuna alınmaz.

**PIN unutulursa veya Windows profili sıfırlanırsa kasa açılamaz.** Ayarlar → *Yedek al* ile ayrı bir parolayla korunan taşınabilir yedek (`.agfovault`) alın; başka bilgisayarda *Yedekten yükle* ile açılır.

## Kısayollar
| Tuş | İşlev |
|---|---|
| Ctrl+N | Yeni kayıt |
| Ctrl+O | Dosya ekle |
| Ctrl+F | Ara |
| Ctrl+H | Gizle / göster |
| Ctrl+Shift+C | Tümünü kopyala |
| Ctrl+S | Kaydet |
| Ctrl+L | Kilitle |
| Ctrl+Alt+V | Doldur (her uygulamada) |
| F2 / Del | Yeniden adlandır / sil |

Gizli modda bir satıra çift tıklamak o satırın değerini kopyalar (`ANAHTAR = değer` satırında yalnızca değer). Sağ tık menüsünde *Değeri kopyala*, *Satırı kopyala* vardır.

## Otomatik doldurma
`Ctrl+Alt+V` ile herhangi bir uygulamadayken seçici açılır (pencere başlığına uyan kayıtlar üstte). Seçilen kaydın `kullanıcı`/`username`/`email` satırı, Tab, `şifre`/`password`/`token` satırı ve Enter hedef pencereye yazılır; pano kullanılmaz. Hedef pencere öne getirilemezse veya odak kaybederse yazma durur. Ayarlar'dan kapatılabilir; Enter basılması ayrıca kapatılabilir.

**Yönetici modu** (Ayarlar → *Yönetici olarak aç*, varsayılan açık): yetkili pencerelere yazabilmek için her açılışta UAC onayı istenir. Sonuçları: Explorer'dan sürükle-bırak çalışmayabilir (*Dosya ekle* kullanın); *Çalıştır* ile açılan betikler yönetici yetkisiyle koşar; farklı bir yönetici hesabıyla onaylanırsa kasa açılmaz (kasa hesaba bağlıdır). `--no-elevate` ile yetkisiz başlatılabilir.

## Veri
`%APPDATA%\AGFO\Vault`: `vault.dat` (kasa), `vault.bak` (bir önceki kayıt), `settings.json`, `state.json`.

## Güncelleme
GitHub'daki `vault-vX.Y.Z` sürümleri uygulama içinden tek tıkla kurulur (SHA-256 doğrulamalı).

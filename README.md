# ipacli

Bilgisayarsız, doğrudan iPhone/iPad üzerinde (**Open Minis + LocalDevVPN**, iOS 27+) çalışan sade bir CLI `.ipa` imzalama ve kurulum aracı.

## Gereksinimler

- **iPhone / iPad:** iOS 27 veya üzeri
- **Uygulamalar:** App Store'dan **Open Minis** ve **LocalDevVPN**
- **Hesap:** Ücretsiz Apple ID (veya ücretli Developer hesabı)
- **Ağ:** Wi-Fi + LocalDevVPN bağlı

## Kurulum (Open Minis içinde tek satır)

Wi-Fi'ye bağlanın, **LocalDevVPN**'i açın ve **Open Minis** terminaline şu komutu yapıştırın:

```sh
wget -qO- https://raw.githubusercontent.com/byrmyildirim/ipacli/main/install.sh | sh
```

## Kullanım

### 1) Cihazı Eşleştirme (Tek Seferlik)
```sh
ipacli pair
```
Komutu çalıştırdıktan sonra **Ayarlar › Gizlilik ve Güvenlik › Geliştirici Modu › Pair with ipacli** seçeneğine dokunun, parolanızı girin ve bildirimle gelen 6 haneli kodu yazın.

### 2) Apple ID Girişi (Tek Seferlik)
```sh
ipacli login
```
Şifreniz hiçbir yere kaydedilmez ve cihaz dışına gönderilmez. 2FA kodunu terminalden girin.

### 3) IPA Kurma (Yerel Dosya veya URL)
```sh
# Yerel .ipa dosyasından:
ipacli install /yol/uygulama.ipa

# Doğrudan URL'den indirip kurma:
ipacli install https://ornek.com/uygulama.ipa

# İsteğe bağlı seçenekler:
ipacli install uygulama.ipa --remove-extensions --more-ram --bundle-id com.benim.uygulamam
```

### 4) Diğer Komutlar
```sh
ipacli list                  # Kurulu uygulamalar ve 7 günlük kalan süre
ipacli refresh               # Tüm uygulamaların profillerini saniyeler içinde yenile
ipacli refresh <bundle-id>   # Tek bir uygulamayı yenile
ipacli delete <bundle-id>    # Uygulamayı cihazdan kaldır
ipacli status --checks       # VPN, eşleştirme, Anisette ve bağlantı testi
ipacli update                # Yeni sürüme güncelle
```

## Derleme ve Yayınlama (GitHub Actions)

Bu repo GitHub'a push edildiğinde `.github/workflows/release.yml` otomatik olarak:
1. `cargo test` testlerini çalıştırır,
2. Open Minis için statik `aarch64-unknown-linux-musl` ikili dosyasını (`ipacli-aarch64`) ve SHA-256 doğrulama dosyasını üretir,
3. En son sürümü GitHub Releases üzerinde yayınlar.

## Lisans

MIT. Temel iOS 27 eşleştirme, GrandSlam/Anisette, CoreDevice tüneli ve imzalama modülleri MIT lisanslı [BariStore](https://github.com/barismd/BariStore) projesine dayanmaktadır (detaylar için `THIRD_PARTY_NOTICES.md` ve `LICENSE` dosyalarına bakın).

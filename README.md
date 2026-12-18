# PMYS Pardus ajanı

Pardus istemcisini PMYS paneline kaydeder. Atanan modüller cihaz kimliği, kaynak kullanımı, güvenlik durumu, yerel belge uyumluluğu ve desteklenen yönetim politikalarını işler. Ajanın ağdaki kimliği ve bekleyen görevleri cihazda saklanır.

## Debian paketiyle kurulum

PMYS panelinde **İstemciler → Ajanı indir (.deb)** düğmesinden 0.1.3-3 paketini alabilirsiniz. Yaklaşık 115 MB olan paket Python’u, modül kütüphanelerini ve küçük spaCy dil modelini içerir. Paket amd64 içindir. Pardus 19, 21, 23 ve 25 üzerindeki temiz kurulum denemeleri 0.1.3-1 paketiyle yapılmıştır. Bu sürümün çalışma ortamı ve tarama işlevleri ağ bağlantısı olmadan sınanmıştır. İşlemcide SSE3 desteği gerekir.

GitHub’dan indirdiğiniz dosyayı doğrulamak için paketi ve SHA-256 dosyasını aynı dizine kaydedip `sha256sum -c pmys-agent_0.1.3-3_amd64.deb.sha256` çalıştırın. [Debian paketi](https://github.com/ozgurentegrasyon-pmys/pmys-agent/releases/download/v0.1.3-3/pmys-agent_0.1.3-3_amd64.deb) · [SHA-256 dosyası](https://github.com/ozgurentegrasyon-pmys/pmys-agent/releases/download/v0.1.3-3/pmys-agent_0.1.3-3_amd64.deb.sha256)

İlk kurulumda aşağıdaki örnek adresi kendi panel adresinizle değiştirin.

```sh
sudo dpkg -i ./pmys-agent_0.1.3-3_amd64.deb
sudo pmys-agent enroll --server https://pmys.example.org
sudo systemctl start pmys-agent
```

Kayıt sırasında panelden aldığınız anahtarı girin. Kayıtlı bir istemciyi yükseltirken yalnızca yeni `.deb` dosyasını kurun. Ajan mevcut cihaz kimliğini, ayarlarını ve model önbelleğini kullanır.

KVKK ve Rekabet modelleri ilk gelişmiş analizde indirilir. Karma taramada indirme, ilgili alanda temel tarama bulgu üretirse başlar. TPM, akıllı disk ve masaüstü politikaları gibi işlevler cihazdaki ilgili sistem araçlarını kullanır.

Paketi kaynaktan üretmek için amd64 bir derleme makinesinde aşağıdaki komutları çalıştırın. Sonuç `dist/` dizinine yazılır. [Derleme gereksinimleri ve bağımlılık sürümleri](packaging/runtime/README.md)

```sh
python3 packaging/runtime/build.py /tmp/pmys-runtime
python3 packaging/build.py --runtime /tmp/pmys-runtime --revision 3
```

## Kaynak arşiviyle kurulum

```sh
python3 package_agent.py --output dist/pmys-agent.tar.gz
sha256sum dist/pmys-agent.tar.gz
```

Arşivi istemcide yeni bir dizine açın. Panelden aldığınız kayıt anahtarını yalnızca kurulum yöneticisinin okuyabildiği bir dosyada saklayın. Kurulumu o dizinde çalıştırın.

```sh
sudo ./install.sh --server https://pmys.example.org --key-file /root/pmys-enrollment.key
systemctl status pmys-agent
```

Kurucu Python sanal ortamını ve `pmys-agent.service` birimini oluşturur. Kayıt ve politika değişikliklerini yalnız yönetilen cihazlarda uygulayın. `python3 -m unittest discover -s tests` yerel testleri çalıştırır. Python bağımlılıkları `requirements.txt` içindedir.

## Cihaza özgü izinler

- **Dosya uyumluluğu.** Yerel yönetici `/etc/pmys-agent/scan-roots` dosyasına her satırda bir belge dizininin mutlak yolunu yazar. Varsayılan kapsam boştur. Ajan normal PDF, DOCX, ODT ve TXT belgelerini yerelde inceler. Panele dosya yolu ve bulgu türü/risk puanı gönderilir. Dosyaların içeriği, bulunan kişisel veriler ve üretilen serbest metin açıklamaları cihazda kalır.
- **Parola döndürme.** `/etc/pmys-agent/laps-accounts` içinde yer alan mevcut etkileşimli hesaplar için kullanılabilir. Yeni parola cihazda üretilir, HTTPS üzerinden kayıtlı panele teslim edilir. Varsayılan `Administrator` hesabının istemcide sudo yetkisi olmalıdır. Her iki yerel izin dosyasının sahibi root olmalıdır. Grup ve diğer kullanıcıların yazma izni olmamalıdır.
- **Politikalar.** Desteklenen politika türleri `pmys_agent/vendor/policy/supported.json` içinde listelenir. Katalog SSH, PAM, oturum ekranı, zaman eşitleme, çekirdek, paket ve hizmet sertleştirmesini kapsar. Ajan yapılandırma alanlarını işletim sistemine aktarmadan önce türlerini ve izin verilen değerleri denetler. Ekran koruyucu zaman aşımı ataması kaldırıldığında ajan kaydettiği önceki ayarı geri yükler. Diğer politikalarda geri alma işlemini yerel yönetici yapar. Desteklenmeyen politika isteği panelde hata olarak görünür.
- **Yapay zekâ ve AEKS.** Sistem kaynakları, hizmet ve ağ sağlığı, yama durumu ve doğrulanmış duruş sorguları desteklenir. İzleme, komut geçmişini veya tuş vuruşlarını toplamaz. Ajan görevleri yerel uygulama listesindeki işlemlerle sınırlıdır.

Kaynak PMYS projesinin `cserma` dağıtımından gelir. Proje kodu GNU GPL sürüm 3 ile sunulur. Tam lisans metni `LICENSE` dosyasındadır. Modüllerle gelen lisans bildirimleri `pmys_agent/vendor` altında korunmuştur.

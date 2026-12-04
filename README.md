# PMYS Pardus ajanı

Pardus istemcisini PMYS paneline kaydeder. Atanan modüller cihaz kimliği, kaynak kullanımı, güvenlik durumu, yerel belge uyumluluğu ve desteklenen yönetim politikalarını işler. Ajanın ağdaki kimliği ve bekleyen görevleri cihazda saklanır.

## Paketi hazırlama

```sh
python3 package_agent.py --output dist/pmys-agent.tar.gz
sha256sum dist/pmys-agent.tar.gz
```

Arşivi istemcide yeni bir dizine açın. Panelden aldığınız kayıt anahtarını yalnızca kurulum yöneticisinin okuyabildiği bir dosyada saklayın. Kurulumu o dizinde çalıştırın:

```sh
sudo ./install.sh --server https://pmys.example.org --key-file /root/pmys-enrollment.key
systemctl status pmys-agent
```

Kurucu Python sanal ortamını ve `pmys-agent.service` birimini oluşturur. Kayıt ve politika değişikliklerini yalnız yönetilen cihazlarda uygulayın. `python3 -m unittest discover -s tests` yerel testleri çalıştırır; Python bağımlılıkları `requirements.txt` içindedir.

## Cihaza özgü izinler

- **Dosya uyumluluğu.** Yerel yönetici `/etc/pmys-agent/scan-roots` dosyasına her satırda bir belge dizininin mutlak yolunu yazar. Varsayılan kapsam boştur. Ajan normal PDF, DOCX, ODT ve TXT belgelerini yerelde inceler. Panele dosya yolu ve bulgu türü/risk puanı gönderilir. Dosyaların içeriği, bulunan kişisel veriler ve üretilen serbest metin açıklamaları cihazda kalır.
- **Parola döndürme.** `/etc/pmys-agent/laps-accounts` içinde yer alan mevcut etkileşimli hesaplar için kullanılabilir. Yeni parola cihazda üretilir, HTTPS üzerinden kayıtlı panele teslim edilir. Varsayılan `Administrator` hesabının istemcide sudo yetkisi olmalıdır. Her iki yerel izin dosyasının sahibi root olmalı; grup ve diğer kullanıcıların yazma izni olmamalıdır.
- **Politikalar.** Desteklenen politika türleri `pmys_agent/vendor/policy/supported.json` içinde listelenir. Katalog SSH, PAM, oturum ekranı, zaman eşitleme, çekirdek, paket ve hizmet sertleştirmesini kapsar. Ajan yapılandırma alanlarını işletim sistemine aktarmadan önce türlerini ve izin verilen değerleri denetler. Ataması kaldırılan ayarlar yerel yönetici tarafından geri alınır. Desteklenmeyen politika isteği panelde hata olarak görünür.
- **Yapay zekâ ve AEKS.** Sistem kaynakları, hizmet ve ağ sağlığı, yama durumu ve doğrulanmış duruş sorguları desteklenir. İzleme, komut geçmişini veya tuş vuruşlarını toplamaz. Ajan görevleri yerel uygulama listesindeki işlemlerle sınırlıdır.

Kaynak PMYS projesinin `cserma` dağıtımından gelir. Proje kodu GNU GPL sürüm 3 ile sunulur. Tam lisans metni `LICENSE` dosyasındadır. Modüllerle gelen lisans bildirimleri `pmys_agent/vendor` altında korunmuştur.

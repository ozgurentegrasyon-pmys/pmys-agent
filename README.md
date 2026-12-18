# PMYS Pardus ajanı

Ajan, Pardus istemcisini PMYS paneline kaydeder. Atanan politikaları uygular, sistem durumunu bildirir ve izin verilen dizinlerdeki belgeleri inceler. Bağlantı kesildiğinde sonuçları yerel kuyrukta saklar.

## Debian paketiyle kurulum

Panelde **İstemciler → Ajanı indir (.deb)** yolunu izleyin. Paketi [GitHub’dan](https://github.com/ozgurentegrasyon-pmys/pmys-agent/releases/download/v0.1.3-3/pmys-agent_0.1.3-3_amd64.deb) da indirebilirsiniz. [SHA-256 dosyasını](https://github.com/ozgurentegrasyon-pmys/pmys-agent/releases/download/v0.1.3-3/pmys-agent_0.1.3-3_amd64.deb.sha256) paketle aynı dizine kaydedin.

İlk kurulumda örnek sunucu adresini değiştirin. İstendiğinde panelden aldığınız kayıt anahtarını girin.

```sh
sha256sum -c pmys-agent_0.1.3-3_amd64.deb.sha256
sudo dpkg -i ./pmys-agent_0.1.3-3_amd64.deb
sudo pmys-agent enroll --server https://pmys.example.org
sudo systemctl start pmys-agent
systemctl status pmys-agent
```

Kayıtlı bir istemciyi güncellemek için ilk iki komut yeterlidir. Cihaz kimliği, ayarlar ve önbellekteki modeller korunur.

Yaklaşık 115 MB olan paket kendi Python ortamını, modül kütüphanelerini ve küçük spaCy modelini içerir. Kurulum sırasında internet bağlantısı gerekmez. Tam modül desteği için SSE3 destekli amd64 işlemci gerekir. Pardus 19, 21, 23 ve 25 üzerinde çevrimdışı kurulum 0.1.3-1 paketiyle sınandı. 0.1.3-3 paketinin çalışma ortamı ve tarama işlevleri ağ bağlantısı olmadan doğrulandı.

KVKK ve rekabet modelleri gerektiğinde ayrıca indirilir. Gelişmiş taramada ilk inceleme sırasında, karma taramada ise temel kurallar ilgili alanda bir bulgu saptadığında indirme başlar.

## İzinler

- Yerel yönetici, taranabilecek dizinlerin mutlak yollarını `/etc/pmys-agent/scan-roots` dosyasına ayrı satırlarda yazar. Başlangıçta hiçbir dizin taramaya açık değildir.
- PDF, DOCX, ODT ve TXT belgeleri istemcide incelenir. Panele dosya yolu, bulgu türü ve risk puanı iletilir. Belge metni ve eşleşen kişisel veriler istemcide kalır.
- Parolası yenilenebilecek mevcut etkileşimli hesaplar `/etc/pmys-agent/laps-accounts` dosyasında belirtilir. Yeni parola cihazda üretilir ve kayıtlı panele HTTPS üzerinden iletilir. Varsayılan `Administrator` hesabı için sudo yetkisi gerekir.
- İki izin dosyası da root kullanıcısına ait olmalıdır. Grup ve diğer kullanıcılar bu dosyalara yazamamalıdır.

Ajanın desteklediği 116 kuralın karşılığı olan 96 işlem türü [bu listede](pmys_agent/vendor/policy/supported.json) yer alır. Ekran koruyucu zaman aşımı ataması kaldırıldığında önceki ayar geri yüklenir. Diğer politikalarda geri alma işlemi yerel yöneticiye aittir.

## Kaynaktan derleme

[Derleme ortamı ve bağımlılıklar](packaging/runtime/README.md)

```sh
python3 packaging/runtime/build.py /tmp/pmys-runtime
python3 packaging/build.py --runtime /tmp/pmys-runtime --revision 3
```

Debian paketi `dist/` dizinine yazılır. Kaynak arşivini hazırlamak için aşağıdaki komutu kullanın.

```sh
python3 package_agent.py --output dist/pmys-agent.tar.gz
```

Kaynak arşivini boş bir dizine açın. Kayıt anahtarını yalnızca root kullanıcısının okuyabildiği bir dosyaya kaydedip aynı dizinde kurulumu başlatın.

```sh
sudo ./install.sh --server https://pmys.example.org --key-file /root/pmys-enrollment.key
```

Kaynak arşiviyle kurulumda Python sanal ortamı oluşturulur. Yerel testler için `python3 -m unittest discover -s tests` komutunu kullanın.

## Lisans

Kaynak kod PMYS projesinin `cserma` dağıtımından gelir. [GNU GPL v3](LICENSE) lisansı geçerlidir. Modüllere ait lisans bildirimleri `pmys_agent/vendor` altında bulunur.

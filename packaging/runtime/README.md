# Ajanın Python ortamı

Derleme için amd64 Linux, Python 3.11 veya üzeri, Docker, dpkg-deb ve readelf gerekir. Komut yeni bir dizin oluşturur. İndirilen dosyaları SHA-256 ile doğrular. Kalıcı indirme dizini `--cache` ile seçilebilir.

```sh
python3 packaging/runtime/build.py /tmp/pmys-runtime
```

CPython 3.11.18 ve Python paketlerinin sürümleri `sources.json` dosyasındadır. Çalışma ortamı glibc 2.28 ve SSE3 destekleyen amd64 işlemciler için hazırlanır. Model motoru sabitlenmiş manylinux imajında ağ erişimi olmadan derlenir. OpenBLAS, Fortran çalışma zamanı, istemci analiz kütüphaneleri ve küçük İngilizce spaCy modeli pakete girer. Kurulum ve çalışma sırasında pip kullanılmaz.

Paketlerin kaynakları ve dosya özetleri `sources.json` içinde yer alır. CPython dağıtımındaki OpenSSL ve diğer yerel bileşenlerin sürümleri de orada bağlantısı verilen CPython derleme kaydındadır. OpenBLAS ve GCC çalışma zamanı için Debian kaynak sürümleri 0.3.5+ds-3 ve 8.3.0-6'dır. Lisans metinleri çalışma ortamının `share/licenses` dizininde ve ilgili Python paketlerinin içinde bulunur.

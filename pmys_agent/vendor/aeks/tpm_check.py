import glob
import os
from .utils import run_command, get_intel_cpu_info

EK_HANDLE = "0x81010001"


def explain_tpm_activation():
    print("\n### TPM Donanımı Tespit Edilemedi veya Aktif Değil ###")
    print("İşlemciniz 8. nesil veya üzeri olduğu için TPM donanımı büyük olasılıkla bulunmaktadır.")
    print(
        "Ancak şu anda aktif değil. TPM donanımını aktifleştirmek için aşağıdaki adımları takip edin:\n"
    )
    print("1) Bilgisayarınızı yeniden başlatın ve BIOS/UEFI ayarlarına girin.")
    print("   - Genelde BIOS'a giriş için DEL, F2 veya ESC tuşları kullanılır.")
    print("2) BIOS içinde şu yolları takip edin (anakart/cihaza göre değişebilir):")
    print("   → Security / Güvenlik → TPM Security / TPM Configuration")
    print("   → Advanced → PTT (Intel Platform Trust Technology)")
    print("3) TPM ayarını 'Enabled' olarak değiştirin.")
    print("4) Ayarları kaydedin ve bilgisayarı yeniden başlatın.\n")
    print(
        "NOT: Ayar isimleri farklı olabilir. Eğer bulamazsanız, cihazınızın modeline özel BIOS kılavuzuna bakabilirsiniz."
    )
    print("\n-- İşlem sonlandırıldı --\n")


def check_tpm_hardware(pem_file_path):
    print("### TPM ve Intel İşlemci Nesil Kontrolü ###\n")
    cpu_model, generation = get_intel_cpu_info()
    if not cpu_model:
        print("İşlemci modeli tespit edilemedi.")
        return ("ERROR", "İşlemci modeli tespit edilemedi.")
    print(f"İşlemci Modeli  : {cpu_model}")
    if generation is None:
        print("İşlemci nesli tespit edilemedi, kontrol devam edemiyor.")
        return ("ERROR", "İşlemci nesli tespit edilemedi.")
    print(f"İşlemci Nesli   : {generation}. Nesil")
    if generation < 8:
        msg = "İşlemci 8. nesilden küçük. TPM donanımı yoktur."
        print(f"{msg}\n")
        return ("NOT_SUPPORTED", msg)
    else:
        print("İşlemci 8. nesil veya üzeri, TPM donanımı var olabilir.\n")
    tpm_device = glob.glob("/dev/tpm*")
    if not tpm_device:
        msg = "TPM donanımı tespit edilemedi veya aktif değil."
        print(f"{msg}\n")
        return ("NOT_ACTIVE", msg)
    print("TPM donanımı tespit edildi ve aktif.\n")
    if os.path.exists(pem_file_path):
        msg = "EK anahtarı dosyada zaten mevcut."
        print(f"[TPM-EK] {msg}")
        return ("EXISTS", msg)
    print(
        f"[TPM-EK] EK anahtarını {EK_HANDLE} handle'dan okuma ve {pem_file_path} adresine kaydetme deneniyor..."
    )
    command = ["tpm2_readpublic", "-c", EK_HANDLE, "-o", pem_file_path, "--format", "pem"]
    result = run_command(command)
    if result is not None and "TPM2_RC_SUCCESS" in result:
        msg = "EK anahtarı başarıyla okunup PEM dosyasına kaydedildi."
        print(f"[TPM-EK] {msg}")
        return ("OK", msg)
    else:
        msg = f"EK anahtarını okurken hata oluştu. TPM anahtarı hazır değil veya tpm2_readpublic başarısız oldu. Hata: {result}"
        print(f"[TPM-EK] HATA: {msg}")
        return ("EK_FAILED", msg)


def get_persistent_handles():
    output = run_command(["tpm2_getcap", "handles-persistent"])
    if output is None:
        print("Persistent handle'lar alınamadı.")
        return []
    handles = [line.strip().lstrip("- ").strip() for line in output.splitlines() if line.strip()]
    print(f"Persistent handle sayısı: {len(handles)}\n")
    return handles


def is_ek(handle):
    output = run_command(["tpm2_readpublic", "-c", handle])
    if output is None:
        print(f"{handle} için çıktı alınamadı.\n")
        return False
    lines = output.splitlines()
    attr_line = ""
    type_line = ""
    for i, line in enumerate(lines):
        if "attributes:" in line:
            if i + 1 < len(lines):
                attr_line = lines[i + 1].strip()
        if "type:" in line:
            if i + 1 < len(lines):
                type_line = lines[i + 1].strip()
    if not attr_line.startswith("value:") or not type_line.startswith("value:"):
        return False
    attributes_str = attr_line[len("value:") :].strip()
    type_str = type_line[len("value:") :].strip().lower()
    attributes = {a.strip().lower() for a in attributes_str.split("|")}
    needed_flags = {
        "fixedtpm",
        "fixedparent",
        "restricted",
        "decrypt",
        "sensitivedataorigin",
        "adminwithpolicy",
    }
    return needed_flags.issubset(attributes) and type_str == "rsa"

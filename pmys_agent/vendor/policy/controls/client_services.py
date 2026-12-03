import logging
from ..utils import run_command


def ensure_package_is_removed(username, parameters):
    package_names = parameters.get("package_names")
    if not package_names or not isinstance(package_names, list):
        return (
            False,
            "Politika hatası: 'package_names' parametresi (bir liste olarak) belirtilmemiş.",
        )
    all_ok = True
    messages = []
    try:
        for pkg in package_names:
            if not pkg:
                continue
            is_installed, _ = run_command(["dpkg-query", "-s", pkg])
            if is_installed:
                apply_success, apply_msg = apply_package_removal(pkg)
                messages.append(apply_msg)
                if not apply_success:
                    all_ok = False
            else:
                messages.append(f"'{pkg}' paketi zaten sistemde kurulu değil.")
        final_message = " | ".join(messages)
        if all_ok:
            return (True, f"Tüm paketler başarıyla denetlendi: {final_message}")
        else:
            return (False, f"Bazı paketler kaldırılırken hata oluştu: {final_message}")
    except Exception as e:
        return (
            False,
            f"Paket durumu kontrol edilirken beklenmedik bir hata oluştu: {e}",
        )


def apply_package_removal(package_name: str) -> tuple[bool, str]:
    try:
        print(f"'{package_name}' paketi sistemden kaldırılıyor...")
        success, output = run_command(["sudo", "apt-get", "purge", "-y", package_name])
        if not success:
            return (
                False,
                f"'{package_name}' paketi kaldırılamadı: {output}. 'sudoers' dosyasını kontrol edin.",
            )
        return (
            True,
            f"'{package_name}' paketi ve yapılandırma dosyaları başarıyla sistemden kaldırıldı.",
        )
    except Exception as e:
        return (False, f"Paket kaldırılırken genel bir hata oluştu: {e}")


def check_automount_block(username, parameters):
    package_name = "autofs"
    success, output = run_command(["dpkg", "-l", package_name])
    if f"ii  {package_name}" in output:
        logging.info(f"'{package_name}' paketi kurulu, düzeltme uygulanıyor.")
        return apply_autofs_removal_or_masking()
    else:
        return (True, f"'{package_name}' paketi sistemde kurulu değil.")


def apply_autofs_removal_or_masking():
    package_name = "autofs"
    service_name = "autofs.service"
    logging.info(
        f"Birincil çözüm deneniyor: '{package_name}' paketi kaldırılacak (purge)..."
    )
    success, output = run_command(["sudo", "apt-get", "purge", "-y", package_name])
    if success:
        return (
            True,
            f"'{package_name}' paketi ve yapılandırma dosyaları başarıyla kaldırıldı.",
        )
    logging.warning(
        f"'{package_name}' paketi kaldırılamadı (muhtemelen başka bir pakete bağımlı)."
    )
    logging.info(
        f"İkincil çözüm deneniyor: '{service_name}' servisi durdurulup maskelenecek..."
    )
    run_command(["sudo", "systemctl", "stop", service_name])
    success, output = run_command(["sudo", "systemctl", "mask", service_name])
    if success:
        return (True, f"'{service_name}' servisi başarıyla durduruldu ve maskelendi.")
    else:
        return (False, f"'{service_name}' servisi maskelenirken hata: {output}")

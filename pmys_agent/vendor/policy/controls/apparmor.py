import re

import subprocess


from ..utils import run_command


def ensure_apparmor_is_installed_and_active(username, parameters):
    required_packages = ["apparmor", "apparmor-utils"]
    try:
        packages_installed = True
        for package in required_packages:
            result = subprocess.run(
                ["dpkg", "-l", package], capture_output=True, text=True, check=False
            )
            if f"ii  {package}" not in result.stdout:
                packages_installed = False
                break
        service_active = False
        success, output = run_command(["systemctl", "is-active", "apparmor"])
        if success and output == "active":
            service_active = True
        if packages_installed and service_active:
            return (True, "AppArmor paketleri kurulu ve servis aktif durumda.")
        else:
            return apply_apparmor_installation_and_activation()
    except Exception as e:
        return (False, f"AppArmor kurulum/aktivasyon kontrolünde hata: {e}")


def apply_apparmor_installation_and_activation():
    required_packages = ["apparmor", "apparmor-utils"]
    success, output = run_command(["sudo", "apt-get", "update"])
    if not success:
        return (False, f"apt-get update başarısız oldu: {output}")
    success, output = run_command(
        ["sudo", "apt-get", "install", "-y"] + required_packages
    )
    if not success:
        return (False, f"AppArmor paketleri kurulamadı: {output}")
    success, output = run_command(["sudo", "systemctl", "enable", "--now", "apparmor"])
    if not success:
        return (False, f"AppArmor servisi etkinleştirilemedi: {output}")
    return (True, "AppArmor paketleri başarıyla kuruldu ve servis etkinleştirildi.")


def _parse_apparmor_status(output):
    disabled_count = 0
    unconfined_count = 0
    disabled_match = re.search(
        "^\\s*(\\d+)\\s+profiles\\s+are\\s+disabled", output, re.MULTILINE
    )
    if disabled_match:
        disabled_count = int(disabled_match.group(1))
    unconfined_match = re.search(
        "^\\s*(\\d+)\\s+processes\\s+are\\s+unconfined", output, re.MULTILINE
    )
    if unconfined_match:
        unconfined_count = int(unconfined_match.group(1))
    return (disabled_count, unconfined_count)


def ensure_no_apparmor_profiles_are_disabled(username, parameters):
    try:
        success, output = run_command(["sudo", "apparmor_status"])
        if not success:
            return (
                False,
                f"'apparmor_status' komutu çalıştırılamadı. AppArmor yüklü mü? Hata: {output}",
            )
        disabled_count, unconfined_count = _parse_apparmor_status(output)
        if disabled_count > 0:
            return (
                False,
                f"Uyumsuz: Sistemde {disabled_count} adet 'disabled' (devre dışı) AppArmor profili bulundu.",
            )
        if unconfined_count > 0:
            return (
                False,
                f"Uyumsuz: Sistemde {unconfined_count} adet 'unconfined' (korumasız) çalışan süreç bulundu.",
            )
        return (
            True,
            "Tüm AppArmor profilleri yüklü ve çalışan süreçler koruma altında (enforce/complain modunda).",
        )
    except Exception as e:
        return (False, f"AppArmor denetimi sırasında genel hata: {e}")


def _parse_apparmor_status_level2(output):
    non_enforced_count = 0
    complain_profiles_match = re.search(
        "^\\s*(\\d+)\\s+profiles\\s+are\\s+in\\s+complain\\s+mode", output, re.MULTILINE
    )
    if complain_profiles_match:
        non_enforced_count += int(complain_profiles_match.group(1))
    disabled_profiles_match = re.search(
        "^\\s*(\\d+)\\s+profiles\\s+are\\s+disabled", output, re.MULTILINE
    )
    if disabled_profiles_match:
        non_enforced_count += int(disabled_profiles_match.group(1))
    complain_processes_match = re.search(
        "^\\s*(\\d+)\\s+processes\\s+are\\s+in\\s+complain\\s+mode",
        output,
        re.MULTILINE,
    )
    if complain_processes_match:
        non_enforced_count += int(complain_processes_match.group(1))
    unconfined_processes_match = re.search(
        "^\\s*(\\d+)\\s+processes\\s+are\\s+unconfined", output, re.MULTILINE
    )
    if unconfined_processes_match:
        non_enforced_count += int(unconfined_processes_match.group(1))
    return non_enforced_count


def set_apparmor_profiles_to_enforce(username, parameters):
    try:
        success, output = run_command(["sudo", "apparmor_status"])
        if not success:
            return (
                False,
                f"'apparmor_status' komutu çalıştırılamadı. AppArmor yüklü mü? Hata: {output}",
            )
        non_enforced_count = _parse_apparmor_status_level2(output)
        if non_enforced_count == 0:
            return (
                True,
                "Tüm AppArmor profilleri ve süreçleri 'enforce' (sıkı) modda.",
            )
        else:
            print(
                f"Denetim: {non_enforced_count} adet 'enforce' modunda olmayan profil/süreç bulundu. Düzeltme uygulanacak."
            )
            return apply_enforce_all_profiles(username, parameters)
    except Exception as e:
        return (False, f"AppArmor (Level 2) denetimi sırasında genel hata: {e}")


def apply_enforce_all_profiles(username, parameters):
    from pathlib import Path

    profiles = sorted(
        str(path)
        for path in Path("/etc/apparmor.d").iterdir()
        if path.is_file() and not path.is_symlink() and not path.name.startswith(".")
    )
    if not profiles:
        return False, "Etkinleştirilebilecek AppArmor profili bulunamadı."
    enforce_cmd = ["aa-enforce", *profiles]
    reload_cmd = ["sudo", "service", "apparmor", "reload"]
    try:
        print("AppArmor Düzeltme: Tüm profiller 'enforce' (sıkı) moda alınıyor...")
        success, output = run_command(enforce_cmd)
        if not success:
            return (
                False,
                f"'aa-enforce /etc/apparmor.d/*' komutu çalıştırılırken hata: {output}",
            )
        print(
            "AppArmor Düzeltme: Profil değişiklikleri 'reload' ile yeniden yükleniyor..."
        )
        success, output = run_command(reload_cmd)
        if not success:
            return (False, f"AppArmor servisi 'reload' edilirken hata: {output}")
        return (
            True,
            "Tüm AppArmor profilleri 'enforce' moduna alındı ve servis yeniden yüklendi. NOT: Tam koruma için, uygulamaların yeniden başlatılması gerekebilir.",
        )
    except Exception as e:
        return (False, f"AppArmor profilleri (Level 2) uygulanırken genel hata: {e}")

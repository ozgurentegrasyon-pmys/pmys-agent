import os
import subprocess


from ..utils import run_command


def audit_pending_updates(username, parameters):
    try:
        success, output = run_command(["sudo", "apt-get", "update"], timeout=120)
        if not success:
            return (
                False,
                f"'apt-get update' başarısız oldu. Depo yapılandırmasını (Policy 1.2.1.2) veya internet bağlantısını kontrol edin. Hata: {output}",
            )
        success, output = run_command(["sudo", "apt", "list", "--upgradable"])
        if not success:
            return (
                False,
                f"'apt list --upgradable' komutu çalıştırılamadı. Hata: {output}",
            )
        lines = output.strip().splitlines()
        package_lines = [
            line
            for line in lines
            if not line.strip().startswith("Listing...")
            and (not line.strip().startswith("Listeleme..."))
            and (not line.strip().startswith("WARNING:"))
        ]
        package_count = len(package_lines)
        if package_count == 0:
            return (True, "Sistem güncel. Bekleyen yama yok.")
        else:
            sample_packages = [line.split("/")[0] for line in package_lines[:3]]
            return (
                False,
                f"Sistemde {package_count} adet bekleyen güncelleme/yama var. (Örn: {', '.join(sample_packages)}...)",
            )
    except Exception as e:
        return (False, f"Güncelleme denetimi sırasında genel hata: {e}")


def check_package_pinning(username, parameters):
    try:
        package_name = parameters.get("package")
        version = parameters.get("version")
        if not package_name or not version:
            return (False, "Paket adı veya sürüm belirtilmedi.")
        success, output = run_command(["apt-cache", "policy", package_name])
        if "1001" in output and version in output:
            return (
                True,
                f"{package_name} paketi zaten {version} sürümüne sabitlenmiş.",
            )
        else:
            return apply_package_pinning(parameters)
    except Exception as e:
        return (False, f"Hata: {str(e)}")


def apply_package_pinning(parameters):
    try:
        package_name = parameters.get("package")
        version = parameters.get("version")
        if not package_name or not version:
            return (False, "Paket adı veya sürüm belirtilmedi.")
        pin_file = f"/etc/apt/preferences.d/{package_name}.pref"
        with open(pin_file, "w") as f:
            f.write(f"Package: {package_name}\n")
            f.write(f"Pin: version {version}\n")
            f.write("Pin-Priority: 1001\n")
        subprocess.run(["apt-mark", "hold", package_name], check=True)
        success, output = run_command(["apt-cache", "policy", package_name])
        if "1001" in output and version in output:
            return (
                True,
                f"{package_name} paketi {version} sürümüne sabitlendi ve güncellemesi engellendi.",
            )
        else:
            return (
                False,
                f"{package_name} için pinleme başarısız. Elle kontrol ediniz.",
            )
    except Exception as e:
        return (False, f"Hata: {str(e)}")


def check_required_software(username, parameters):
    required_param = parameters.get("required", [])
    if isinstance(required_param, str):
        required_packages = [required_param]
    elif isinstance(required_param, list):
        required_packages = required_param
    else:
        return (
            False,
            f"Hata: 'required' parametresi bir metin (string) veya liste (array) olmalıdır. Gelen tip: {type(required_param)}",
        )
    if not required_packages:
        return (True, "Kurulum için belirtilmiş bir paket listesi bulunmuyor.")
    missing_packages = []
    try:
        for package in required_packages:
            success, output = run_command(["dpkg", "-l", package])
            if not success or f"ii  {package}" not in output:
                missing_packages.append(package)
        if not missing_packages:
            return (True, "Gerekli tüm yazılımlar zaten kurulu.")
        return apply_required_software(missing_packages)
    except Exception as e:
        return (False, f"Yazılım kontrolü sırasında hata oluştu: {str(e)}")


def apply_required_software(missing_packages):
    messages = []
    update_success, update_output = run_command(["sudo", "apt-get", "update"])
    if not update_success:
        return (False, f"apt-get update başarısız oldu: {update_output}")
    try:
        for package in missing_packages:
            install_success, install_output = run_command(
                ["sudo", "apt-get", "install", "-y", package]
            )
            if install_success:
                messages.append(f"'{package}' başarıyla yüklendi.")
            else:
                messages.append(f"'{package}' yüklenemedi. Hata: {install_output}")
        return (True, " ".join(messages))
    except Exception as e:
        return (False, f"Yazılım kurulumu sırasında hata oluştu: {str(e)}")


def audit_gpg_keys(username, parameters):
    fingerprints_param = parameters.get("allowed_fingerprints")
    if not fingerprints_param:
        return (
            False,
            "Politika hatası: 'allowed_fingerprints' parametresi ile onaylı anahtar listesi belirtilmemiş.",
        )
    allowed_fingerprints = []
    if isinstance(fingerprints_param, list):
        allowed_fingerprints = fingerprints_param
    elif isinstance(fingerprints_param, str):
        allowed_fingerprints = [
            fp.strip() for fp in fingerprints_param.split(",") if fp.strip()
        ]
    if not allowed_fingerprints:
        return (False, "Onaylı anahtar parmak izi listesi boş.")
    allowed_set = set(allowed_fingerprints)
    keyring_paths = [
        "/etc/apt/keyrings",
        "/usr/share/keyrings",
        "/etc/apt/trusted.gpg.d",
    ]
    found_fingerprints = set()
    try:
        for path in keyring_paths:
            if os.path.isdir(path):
                for filename in os.listdir(path):
                    key_file = os.path.join(path, filename)
                    gpg_cmd = []
                    if filename.endswith(".gpg"):
                        gpg_cmd = [
                            "gpg",
                            "--batch",
                            "--no-tty",
                            "--no-default-keyring",
                            "--keyring",
                            key_file,
                            "--list-keys",
                            "--with-colons",
                            "--with-fingerprint",
                        ]
                    elif filename.endswith(".asc"):
                        gpg_cmd = [
                            "gpg",
                            "--batch",
                            "--no-tty",
                            "--no-default-keyring",
                            "--with-fingerprint",
                            key_file,
                        ]
                    else:
                        continue
                    success, output = run_command(gpg_cmd)
                    if not success:
                        return (
                            False,
                            f"HATA: '{key_file}' dosyası okunamadı veya bozuk. gpg çıktısı: {output}",
                        )
                    for line in output.splitlines():
                        if line.startswith("fpr"):
                            fingerprint = line.strip().split(":")[9]
                            if fingerprint:
                                found_fingerprints.add(fingerprint)
        if not found_fingerprints:
            if not allowed_set:
                return (
                    True,
                    "Sistemde GPG anahtarı bulunamadı ve onaylı listede de anahtar yoktu. (Uyumlu)",
                )
        unauthorized_keys = found_fingerprints - allowed_set
        if unauthorized_keys:
            return (
                False,
                f"Yetkisiz GPG anahtarları tespit edildi: {', '.join(unauthorized_keys)}",
            )
        missing_keys = allowed_set - found_fingerprints
        if missing_keys:
            return (
                False,
                f"Onaylı listede olması gereken şu anahtarlar sistemde bulunamadı: {', '.join(missing_keys)}",
            )
        return (True, "Tüm GPG anahtarları onaylı listede ve eksik anahtar yok.")
    except Exception as e:
        return (False, f"GPG anahtarları denetlenirken bir hata oluştu: {e}")

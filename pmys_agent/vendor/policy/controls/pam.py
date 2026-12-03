import subprocess

import os

import glob

import shutil

import re

from ..utils import run_command

from ..logger import logger


def get_installed_package_version(package_name: str):
    try:
        success, output = run_command(["dpkg-query", "-s", package_name])
        if not success:
            return (None, f"{package_name} paketi sorgulanamadı: {output.strip()}")
        lines = output.splitlines()
        status_line = next(
            (policy_line for policy_line in lines if policy_line.startswith("Status:")),
            None,
        )
        version_line = next(
            (
                policy_line
                for policy_line in lines
                if policy_line.startswith("Version:")
            ),
            None,
        )
        if not status_line or "install ok installed" not in status_line:
            return (None, f"{package_name} kurulu değil")
        if version_line:
            installed_version = version_line.split(":", 1)[1].strip()
            return (installed_version, None)
        return (None, f"{package_name} sürümü alınamadı")
    except Exception as e:
        return (None, f"{package_name} sorgulama hatası: {str(e)}")


def version_compare(v1: str, v2: str) -> int:
    try:
        ok, out = run_command(["dpkg", "--compare-versions", v1, "lt", v2])
        if ok:
            return -1
        ok, out = run_command(["dpkg", "--compare-versions", v1, "gt", v2])
        if ok:
            return 1
        return 0
    except Exception as e:
        logger.error(f"[version_compare] Hata: {e}")
        return 0


def check_libpam_runtime():
    package = "libpam-runtime"
    required_version = "1.5.2-6"
    installed_version, error = get_installed_package_version(package)
    if error:
        return (False, f"Kontrol: {error}")
    cmp = version_compare(installed_version, required_version)
    if cmp < 0:
        return (
            False,
            f"{package} ({installed_version}) sürümü minimum gereksinimin ({required_version}) altında.",
        )
    return (
        True,
        f"{package} ({installed_version}) minimum gereksinimi ({required_version}) karşılıyor.",
    )


def apply_libpam_runtime(username=None, param=None):
    try:
        ok, message = check_libpam_runtime()
        if ok:
            return (True, f"Değişiklik gerekmedi: {message}")
        success, output = run_command(["apt-get", "update"])
        if not success:
            return (False, f"apt-get update başarısız: {output}")
        success, output = run_command(
            ["apt-get", "install", "--only-upgrade", "-y", "libpam-runtime"]
        )
        if not success:
            return (False, f"libpam-runtime yükseltilemedi: {output}")
        ok2, message2 = check_libpam_runtime()
        if ok2:
            return (
                True,
                "libpam-runtime paketi güncellendi ve sürüm kontrolü başarılı.",
            )
        else:
            return (False, f"Güncelleme sonrası sürüm kontrolü başarısız: {message2}")
    except Exception as e:
        logger.exception("[CIS5.3.1.1][APPLY] Hata")
        return (False, f"libpam-runtime uygulama hatası: {str(e)}")


REQUIRED_VERSION = "1.5.2-6"

PACKAGE = "libpam-modules"


def check_libpam_modules():
    installed_version, err = get_installed_package_version(PACKAGE)
    if err:
        return (False, err)
    if not installed_version:
        return (False, f"{PACKAGE} kurulu değil veya sürümü okunamadı.")
    cmp = version_compare(installed_version, REQUIRED_VERSION)
    if cmp < 0:
        return (
            False,
            f"{PACKAGE} sürümü düşük: {installed_version} < {REQUIRED_VERSION}",
        )
    return (True, f"{PACKAGE} sürümü uygun: {installed_version} ≥ {REQUIRED_VERSION}")


def apply_libpam_modules(username=None, param=None):
    try:
        ok, msg = check_libpam_modules()
        if ok:
            return (True, f"Değişiklik gerekmedi: {msg}")
        logger.info("[CIS 5.3.1.2][APPLY] Paket güncellemesi başlatılıyor...")
        success, out = run_command(["apt-get", "update"])
        if not success:
            return (False, f"apt-get update başarısız: {out}")
        success, out = run_command(
            [
                "apt-get",
                "install",
                "--only-upgrade",
                "-y",
                "-o",
                "Dpkg::Options::=--force-confnew",
                PACKAGE,
            ]
        )
        if not success:
            return (False, f"{PACKAGE} güncellenemedi: {out}")
        ok2, msg2 = check_libpam_modules()
        if ok2:
            return (True, f"Güncelleme başarılı: {msg2}")
        else:
            return (False, f"Güncelleme sonrası doğrulama başarısız: {msg2}")
    except Exception as e:
        logger.exception("[CIS 5.3.1.2][APPLY] Beklenmeyen hata")
        return (False, f"Apply hatası: {str(e)}")


def check_libpam_pwquality():
    package = "libpam-pwquality"
    try:
        success, output = run_command(["dpkg-query", "-s", package])
        if not success:
            return (False, f"dpkg-query çalıştırılamadı: {output}")
        lines = output.splitlines()
        status_line = next(
            (policy_line for policy_line in lines if policy_line.startswith("Status:")),
            None,
        )
        version_line = next(
            (
                policy_line
                for policy_line in lines
                if policy_line.startswith("Version:")
            ),
            None,
        )
        if not status_line or "install ok installed" not in status_line:
            return (False, f"{package} kurulu değil.")
        version = (
            version_line.split(":", 1)[1].strip() if version_line else "bilinmiyor"
        )
        return (True, f"{package} kurulu. Versiyon: {version}")
    except subprocess.CalledProcessError:
        return (False, f"{package} bulunamadı.")


def apply_libpam_pwquality(username=None, param=None):
    try:
        status, message = check_libpam_pwquality()
        if status:
            return (True, f"Değişiklik gerekmedi: {message}")
        success, output = run_command(["apt-get", "update"])
        if not success:
            return (False, f"apt-get update çalıştırılamadı: {output}")
        success, output = run_command(["apt", "install", "-y", "libpam-pwquality"])
        if not success:
            return (False, f"apt-get install çalıştırılamadı: {output}")
        return (True, "libpam-pwquality başarıyla kuruldu.")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.1.3][APPLY] {msg}")
        return (False, f"libpam-pwquality uygulama hatası: {msg}")


def check_pam_unix_enabled():
    pam_files = [
        "/etc/pam.d/common-account",
        "/etc/pam.d/common-auth",
        "/etc/pam.d/common-password",
        "/etc/pam.d/common-session",
        "/etc/pam.d/common-session-noninteractive",
    ]
    missing_files = []
    missing_unix = []
    for f in pam_files:
        if not os.path.exists(f):
            missing_files.append(f)
            continue
        try:
            with open(f, "r") as fh:
                content = fh.read()
                if "pam_unix.so" not in content:
                    missing_unix.append(f)
        except Exception as e:
            return (False, f"{f} okunamadı: {e}")
    if missing_files:
        return (False, f"Şu PAM dosyaları eksik: {', '.join(missing_files)}")
    if missing_unix:
        return (
            False,
            f"pam_unix.so şu dosyalarda bulunamadı: {', '.join(missing_unix)}",
        )
    return (True, "pam_unix.so tüm ilgili PAM dosyalarında etkin.")


def apply_pam_unix_enabled(username=None, param=None):
    try:
        status, message = check_pam_unix_enabled()
        if status:
            return (True, f"Değişiklik gerekmedi: {message}")
        success, output = run_command(["pam-auth-update", "--enable", "unix"])
        if not success:
            return (False, f"pam-auth-update çalıştırılamadı: {output}")
        return (True, "pam_unix modülü başarıyla etkinleştirildi.")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.2.1][APPLY] {msg}")
        return (False, f"pam_unix etkinleştirme başarısız: {msg}")


def check_pam_faillock_enabled():
    logger.info("[CIS 5.3.2.2][CHECK] PAM faillock modülü kontrol ediliyor...")
    try:
        checks = {
            "preauth": {
                "file": "/etc/pam.d/common-auth",
                "regex": "^\\s*auth\\s+requisite\\s+pam_faillock\\.so\\s+preauth",
            },
            "authfail": {
                "file": "/etc/pam.d/common-auth",
                "regex": "^\\s*auth\\s+\\[default=die\\]\\s+pam_faillock\\.so\\s+authfail",
            },
            "account": {
                "file": "/etc/pam.d/common-account",
                "regex": "^\\s*account\\s+required\\s+pam_faillock\\.so",
            },
        }
        results = {k: False for k in checks.keys()}
        missing_items = []
        for key, data in checks.items():
            cmd = ["grep", "-P", data["regex"], data["file"]]
            success, output = run_command(cmd)
            if success:
                results[key] = True
            else:
                missing_items.append(f"{key} ({data['file']})")
        if all(results.values()):
            logger.info(
                "[CIS 5.3.2.2][CHECK] Başarılı: pam_faillock tüm kuralları mevcut."
            )
            return (True, "pam_faillock etkin ve yapılandırılmış.")
        else:
            msg = "Eksik konfigürasyonlar: " + ", ".join(missing_items)
            logger.warning(f"[CIS 5.3.2.2][CHECK] Başarısız: {msg}")
            return (False, msg)
    except Exception as e:
        logger.error(f"[CIS 5.3.2.2][CHECK] Hata: {str(e)}")
        return (False, f"Kontrol sırasında hata: {str(e)}")


def apply_pam_faillock(username=None, param=None):
    logger.info("[CIS 5.3.2.2][APPLY] PAM faillock yapılandırması uygulanıyor...")
    try:
        faillock_content = "Name: Enable pam_faillock to deny access\nDefault: yes\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die] pam_faillock.so authfail\n"
        faillock_notify_content = "Name: Notify of failed login attempts and reset count upon success\nDefault: yes\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite pam_faillock.so preauth\nAccount-Type: Primary\nAccount:\n\trequired pam_faillock.so\n"
        config_dir = "/usr/share/pam-configs"
        if not os.path.exists(config_dir):
            os.makedirs(config_dir, exist_ok=True)
        path_faillock = os.path.join(config_dir, "faillock")
        path_notify = os.path.join(config_dir, "faillock_notify")
        with open(path_faillock, "w", encoding="utf-8") as f:
            f.write(faillock_content)
        with open(path_notify, "w", encoding="utf-8") as f:
            f.write(faillock_notify_content)
        logger.info(
            "[APPLY] Profil dosyaları oluşturuldu. pam-auth-update çalıştırılıyor..."
        )
        cmd_update = ["pam-auth-update", "--enable", "faillock", "faillock_notify"]
        success, output = run_command(cmd_update)
        if not success:
            logger.error(f"[APPLY] pam-auth-update hatası: {output}")
            return (False, f"PAM güncelleme hatası: {output}")
        is_ok, check_msg = check_pam_faillock_enabled()
        if is_ok:
            return (True, "pam_faillock başarıyla yapılandırıldı ve etkinleştirildi.")
        else:
            return (
                False,
                f"Yapılandırma uygulandı fakat doğrulama başarısız: {check_msg}",
            )
    except Exception as e:
        logger.error(f"[CIS 5.3.2.2][APPLY] Kritik Hata: {str(e)}")
        return (False, f"İşlem sırasında istisna oluştu: {str(e)}")


def check_pam_pwquality():
    try:
        if not os.path.exists("/usr/share/pam-configs/pwquality"):
            return (
                False,
                "pwquality profili bulunamadı (/usr/share/pam-configs/pwquality yok).",
            )
        success, output = run_command(
            ["grep", "-P", "\\bpam_pwquality\\.so\\b", "/etc/pam.d/common-password"]
        )
        if not success:
            return (False, f"grep -P çalıştırılamadı: {output}")
        for line in output.splitlines():
            if re.match("^\\s*#", line):
                continue
            if "pam_pwquality.so" in line:
                logger.info(
                    "[check_pam_pwquality] pam_pwquality.so modülü zaten etkin."
                )
                return (True, "pam_pwquality.so modülü etkin.")
        logger.warning("[check_pam_pwquality] pam_pwquality.so modülü etkin değil.")
        return (False, "pam_pwquality.so modülü etkin değil.")
    except Exception as e:
        logger.error(f"[check_pam_pwquality] Hata: {e}")
        return (False, f"Hata: {e}")


def apply_pam_pwquality(username=None, param=None):
    try:
        is_enabled, msg = check_pam_pwquality()
        if is_enabled:
            return (True, f"Değişiklik gerekmedi: {msg}")
        profile_path = "/usr/share/pam-configs/pwquality"
        profile_content = [
            "Name: Pwquality password strength checking",
            "Default: yes",
            "Priority: 1024",
            "Conflicts: cracklib",
            "Password-Type: Primary",
            "Password:",
            " requisite pam_pwquality.so retry=3",
        ]
        with open(profile_path, "w", encoding="utf-8") as f:
            f.write("\n".join(profile_content) + "\n")
        success, output = run_command(["pam-auth-update", "--enable", "pwquality"])
        if not success:
            return (False, f"pam-auth-update çalıştırılamadı: {output}")
        is_enabled, msg = check_pam_pwquality()
        if is_enabled:
            return (True, "pam_pwquality.so modülü başarıyla etkinleştirildi.")
        else:
            return (False, "pam_pwquality.so modülü etkinleştirilemedi.")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.2.3 ][APPLY] {msg}")
        return (False, f"Hata: {msg}")


PWHISTORY_PROFILE_PATH = "/usr/share/pam-configs/pwhistory"

PWHISTORY_PROFILE_NAME = "pwhistory"

PWHISTORY_LINE = (
    "requisite pam_pwhistory.so remember=24 enforce_for_root try_first_pass use_authtok"
)


def check_pwhistory_enabled():
    if not os.path.exists(PWHISTORY_PROFILE_PATH):
        return (False, f"{PWHISTORY_PROFILE_PATH} profili bulunamadı.")
    success, output = run_command(
        ["grep", "-E", "pam_pwhistory\\.so", "/etc/pam.d/common-password"]
    )
    if not success:
        return (False, f"grep çalıştırılamadı: {output}")
    for line in output.splitlines():
        if re.match("^\\s*#", line):
            continue
        if "pam_pwhistory.so" in line:
            remember_match = re.search("remember=\\d+", line)
            enforce_for_root = "enforce_for_root" in line
            if remember_match and enforce_for_root:
                logger.info(
                    "[check_pwhistory_enabled] pam_pwhistory etkin (remember + enforce_for_root bulundu)."
                )
                return (True, "pam_pwhistory etkin.")
            else:
                logger.warning(
                    "[check_pwhistory_enabled] pam_pwhistory bulundu ama parametreler eksik."
                )
                return (False, "pam_pwhistory bulundu ama parametreler eksik.")
    logger.info("[check_pwhistory_enabled] pam_pwhistory etkin değil.")
    return (False, "pam_pwhistory etkin değil.")


def apply_pwhistory(username=None, param=None):
    is_enabled, msg = check_pwhistory_enabled()
    if is_enabled:
        return (True, f"Değişiklik gerekmedi: {msg}")
    try:
        profile_content = "\n".join(
            [
                "Name: pwhistory password history checking",
                "Default: yes",
                "Priority: 1024",
                "Password-Type: Primary",
                "Password:",
                f" {PWHISTORY_LINE}",
            ]
        )
        with open(PWHISTORY_PROFILE_PATH, "w", encoding="utf-8") as f:
            f.write(profile_content + "\n")
        logger.info(f"[apply_pwhistory] Profil oluşturuldu: {PWHISTORY_PROFILE_PATH}")
        success, output = run_command(
            ["pam-auth-update", "--enable", PWHISTORY_PROFILE_NAME]
        )
        if not success:
            return (False, f"pam-auth-update çalıştırılamadı: {output}")
        is_enabled, msg = check_pwhistory_enabled()
        if is_enabled:
            return (True, "pam_pwhistory modülü başarıyla etkinleştirildi.")
        else:
            return (False, "pam_pwhistory modülü etkinleştirilemedi.")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.2.4][APPLY] {msg}")
        return (False, msg)


FAILLOCK_CONF = "/etc/security/faillock.conf"


def _safe_int(v, default):
    try:
        return int(v)
    except Exception:
        return default


def check_root_account_lock(param=None):
    try:
        min_time = int((param or {}).get("root_unlock_time", 60))
        if min_time < 60:
            min_time = 60
        if not os.path.exists(FAILLOCK_CONF):
            return (False, f"{FAILLOCK_CONF} bulunamadı.")
        text = open(FAILLOCK_CONF, "r").read()
        if not re.search("^\\s*even_deny_root\\b", text, re.MULTILINE):
            return (False, "even_deny_root satırı eksik.")
        m = re.search("^\\s*root_unlock_time\\s*=\\s*(\\d+)", text, re.MULTILINE)
        if m:
            val = int(m.group(1))
            if val == 0:
                return (False, "root_unlock_time=0 olamaz (DoS riski)")
            if val < 60:
                return (False, f"root_unlock_time={val}, 60 veya daha büyük olmalı.")
        bad = run_command(
            [
                "grep",
                "-Pi",
                "^\\s*auth\\s+.*pam_faillock\\.so.*root_unlock_time",
                "/etc/pam.d/common-auth",
            ]
        )
        if bad[0] and bad[1].strip():
            return (False, "PAM içinde root_unlock_time argümanı kullanılmamalı.")
        return (True, "Root faillock ayarları CIS 5.3.3.1.3 ile uyumlu.")
    except Exception as e:
        return (False, f"Kontrol hatası: {e}")


def apply_root_account_lock(username=None, param=None):
    try:
        param = param or {}
        required_time = int(param.get("root_unlock_time", 60))
        if required_time < 60:
            required_time = 60
        ok, msg = check_root_account_lock({"root_unlock_time": required_time})
        if ok:
            return (True, f"Gerek yok, zaten uygun: {msg}")
        logger.warning(f"[CIS 5.3.3.1.3][APPLY] Düzenleme başlıyor: {msg}")
        shutil.copy2(FAILLOCK_CONF, FAILLOCK_CONF + ".bak")
        lines = []
        has_even = False
        with open(FAILLOCK_CONF, "r") as f:
            for line in f:
                stripped = line.strip()
                if re.match("^\\s*even_deny_root\\b", stripped):
                    has_even = True
                    lines.append("even_deny_root\n")
                    continue
                if re.match("^\\s*root_unlock_time\\s*=", stripped):
                    val = _safe_int(stripped.split("=")[1].strip(), 0)
                    if val == 0:
                        continue
                    elif val < 60:
                        lines.append(f"root_unlock_time = {required_time}\n")
                        continue
                    else:
                        lines.append(line)
                        continue
                lines.append(line)
        if not has_even:
            lines.append("\neven_deny_root\n")
        with open(FAILLOCK_CONF, "w") as f:
            f.writelines(lines)
        ok2, files = run_command(
            ["grep", "-Pl", "\\bpam_faillock\\.so.*root_unlock_time\\b", PAM_CONFIG_DIR]
        )
        if ok2 and files.strip():
            for fpath in files.splitlines():
                logger.warning(f"[CIS 5.3.3.1.3][APPLY] PAM config düzeltme: {fpath}")
                with open(fpath, "r") as pf:
                    txt = pf.read().splitlines()
                cleaned = []
                for ln in txt:
                    parts = [
                        p for p in ln.split() if not p.startswith("root_unlock_time=")
                    ]
                    cleaned.append(" ".join(parts))
                with open(fpath, "w") as pf:
                    pf.write("\n".join(cleaned) + "\n")
        logger.info("[CIS 5.3.3.1.3][APPLY] pam-auth-update çalıştırılıyor...")
        run_command(["pam-auth-update", "--package"])
        return (True, "CIS 5.3.3.1.3 root lockout ayarları başarıyla uygulandı.")
    except Exception as e:
        logger.error(f"[CIS 5.3.3.1.3][APPLY] {e}")
        return (False, str(e))


PWQUALITY_CONF = "/etc/security/pwquality.conf"


def check_pw_complexity(param: dict) -> (bool, str):
    try:
        conf_files = [PWQUALITY_CONF]
        if os.path.isdir("/etc/security/pwquality.conf.d/"):
            conf_files.extend(
                (
                    os.path.join("/etc/security/pwquality.conf.d/", f)
                    for f in os.listdir("/etc/security/pwquality.conf.d/")
                    if f.endswith(".conf")
                )
            )
        content = ""
        for file in conf_files:
            if not os.path.exists(file):
                continue
            try:
                with open(file, "r") as f:
                    content += f.read() + "\n"
            except Exception:
                continue
        for key, expected in param.items():
            match = re.search(f"^\\s*{key}\\s*=\\s*(-?\\d+)", content, re.MULTILINE)
            if not match:
                return (False, f"{key} parametresi bulunamadı.")
            value = int(match.group(1))
            if key == "minclass" and value < int(expected):
                return (False, f"{key}={value}, beklenen ≥ {expected}")
            elif key != "minclass" and value > 0:
                return (False, f"{key}={value}, 0 veya negatif olmalı (ör: -1)")
        pam_check = subprocess.run(
            [
                "grep",
                "-Psi",
                "pam_pwquality\\.so.*(minclass|[dulo]credit)",
                "/etc/pam.d/common-password",
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        if pam_check.stdout.strip():
            return (
                False,
                f"common-password içinde uygunsuz pam_pwquality argümanları bulundu:\n{pam_check.stdout}",
            )
        return (True, "Parola karmaşıklığı CIS gereksinimlerine uygun.")
    except Exception as e:
        return (False, f"Hata: {str(e)}")


def apply_pw_complexity(username=None, param=None):
    try:
        param = param or {
            "minclass": 3,
            "dcredit": -1,
            "ucredit": -1,
            "lcredit": -1,
            "ocredit": -1,
        }
        ok, msg = check_pw_complexity(param)
        if ok:
            return (True, f"Zaten uyumlu: {msg}")
        run_command(
            ["sed", "-ri", "/^\\s*(minclass|[dulo]credit)\\s*=/d", PWQUALITY_CONF]
        )
        os.makedirs("/etc/security/pwquality.conf.d/", exist_ok=True)
        with open(PWQUALITY_CONF_D, "w") as f:
            for key in ["minclass", "dcredit", "ucredit", "lcredit", "ocredit"]:
                f.write(f"{key} = {param.get(key, -1)}\n")
        pam_conf = PAM_CONFIG_DIR
        success, output = run_command(
            [
                "grep",
                "-Pl",
                "pam_pwquality\\.so.*(minclass|[dulo]credit)",
                f"{pam_conf}*",
            ]
        )
        if success and output:
            for file in output.splitlines():
                run_command(
                    [
                        "sed",
                        "-ri",
                        "s/\\b(minclass|[dulo]credit)\\s*=\\s*-?\\d+\\b//g",
                        file,
                    ]
                )
                logger.info(
                    f"[apply_pw_complexity] {file} içindeki eski argümanlar temizlendi."
                )
        return (True, f"Parola karmaşıklık ayarları başarıyla uygulandı: {param}")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.3.2.3][APPLY] {msg}")
        return (False, f"Hata: {msg}")


COMMON_PASSWORD = "/etc/pam.d/common-password"


def check_maxrepeat(expected_value=3):
    try:
        logger.info("[check_maxrepeat] Parola maxrepeat ayarları kontrol ediliyor...")
        current_value = None
        conf_files = [PWQUALITY_CONF]
        if os.path.isdir("/etc/security/pwquality.conf.d/"):
            conf_files += [
                os.path.join("/etc/security/pwquality.conf.d/", f)
                for f in os.listdir("/etc/security/pwquality.conf.d/")
                if f.endswith(".conf")
            ]
        for file in conf_files:
            try:
                with open(file, "r") as f:
                    for line in f:
                        if re.match("^\\s*maxrepeat\\s*=", line):
                            current_value = int(line.split("=")[1].strip())
                            break
            except Exception:
                continue
        pam_check = subprocess.run(
            [
                "grep",
                "-Psi",
                "^\\s*password.*pam_pwquality\\.so.*maxrepeat\\s*=\\s*(0|[4-9]|[1-9][0-9]+)\\b",
                COMMON_PASSWORD,
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        if pam_check.stdout.strip():
            return (
                False,
                f"common-password içinde uygunsuz maxrepeat bulundu:\n{pam_check.stdout}",
            )
        if current_value is None:
            return (False, "maxrepeat parametresi tanımlı değil.")
        if 1 <= current_value <= expected_value:
            return (True, f"maxrepeat uygun: {current_value}")
        else:
            return (
                False,
                f"maxrepeat uygunsuz: {current_value} (1–{expected_value} olmalı, 0 olmamalı)",
            )
    except Exception as e:
        return (False, f"Hata: {str(e)}")


def apply_maxrepeat(username=None, param=None):
    try:
        desired_value = int(param.get("maxrepeat", 3)) if param else 3
        logger.info(f"[apply_maxrepeat] maxrepeat {desired_value} olarak uygulanacak.")
        ok, msg = check_maxrepeat(expected_value=desired_value)
        if ok:
            return (True, f"Zaten uyumlu: {msg}")
        run_command(["sed", "-ri", "/^\\s*maxrepeat\\s*=/d", PWQUALITY_CONF])
        os.makedirs(os.path.dirname(PWQUALITY_CONF_D), exist_ok=True)
        with open(PWQUALITY_CONF_D, "w") as f:
            f.write(f"maxrepeat = {desired_value}\n")
        logger.info(
            f"[apply_maxrepeat] {PWQUALITY_CONF_D} dosyasına maxrepeat = {desired_value} yazıldı."
        )
        pam_dir = "/usr/share/pam-configs"
        success, output = run_command(
            ["grep", "-Pl", "pam_pwquality\\.so.*maxrepeat", f"{pam_dir}/*"]
        )
        if success and output:
            for file in output.splitlines():
                run_command(["sed", "-ri", "s/\\bmaxrepeat\\s*=\\s*[0-9]+\\b//g", file])
                logger.info(
                    f"[apply_maxrepeat] {file} içindeki maxrepeat argümanı temizlendi."
                )
        logger.info("[CIS 5.3.3.2.4][APPLY] pam-auth-update çalıştırılıyor...")
        run_command(["pam-auth-update", "--package"])
        return (True, f"maxrepeat = {desired_value} olarak ayarlandı.")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.3.2.4 ][APPLY] {msg}")
        return (False, f"Hata: {msg}")


PWQUALITY_CONF_D = "/etc/security/pwquality.conf.d/50-pwmaxsequence.conf"

PWQUALITY_DIR = "/etc/security/pwquality.conf.d"


def check_maxsequence(expected_value=3):
    try:
        logger.info(
            "[check_maxsequence] Parola maxsequence ayarları kontrol ediliyor..."
        )
        conf_files = [PWQUALITY_CONF]
        if os.path.isdir(PWQUALITY_DIR):
            conf_files.extend(
                (
                    os.path.join(PWQUALITY_DIR, f)
                    for f in os.listdir(PWQUALITY_DIR)
                    if f.endswith(".conf")
                )
            )
        found_value = None
        success, output = run_command(
            ["grep", "-Psi", "^\\s*maxsequence\\s*=\\s*[0-9]+", *conf_files]
        )
        if success and output:
            for line in output.splitlines():
                match = re.search("maxsequence\\s*=\\s*(\\d+)", line)
                if match:
                    found_value = int(match.group(1))
                    break
        success, pam_output = run_command(
            [
                "grep",
                "-Psi",
                "^\\s*password.*pam_pwquality\\.so.*maxsequence\\s*=\\s*(0|[4-9]|[1-9][0-9]+)\\b",
                COMMON_PASSWORD,
            ]
        )
        if success and pam_output.strip():
            return (
                False,
                f"common-password içinde hatalı maxsequence parametresi bulundu:\n{pam_output}",
            )
        if found_value is None:
            return (False, "maxsequence parametresi bulunamadı.")
        if found_value == 0:
            return (False, f"maxsequence={found_value}, 0 olmamalı")
        if found_value > expected_value:
            return (
                False,
                f"maxsequence={found_value}, {expected_value} veya daha az olmalı",
            )
        return (True, f"maxsequence={found_value}, CIS uyumlu.")
    except Exception as e:
        return (False, f"Hata: {str(e)}")


def apply_maxsequence(username=None, param=None):
    try:
        desired_value = int(param.get("value", 3)) if param else 3
        logger.info(
            f"[apply_maxsequence] maxsequence {desired_value} olarak uygulanacak..."
        )
        ok, msg = check_maxsequence(expected_value=desired_value)
        if ok:
            return (True, f"Zaten uyumlu: {msg}")
        run_command(["sed", "-ri", "/^\\s*maxsequence\\s*=/d", PWQUALITY_CONF])
        os.makedirs(os.path.dirname(PWQUALITY_CONF_D), exist_ok=True)
        with open(PWQUALITY_CONF_D, "w") as f:
            f.write(f"maxsequence = {desired_value}\n")
        logger.info(
            f"[apply_maxsequence] {PWQUALITY_CONF_D} dosyasına maxsequence = {desired_value} yazıldı."
        )
        pam_dir = "/usr/share/pam-configs"
        success, output = run_command(
            ["grep", "-Pl", "pam_pwquality\\.so.*maxsequence", f"{pam_dir}/*"]
        )
        if success and output:
            for file in output.splitlines():
                run_command(
                    ["sed", "-ri", "s/\\bmaxsequence\\s*=\\s*[0-9]+\\b//g", file]
                )
                logger.info(
                    f"[apply_maxsequence] {file} içindeki maxsequence argümanı temizlendi."
                )
        return (
            True,
            f"maxsequence = {desired_value} olarak ayarlandı ve eski tanımlar temizlendi.",
        )
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.3.2.5][APPLY] {msg}")
        return (False, f"Hata: {msg}")


DICTCHECK_CONF = os.path.join(PWQUALITY_DIR, "50-dictcheck.conf")

PAM_CONFIG_DIR = "/usr/share/pam-configs"


def check_dictcheck(expected_value=1):
    try:
        conf_files = [PWQUALITY_CONF]
        if os.path.isdir(PWQUALITY_DIR):
            conf_files.extend(
                (
                    os.path.join(PWQUALITY_DIR, f)
                    for f in os.listdir(PWQUALITY_DIR)
                    if f.endswith(".conf")
                )
            )
        for path in conf_files:
            if not os.path.isfile(path):
                continue
            with open(path, "r") as f:
                for line in f:
                    if re.match("^\\s*dictcheck\\s*=\\s*0\\b", line):
                        return (False, f"{path} içinde dictcheck=0 bulundu.")
        if os.path.isfile(COMMON_PASSWORD):
            with open(COMMON_PASSWORD, "r") as f:
                for line in f:
                    if "pam_pwquality.so" in line and "dictcheck=0" in line:
                        return (False, f"{COMMON_PASSWORD} içinde dictcheck=0 bulundu.")
        if os.path.isfile(DICTCHECK_CONF):
            with open(DICTCHECK_CONF, "r") as f:
                match = re.search(
                    "^\\s*dictcheck\\s*=\\s*(\\d+)", f.read(), re.MULTILINE
                )
                if match and int(match.group(1)) == expected_value:
                    return (
                        True,
                        f"dictcheck = {expected_value} etkin ({DICTCHECK_CONF})",
                    )
                else:
                    return (
                        False,
                        f"{DICTCHECK_CONF} içinde dictcheck değeri beklenenden farklı.",
                    )
        return (False, "dictcheck=1 tanımı açıkça bulunamadı (varsayılan olabilir).")
    except Exception as e:
        return (False, f"Hata: {e}")


def apply_dictcheck(username=None, param=None):
    try:
        expected_value = int(param.get("value", 1)) if param else 1
        ok, msg = check_dictcheck(expected_value)
        if ok:
            return (True, f"Zaten uyumlu: {msg}")
        logger.info(f"[apply_dictcheck] Uyumsuz: {msg} → Düzeltiliyor...")
        for path in (
            [PWQUALITY_CONF]
            + [
                os.path.join(PWQUALITY_DIR, f)
                for f in os.listdir(PWQUALITY_DIR)
                if f.endswith(".conf")
            ]
            if os.path.isdir(PWQUALITY_DIR)
            else [PWQUALITY_CONF]
        ):
            if os.path.isfile(path):
                run_command(["sed", "-ri", "s/^\\s*dictcheck\\s*=\\s*0\\b/# &/", path])
        if os.path.isfile(COMMON_PASSWORD):
            run_command(
                ["sed", "-ri", "s/\\bdictcheck\\s*=\\s*0\\b//g", COMMON_PASSWORD]
            )
        success, output = run_command(
            ["grep", "-Pl", "pam_pwquality\\.so.*dictcheck", f"{PAM_CONFIG_DIR}/*"]
        )
        if success and output:
            for f in output.splitlines():
                run_command(["sed", "-ri", "s/\\bdictcheck\\s*=\\s*\\d+\\b//g", f])
                logger.info(
                    f"[apply_dictcheck] {f} içindeki dictcheck parametresi temizlendi."
                )
        os.makedirs(PWQUALITY_DIR, exist_ok=True)
        with open(DICTCHECK_CONF, "w") as f:
            f.write(f"dictcheck = {expected_value}\n")
        logger.info(
            f"[apply_dictcheck] dictcheck={expected_value} olarak ayarlandı ({DICTCHECK_CONF})"
        )
        final_ok, final_msg = check_dictcheck(expected_value)
        if final_ok:
            return (True, final_msg)
        else:
            return (False, f"Ayar uygulandı ancak doğrulama başarısız: {final_msg}")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[CIS 5.3.3.2.6][APPLY] {msg}")
        return (False, msg)


ENFORCING_CONF = os.path.join(PWQUALITY_DIR, "50-enforcing.conf")


def check_enforcing(expected_value=1):
    cmd1 = [
        "grep",
        "-PHsi",
        "^\\h*enforcing\\h*=\\h*0\\b",
        PWQUALITY_CONF,
        f"{PWQUALITY_DIR}/*.conf",
    ]
    ok1, out1 = run_command(cmd1)
    if ok1 and out1.strip():
        return (False, f"enforcing=0 bulundu:\n{out1}")
    cmd2 = [
        "grep",
        "-PHsi",
        "^\\h*password\\h+[^#\\n\\r]+\\h+pam_pwquality\\.so\\h+([^#\\n\\r]+\\h+)?enforcing=0\\b",
        COMMON_PASSWORD,
    ]
    ok2, out2 = run_command(cmd2)
    if ok2 and out2.strip():
        return (False, f"PAM override enforcing=0 bulundu:\n{out2}")
    if os.path.isfile(ENFORCING_CONF):
        with open(ENFORCING_CONF, "r") as f:
            content = f.read()
        m = re.search("^\\s*enforcing\\s*=\\s*(\\d+)", content, re.MULTILINE)
        if m and int(m.group(1)) == expected_value:
            return (True, f"enforcing={expected_value} aktif ({ENFORCING_CONF})")
    return (False, "enforcing=1 tanımı bulunamadı.")


def apply_enforcing(username=None, param=None):
    expected_value = int(param.get("value", 1)) if param else 1
    ok, msg = check_enforcing(expected_value)
    if ok:
        return (True, f"Zaten uyumlu: {msg}")
    logger.info(f"[apply_enforcing] Uyum dışı: {msg} → düzeltiliyor...")
    cmd3 = [
        "grep",
        "-Pl",
        "\\bpam_pwquality\\.so\\h+([^#\\n\\r]+\\h+)?enforcing=0\\b",
        f"{PAM_CONFIG_DIR}/*",
    ]
    ok3, out3 = run_command(cmd3)
    if ok3 and out3.strip():
        for conf in out3.splitlines():
            run_command(["sed", "-ri", "s/\\benforcing\\s*=\\s*0\\b//g", conf])
            logger.info(f"[apply_enforcing] PAM override temizlendi: {conf}")
    cmd4 = [
        "sed",
        "-ri",
        "s/^\\s*enforcing\\s*=\\s*0/# &/",
        PWQUALITY_CONF,
        f"{PWQUALITY_DIR}/*.conf",
    ]
    run_command(cmd4)
    logger.info("[apply_enforcing] pwquality enforcing=0 satırları yorumlandı")
    os.makedirs(PWQUALITY_DIR, exist_ok=True)
    with open(ENFORCING_CONF, "w") as f:
        f.write(f"enforcing = {expected_value}\n")
    logger.info(
        f"[apply_enforcing] enforcing={expected_value} yazıldı: {ENFORCING_CONF}"
    )
    final_ok, final_msg = check_enforcing(expected_value)
    return (final_ok, final_msg)


PWQUALITY_FILE = os.path.join(PWQUALITY_DIR, "50-pwroot.conf")


def check_enforce_for_root():
    try:
        config_files = [PWQUALITY_CONF] + glob.glob(f"{PWQUALITY_DIR}/*.conf")
        found = False
        for file in config_files:
            if os.path.exists(file):
                with open(file, "r") as f:
                    for line in f:
                        if re.match("^[ \\t]*enforce_for_root\\b", line):
                            found = True
                            break
        if found:
            return (True, "enforce_for_root aktif (uyumlu)")
        return (False, "enforce_for_root bulunamadı (uyumsuz)")
    except Exception as e:
        return (False, f"Hata: {e}")


def apply_enforce_for_root(username=None, param=None):
    try:
        ok, msg = check_enforce_for_root()
        if ok:
            logger.info(f"[apply_enforce_for_root] Zaten uyumlu: {msg}")
            return (True, msg)
        logger.info(f"[apply_enforce_for_root] Uyumsuz: {msg} → Düzeltiliyor...")
        for file in [PWQUALITY_CONF] + glob.glob(f"{PWQUALITY_DIR}/*.conf"):
            if os.path.exists(file):
                run_command(["sed", "-ri", "s/^\\s*enforce_for_root\\b/# &/", file])
        os.makedirs(PWQUALITY_DIR, exist_ok=True)
        with open(PWQUALITY_FILE, "w") as f:
            f.write("enforce_for_root\n")
        logger.info(
            f"[apply_enforce_for_root] enforce_for_root eklendi ({PWQUALITY_FILE})"
        )
        ok, msg = check_enforce_for_root()
        return (ok, msg)
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[apply_enforce_for_root] Yazma hatası: {msg}")
        return (False, f"enforce_for_root ayarlanamadı: {msg}")


PAM_PROFILE = "/usr/share/pam-configs/pwhistory"

DEFAULT_REMEMBER = 24


def check_password_reuse(param=None):
    try:
        expected_remember = (
            int(param.get("remember", DEFAULT_REMEMBER)) if param else DEFAULT_REMEMBER
        )
        if not os.path.exists(COMMON_PASSWORD):
            return (False, f"{COMMON_PASSWORD} bulunamadı.")
        with open(COMMON_PASSWORD, "r") as f:
            content = f.read()
        match = re.search("pam_pwhistory\\.so.*remember=(\\d+)", content)
        if not match:
            return (False, "pam_pwhistory.so satırı bulunamadı.")
        current_remember = int(match.group(1))
        if current_remember >= expected_remember:
            return (
                True,
                f"pam_pwhistory remember={current_remember} (uyumlu ≥{expected_remember})",
            )
        else:
            return (
                False,
                f"pam_pwhistory remember={current_remember}, beklenen ≥{expected_remember}",
            )
    except Exception as e:
        return (False, f"Hata: {e}")


def apply_password_history_remember(username=None, param=None):
    try:
        remember_val = (
            int(param.get("remember", DEFAULT_REMEMBER)) if param else DEFAULT_REMEMBER
        )
        ok, msg = check_password_reuse({"remember": remember_val})
        if ok:
            return (True, f"Zaten uyumlu: {msg}")
        logger.info(
            f"[apply_password_history_remember] Uyumsuz: {msg} → Düzeltiliyor..."
        )
        profile_content = f"Name: pwhistory password history checking\nDefault: yes\nPriority: 1024\nPassword-Type: Primary\nPassword:\n    requisite pam_pwhistory.so remember={remember_val} enforce_for_root try_first_pass use_authtok\n"
        with open(PAM_PROFILE, "w") as f:
            f.write(profile_content)
        run_command(["pam-auth-update", "--enable", "pwhistory", "--force"])
        logger.info(
            f"[apply_password_history_remember] pam_pwhistory remember={remember_val} olarak etkinleştirildi."
        )
        ok, msg = check_password_reuse({"remember": remember_val})
        return (ok, msg)
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[apply_password_history_remember] {msg}")
        return (False, msg)


def check_password_history_enforce_for_root(param=None):
    try:
        expected_remember = (
            int(param.get("remember", DEFAULT_REMEMBER)) if param else DEFAULT_REMEMBER
        )
        if not os.path.exists(COMMON_PASSWORD):
            return (False, f"{COMMON_PASSWORD} bulunamadı.")
        with open(COMMON_PASSWORD, "r") as f:
            content = f.read()
        match = re.search(
            "pam_pwhistory\\.so.*remember=(\\d+).*enforce_for_root", content
        )
        if match:
            current_remember = int(match.group(1))
            if current_remember >= expected_remember:
                return (
                    True,
                    f"pam_pwhistory.so enforce_for_root aktif ve remember={current_remember} (uyumlu)",
                )
            else:
                return (
                    False,
                    f"remember={current_remember}, beklenen ≥{expected_remember}",
                )
        else:
            return (False, "pam_pwhistory.so enforce_for_root bulunamadı.")
    except Exception as e:
        return (False, f"Hata: {e}")


def apply_password_history_enforce_for_root(username=None, param=None):
    try:
        remember_val = (
            int(param.get("remember", DEFAULT_REMEMBER)) if param else DEFAULT_REMEMBER
        )
        ok, msg = check_password_history_enforce_for_root({"remember": remember_val})
        if ok:
            logger.info(f"[apply_password_history_enforce_for_root] {msg}")
            return (True, msg)
        logger.info(
            f"[apply_password_history_enforce_for_root] Uyumsuz: {msg} → Düzeltiliyor..."
        )
        profile_content = f"Name: pwhistory password history checking\nDefault: yes\nPriority: 1024\nPassword-Type: Primary\nPassword:\n    requisite pam_pwhistory.so remember={remember_val} enforce_for_root try_first_pass use_authtok\n"
        with open(PWHISTORY_PROFILE_PATH, "w") as f:
            f.write(profile_content)
        run_command(["pam-auth-update", "--enable", "pwhistory", "--force"])
        logger.info(
            "[apply_password_history_enforce_for_root] enforce_for_root eklendi ve pwhistory etkinleştirildi"
        )
        ok, msg = check_password_history_enforce_for_root({"remember": remember_val})
        return (ok, msg)
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[apply_password_history_enforce_for_root] {msg}")
        return (False, msg)


def check_password_history_use_authtok():
    grep_cmd = ["grep", "-Psi", "pam_pwhistory\\.so.*use_authtok\\b", COMMON_PASSWORD]
    success, output = run_command(grep_cmd)
    if success and output.strip():
        return (True, "pam_pwhistory.so satırında use_authtok bulundu (uyumlu)")
    else:
        return (False, f"{COMMON_PASSWORD} içinde use_authtok bulunamadı")


def apply_password_history_use_authtok(username=None, param=None):
    compliant, message = check_password_history_use_authtok()
    if compliant:
        logger.info(f"[apply_password_history_use_authtok] {message}")
        return (True, message)
    logger.info(
        f"[apply_password_history_use_authtok] Uyumlu değil: {message} → Düzeltiliyor..."
    )
    try:
        remember_val = (
            int(param.get("remember", DEFAULT_REMEMBER)) if param else DEFAULT_REMEMBER
        )
        profile_content = f"Name: pwhistory password history checking\nDefault: yes\nPriority: 1024\nPassword-Type: Primary\nPassword:\n    requisite pam_pwhistory.so remember={remember_val} enforce_for_root try_first_pass use_authtok\n"
        with open(PWHISTORY_PROFILE_PATH, "w") as f:
            f.write(profile_content)
        run_command(["pam-auth-update", "--enable", "pwhistory", "--force"])
        final_ok, final_msg = check_password_history_use_authtok()
        if final_ok:
            return (True, f"use_authtok eklendi ve doğrulandı ({final_msg})")
        else:
            return (False, f"Uygulama sonrası hala uyumsuz: {final_msg}")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[apply_password_history_use_authtok] {msg}")
        return (False, msg)


COMMON_PAM_FILES = [
    "/etc/pam.d/common-password",
    "/etc/pam.d/common-auth",
    "/etc/pam.d/common-account",
    "/etc/pam.d/common-session",
    "/etc/pam.d/common-session-noninteractive",
]

UNIX_PROFILE = "/usr/share/pam-configs/unix"


def check_pam_unix_nullok():
    grep_cmd = [
        "grep",
        "-PHs",
        "^\\s*[^#\\n\\r]+\\s+pam_unix\\.so\\s+.*\\bnullok\\b",
        *COMMON_PAM_FILES,
    ]
    success, output = run_command(grep_cmd)
    if success and output.strip():
        return (False, f"Uyumsuzluk bulundu: {output.strip()}")
    else:
        return (True, "Uyumlu: pam_unix.so satırlarında nullok bulunmuyor.")


def apply_pam_unix_nullok(username=None, param=None):
    compliant, msg = check_pam_unix_nullok()
    if compliant:
        logger.info(f"[apply_pam_unix_nullok] {msg}")
        return (True, msg)
    logger.info(f"[apply_pam_unix_nullok] Uyumsuz: {msg} → Düzeltiliyor...")
    try:
        if not os.path.exists(UNIX_PROFILE):
            return (False, f"{UNIX_PROFILE} bulunamadı.")
        with open(UNIX_PROFILE, "r") as f:
            lines = f.readlines()
        new_lines = []
        changed = False
        for line in lines:
            if (
                "pam_unix.so" in line
                and "nullok" in line
                and (not line.strip().startswith("#"))
            ):
                new_line = re.sub("\\bnullok\\b", "", line)
                new_lines.append(new_line)
                changed = True
            else:
                new_lines.append(line)
        if changed:
            with open(UNIX_PROFILE, "w") as f:
                f.writelines(new_lines)
            run_command(["pam-auth-update", "--enable", "unix", "--force"])
            logger.info(
                "[apply_pam_unix_nullok] nullok kaldırıldı ve pam-auth-update çalıştırıldı."
            )
        final_ok, final_msg = check_pam_unix_nullok()
        if final_ok:
            return (True, "nullok kaldırıldı, sistem CIS'e uyumlu hale getirildi.")
        else:
            return (False, f"Düzeltme sonrası hala uyumsuz: {final_msg}")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[apply_pam_unix_nullok] {msg}")
        return (False, msg)


def check_pam_unix_strong_hash(param=None):
    algo = None
    if param and isinstance(param, dict):
        algo = param.get("algo", "").lower()
    if algo in ("sha512", "yescrypt"):
        pattern = f"^\\h*password\\s+([^#\\n\\r]+)\\s+pam_unix\\.so\\s+([^#\\n\\r]+\\s+)?{algo}\\b"
    else:
        pattern = "^\\h*password\\s+([^#\\n\\r]+)\\s+pam_unix\\.so\\s+([^#\\n\\r]+\\s+)?(sha512|yescrypt)\\b"
    check_cmd = ["grep", "-PH", pattern, "/etc/pam.d/common-password"]
    success, output = run_command(check_cmd)
    if success and output.strip():
        logger.info(
            f"[CHECK][pam_unix_strong_hash] Uyumlu. Güçlü hash algoritması kullanılıyor: {output.strip()}"
        )
        return (True, "Uyumlu")
    elif algo:
        logger.warning(
            f"[CHECK][pam_unix_strong_hash] Uyumsuzluk. {algo} ayarlanmamış."
        )
        return (False, f"Uyumsuz: {algo} yok")
    else:
        logger.warning(
            "[CHECK][pam_unix_strong_hash] Uyumsuzluk. Güçlü hash algoritması ayarlanmamış."
        )
        return (False, "Uyumsuz")


def apply_pam_unix_strong_hash(username=None, param=None):
    try:
        algo = "sha512"
        if param and isinstance(param, dict):
            algo = param.get("algo", "sha512").lower()
        compliant, _ = check_pam_unix_strong_hash(param)
        if compliant:
            logger.info(
                "[APPLY][pam_unix_strong_hash] Sistem zaten uyumlu, işlem yapılmadı."
            )
            return (True, "Zaten uyumlu")
        logger.info(
            f"[APPLY][pam_unix_strong_hash] Uyumsuzluk tespit edildi, {algo} ayarlanıyor..."
        )
        file_to_edit = "/usr/share/pam-configs/unix"
        fix_cmd = [
            "sed",
            "-i",
            f"/pam_unix\\.so/ {{ s/\\(pam_unix\\.so.*\\)/\\1 {algo}/; }}",
            file_to_edit,
        ]
        success, output = run_command(fix_cmd)
        if not success:
            logger.error(
                f"[APPLY][pam_unix_strong_hash] Dosya düzenleme başarısız. Hata: {output}"
            )
            return (False, f"Hata: {output}")
        update_cmd = ["pam-auth-update", "--enable", "unix"]
        success, output = run_command(update_cmd)
        if not success:
            logger.error(
                f"[APPLY][pam_unix_strong_hash] pam-auth-update başarısız. Hata: {output}"
            )
            return (False, f"Hata: {output}")
        compliant, _ = check_pam_unix_strong_hash(param)
        if compliant:
            logger.info(
                f"[APPLY][pam_unix_strong_hash] Güçlü hash başarıyla {algo} olarak ayarlandı."
            )
            return (True, f"Düzeltme uygulandı: {algo}")
        else:
            logger.error(
                "[APPLY][pam_unix_strong_hash] Düzeltme başarısız, güçlü hash hala ayarlanmamış."
            )
            return (False, "Düzeltme başarısız")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[APPLY][pam_unix_strong_hash] Hata: {msg}")
        return (False, f"Hata: {msg}")


def check_pam_unix_use_authtok(param=None):
    check_cmd = [
        "grep",
        "-PHs",
        "--",
        "^\\s*password\\s+[^#\\n\\r]+\\s+pam_unix\\.so.*\\buse_authtok\\b",
        "/etc/pam.d/common-password",
    ]
    success, output = run_command(check_cmd)
    if success and output.strip():
        logger.info(
            "[CHECK][pam_unix_use_authtok] Uyumlu. 'use_authtok' parametresi ayarlı."
        )
        return (True, "Uyumlu")
    else:
        logger.warning(
            "[CHECK][pam_unix_use_authtok] Uyumsuzluk. 'use_authtok' parametresi ayarlanmamış."
        )
        return (False, "Uyumsuz")


def apply_pam_unix_use_authtok(username=None, param=None):
    try:
        compliant, _ = check_pam_unix_use_authtok(param)
        if compliant:
            logger.info(
                "[APPLY][pam_unix_use_authtok] Sistem zaten uyumlu, işlem yapılmadı."
            )
            return (True, "Zaten uyumlu")
        logger.info(
            "[APPLY][pam_unix_use_authtok] Uyumsuzluk tespit edildi, düzeltme başlatılıyor..."
        )
        file_to_edit = "/usr/share/pam-configs/unix"
        fix_cmd = [
            "sed",
            "-i",
            "/pam_unix\\.so/ { /use_authtok/! s/$/ use_authtok/ }",
            file_to_edit,
        ]
        success, output = run_command(fix_cmd)
        if not success:
            logger.error(
                f"[APPLY][pam_unix_use_authtok] Dosya düzenleme başarısız. Hata: {output}"
            )
            return (False, f"Hata: {output}")
        update_cmd = ["pam-auth-update", "--enable", "unix"]
        success, output = run_command(update_cmd)
        if not success:
            logger.error(
                f"[APPLY][pam_unix_use_authtok] pam-auth-update başarısız. Hata: {output}"
            )
            return (False, f"Hata: {output}")
        compliant, _ = check_pam_unix_use_authtok(param)
        if compliant:
            logger.info(
                "[APPLY][pam_unix_use_authtok] 'use_authtok' başarıyla eklendi ve sistem uyumlu hale getirildi."
            )
            return (True, "Düzeltme uygulandı")
        else:
            logger.error(
                "[APPLY][pam_unix_use_authtok] Düzeltme başarısız, 'use_authtok' hala eksik."
            )
            return (False, "Düzeltme başarısız")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[APPLY][pam_unix_use_authtok] Hata: {msg}")
        return (False, f"Hata: {msg}")

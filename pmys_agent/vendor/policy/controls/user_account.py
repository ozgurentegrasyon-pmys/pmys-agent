import os


import shutil

import re


from ..utils import run_command

from ..logger import logger


def check_password_hashing_algorithm(expected_algorithms=("SHA512", "YESCRYPT")):
    try:
        cmd = ["grep", "-Pi", "^\\s*ENCRYPT_METHOD\\s+\\w+", "/etc/login.defs"]
        success, out = run_command(cmd)
        if not success or not out.strip():
            return (False, "/etc/login.defs içinde ENCRYPT_METHOD bulunamadı")
        lines = [
            policy_line
            for policy_line in out.splitlines()
            if not policy_line.strip().startswith("#")
        ]
        if not lines:
            return (False, "Yalnızca yorum satırları bulundu, etkin satır yok")
        parts = lines[0].strip().split()
        if len(parts) < 2:
            return (False, f"ENCRYPT_METHOD satırı geçersiz: {lines[0]}")
        current_alg = parts[1].upper()
        if current_alg not in expected_algorithms:
            return (
                False,
                f"ENCRYPT_METHOD {current_alg}, beklenen {expected_algorithms}",
            )
        return (True, f"ENCRYPT_METHOD doğru: {current_alg}")
    except Exception as e:
        logger.error(f"[CIS 5.4.1.4][CHECK] Hata: {e}")
        return (False, str(e))


def apply_password_hashing_algorithm(username=None, param=None):
    try:
        param = param or {}
        expected_algorithm = param.get("expected_algorithm", "SHA512").upper()
        ok, msg = check_password_hashing_algorithm((expected_algorithm,))
        if ok:
            return (True, f"ENCRYPT_METHOD zaten uygun: {msg}")
        logger.info(
            f"[APPLY][password_hashing_algorithm] Uyumsuz: {msg} → Düzeltiliyor..."
        )
        login_defs = "/etc/login.defs"
        backup_file = f"{login_defs}.bak"
        try:
            shutil.copy(login_defs, backup_file)
            logger.info(
                f"[APPLY][password_hashing_algorithm] Yedek oluşturuldu: {backup_file}"
            )
        except Exception as e:
            logger.warning(f"[APPLY][password_hashing_algorithm] Yedekleme hatası: {e}")
        new_lines = []
        updated = False
        with open(login_defs, "r", encoding="utf-8") as f:
            for line in f:
                if re.match("^\\s*ENCRYPT_METHOD\\s+\\w+", line) and (
                    not line.strip().startswith("#")
                ):
                    new_lines.append(f"ENCRYPT_METHOD {expected_algorithm}\n")
                    updated = True
                else:
                    new_lines.append(line)
        if not updated:
            new_lines.append(f"\nENCRYPT_METHOD {expected_algorithm}\n")
        tmp_path = f"{login_defs}.tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.writelines(new_lines)
        os.replace(tmp_path, login_defs)
        logger.info(
            f"[APPLY][password_hashing_algorithm] /etc/login.defs güncellendi → ENCRYPT_METHOD {expected_algorithm}"
        )
        ok2, msg2 = check_password_hashing_algorithm((expected_algorithm,))
        if ok2:
            logger.info(
                f"[APPLY][password_hashing_algorithm] ENCRYPT_METHOD başarıyla {expected_algorithm} olarak ayarlandı."
            )
            return (
                True,
                f"ENCRYPT_METHOD başarıyla {expected_algorithm} olarak ayarlandı.",
            )
        else:
            logger.error(
                f"[APPLY][password_hashing_algorithm] Doğrulama başarısız: {msg2}"
            )
            return (False, f"Ayar sonrası doğrulama başarısız: {msg2}")
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[APPLY][password_hashing_algorithm] Hata: {msg}")
        return (False, msg)


def check_ensure_nologin_not_in_shells():
    try:
        command = ["grep", "-Ps", "^\\h*([^#\\n\\r]+)?/nologin\\b", "/etc/shells"]
        success, output = run_command(command)
        if success and output.strip():
            logger.warning("[CHECK][5.4.3.1] /etc/shells dosyasında 'nologin' bulundu.")
            return (False, "/etc/shells dosyasında 'nologin' bulundu.")
        else:
            logger.info("[CHECK][5.4.3.1] /etc/shells dosyasında 'nologin' bulunmuyor.")
            return (True, "/etc/shells dosyasında 'nologin' bulunmuyor.")
    except Exception as e:
        logger.error(f"[CHECK][5.4.3.1] Kontrol sırasında hata oluştu: {e}")
        return (False, str(e))


def apply_ensure_nologin_not_in_shells(username=None, param=None):
    try:
        success, message = check_ensure_nologin_not_in_shells()
        if success:
            return (True, "Herhangi bir işlem yapılmasına gerek yok.")
        command = ["sed", "-i", "/nologin/d", "/etc/shells"]
        success, output = run_command(command)
        if success:
            logger.info(
                "[APPLY][5.4.3.1] /etc/shells dosyasından 'nologin' kaldırıldı."
            )
            return (True, "/etc/shells dosyasından 'nologin' kaldırıldı.")
        else:
            logger.error(f"[APPLY][5.4.3.1] Düzenleme başarısız: {output}")
            return (False, output)
    except Exception as e:
        msg = f"Hata: {str(e)}"
        logger.error(f"[APPLY][5.4.3.1] İşlem sırasında hata oluştu: {msg}")
        return (False, msg)

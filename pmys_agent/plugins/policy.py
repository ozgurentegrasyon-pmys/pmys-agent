import json
import os
import re
from datetime import datetime, timedelta, timezone

import psutil


def verify_admin_account(account):
    import subprocess

    sudo = "/usr/bin/sudo"
    if os.path.isfile(sudo):
        access = subprocess.run(
            [sudo, "-n", "-l", "-U", account, "-u", "root", "--", sudo],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        if access.returncode == 0:
            return
    raise ValueError("Varsayılan LAPS hesabı istemcide yerel yönetici olarak tanımlanmalıdır.")


class Plugin:
    def __init__(self, context):
        self.context = context
        self.state_file = context.data_dir / "policy-applied.json"

    def collect(self):
        return {
            "logged_in_users": sorted(
                {user.name for user in psutil.users() if user.name}
            ),
            "version": 1,
        }

    def execute(self, action, payload):
        if not isinstance(payload, dict):
            raise ValueError("Geçersiz politika görevi.")
        target = payload.get("client_uuid") or payload.get("uuid")
        if target and target != self.context.device_id:
            raise ValueError("Policy task targets another device")
        if action == "apply_policies":
            result = self._apply_policies(payload)
        elif action == "set_local_admin_password":
            result = self._rotate_password(payload)
        else:
            raise ValueError("Unsupported policy action")
        result["pmys_task_id"] = payload.get("pmys_task_id")
        return result

    def _apply_policies(self, payload):
        from ..vendor.policy import policies
        from ..vendor.policy.validation import checked

        groups = payload.get("policies") or {}
        desired = list(groups.get("user", [])) + list(groups.get("client", []))
        previous = (
            json.loads(self.state_file.read_text()) if self.state_file.exists() else []
        )
        desired_keys = {
            (item["policy_type__name"], item.get("username")) for item in desired
        }
        results = []
        retained = []
        previous_by_key = {
            (item["policy_type__name"], item.get("username")): item for item in previous
        }
        for item in previous:
            name = item["policy_type__name"]
            if (name, item.get("username")) in desired_keys:
                continue
            results.append(
                {
                    "policy_type": name,
                    "source": item.get("source", "client"),
                    "success": False,
                    "message": "Daha önce uygulanan politikanın geri alınması için yerel yöneticiye başvurun.",
                }
            )
            retained.append(item)
        for item in desired:
            name = item.get("policy_type__name", "")
            function = policies.SUPPORTED.get(name)
            entry = {
                "policy_type": name,
                "username": item.get("username"),
                "source": item.get("source", "client"),
            }
            if function is None:
                results.append(
                    {**entry, "success": False, "message": "Tanımsız politika tipi."}
                )
                continue
            try:
                parameters = checked(
                    name, item.get("username"), item.get("parameters", {})
                )
                success, message = function(item.get("username"), parameters)
                results.append(
                    {**entry, "success": bool(success), "message": str(message)}
                )
                if success:
                    retained.append(item)
                elif (name, item.get("username")) in previous_by_key:
                    retained.append(previous_by_key[(name, item.get("username"))])
            except Exception as error:
                results.append({**entry, "success": False, "message": str(error)})
                if (name, item.get("username")) in previous_by_key:
                    retained.append(previous_by_key[(name, item.get("username"))])
        self.context.data_dir.mkdir(parents=True, exist_ok=True)
        temporary = self.state_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(retained, ensure_ascii=False), encoding="utf-8")
        os.chmod(temporary, 0o600)
        temporary.replace(self.state_file)
        return {"success": all(item["success"] for item in results), "results": results}

    def _rotate_password(self, payload):
        from ..vendor.policy import laps_worker as native

        account = payload.get("account") or "Administrator"
        from pathlib import Path
        import pwd
        from urllib.parse import urlsplit
        from ..local_access import approved_entries

        if urlsplit(self.context.server_url).scheme != "https":
            raise ValueError("Parola döndürme HTTPS bağlantısı gerektirir.")
        if not isinstance(account, str) or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", account
        ):
            raise ValueError("Geçersiz hesap adı.")
        if account not in approved_entries(Path("/etc/pmys-agent/laps-accounts")):
            raise ValueError("Hesap yerel yönetici tarafından yetkilendirilmemiş.")
        local_account = any(
            line.split(":", 1)[0] == account
            for line in Path("/etc/passwd").read_text().splitlines()
        )
        if not local_account or not 1000 <= pwd.getpwnam(account).pw_uid < 65534:
            raise ValueError("Hesap yerel etkileşimli hesapla eşleşmiyor.")
        if not native.password_is_active(account):
            raise ValueError(
                "Kilitli veya parolasız bir hesap için parola döndürülemez."
            )
        if (payload.get("rename") or {}).get("enabled"):
            raise ValueError("Hesap yeniden adlandırma desteklenmiyor.")
        policy = payload.get("policy") or {}
        length = int(policy.get("length", 16))
        if not 16 <= length <= 128:
            raise ValueError("Password length must be between 16 and 128")
        post = payload.get("post_auth") or {}
        post_action = post.get("action", "none")
        if post_action != "none":
            raise ValueError("Unsupported post-auth action")
        rotation_days = int(policy.get("rotation_days", 30))
        delay_minutes = int(post.get("delay_minutes", 0))
        if not 0 <= rotation_days <= 3650 or delay_minutes < 0:
            raise ValueError("Rotation days and action delay cannot be negative")
        expires = (
            datetime.now(timezone.utc) + timedelta(days=rotation_days)
            if rotation_days > 0
            else None
        )
        if account == "Administrator":
            verify_admin_account(account)
        password = native.generate_password(
            length,
            bool(policy.get("use_upper", True)),
            bool(policy.get("use_lower", True)),
            bool(policy.get("use_digits", True)),
            bool(policy.get("use_symbols", True)),
        )
        native.set_password_age(
            account, rotation_days, bool(policy.get("enforce_max_age", True))
        )
        native.set_password(account, password)
        result = {
            "success": True,
            "account": account,
            "password": password,
            "expires_at": expires.isoformat() if expires else None,
        }
        return result

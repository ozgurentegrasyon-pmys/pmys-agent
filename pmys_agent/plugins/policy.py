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


def assignment_key(item):
    name = item["policy_type__name"]
    values = item.get("parameters") or {}
    target = None
    if name == "check_shared_directory_permissions":
        target = str(values.get("directory", "")).rstrip("/")
    elif name == "enforce_file_permissions":
        target = values.get("file_path")
    elif name == "enforce_mount_option":
        target = [values.get("mount_point"), values.get("mount_option")]
    return json.dumps(
        [
            name,
            item.get("source", "client"),
            item.get("username"),
            item.get("id"),
            target,
        ],
        ensure_ascii=False,
    )


def result_entry(item):
    return {
        "policy_type": item["policy_type__name"],
        "policy_id": item.get("id"),
        "username": item.get("username"),
        "source": item.get("source", "client"),
    }


SCREEN_RULES = {"apply_screensaver_timeout", "apply_auto_lock_screen"}
AUDIT_RULES = {
    "check_home_is_separate_partition",
    "check_var_is_separate_partition",
    "check_tmp_is_separate_partition",
    "audit_pending_updates",
    "audit_gpg_keys",
}


def requested_policies(payload):
    groups = payload.get("policies")
    if not isinstance(groups, dict) or set(groups) - {"user", "client"}:
        raise ValueError("Politika listesi eksik veya geçersiz.")
    from ..vendor.policy.file_history import PATHS, contents
    from ..vendor.policy.validation import checked

    selected = {}
    files = {}
    for group in ("user", "client"):
        items = groups.get(group, [])
        if not isinstance(items, list):
            raise ValueError("Politika listesi geçersiz.")
        for item in items:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("policy_type__name"), str)
                or not item["policy_type__name"].strip()
                or not isinstance(item.get("parameters", {}), dict)
                or item.get("source", group) != group
                or (group == "user" and not item.get("username"))
                or (group == "client" and item.get("username"))
            ):
                raise ValueError("Politika ataması doğrulanamadı.")
            item = {**item, "source": group}
            name = item["policy_type__name"]
            if name in PATHS:
                values = checked(name, item.get("username"), item.get("parameters", {}))
                data = contents(name, values)
                if name in files and files[name] != data:
                    raise ValueError("Aynı ayara farklı değerler atanamaz.")
                files[name] = data
            key = assignment_key(item)
            if key in selected and selected[key] != item:
                raise ValueError("Aynı atama için çelişkili ayarlar gönderildi.")
            selected[key] = item
    return list(selected.values())


class Plugin:
    def __init__(self, context):
        self.context = context
        self.state_file = context.data_dir / "policy-applied.json"

    def collect(self):
        from ..vendor.policy.policies import SUPPORTED

        return {
            "supported_policy_types": sorted(SUPPORTED),
            "logged_in_users": sorted({user.name for user in psutil.users() if user.name}),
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

        from ..vendor.policy.xfce_timeout import TimeoutHistory

        from ..vendor.policy.file_history import FileHistory, PATHS, PROFILE

        desired = requested_policies(payload)
        history = TimeoutHistory(self.context.data_dir)
        files = FileHistory(self.context.data_dir)
        previous = json.loads(self.state_file.read_text()) if self.state_file.exists() else []
        saved_keys = {assignment_key(item) for item in previous}
        for owner in (*history.assignments(), *files.assignments()):
            if owner not in saved_keys:
                name, source, username, policy_id, _ = json.loads(owner)
                previous.append(
                    {
                        "policy_type__name": name,
                        "source": source,
                        "username": username,
                        "id": policy_id,
                    }
                )
        desired_keys = {assignment_key(item) for item in desired}
        results = []
        retained = []
        previous_by_key = {assignment_key(item): item for item in previous}
        for item in previous:
            name = item["policy_type__name"]
            key = assignment_key(item)
            if key in desired_keys:
                continue
            entry = result_entry(item)
            if name in AUDIT_RULES:
                results.append({**entry, "success": True, "message": "Denetim ataması kaldırıldı."})
                continue
            if name in PATHS:
                try:
                    success, message = files.restore(name, key)
                except Exception as error:
                    success, message = False, str(error)
                results.append({**entry, "success": success, "message": message})
                if not success:
                    retained.append(item)
                continue
            if name in SCREEN_RULES:
                try:
                    restored = history.restore(key)
                except Exception as error:
                    restored = False, str(error)
                if restored is not None:
                    success, message = restored
                    results.append({**entry, "success": success, "message": message})
                    if not success:
                        retained.append(item)
                    continue
            results.append(
                {
                    **entry,
                    "success": False,
                    "message": "Daha önce uygulanan politikanın geri alınması için yerel yöneticiye başvurun.",
                }
            )
            retained.append(item)
        for item in desired:
            name = item.get("policy_type__name", "")
            function = policies.SUPPORTED.get(name)
            key = assignment_key(item)
            track = True
            entry = result_entry(item)
            if function is None:
                results.append({**entry, "success": False, "message": "Tanımsız politika tipi."})
                if key in previous_by_key:
                    retained.append(previous_by_key[key])
                continue
            try:
                parameters = checked(name, item.get("username"), item.get("parameters", {}))
                if name in PROFILE:
                    success, message = function(
                        item.get("username"),
                        parameters,
                        history=files,
                        name=name,
                        owner=key,
                        previous=key in previous_by_key,
                    )
                elif name in PATHS:
                    success, message = files.apply(name, parameters, key, key in previous_by_key)
                elif name in SCREEN_RULES:
                    success, message = function(
                        item.get("username"),
                        parameters,
                        history,
                        key,
                        key in previous_by_key,
                    )
                else:
                    outcome = function(item.get("username"), parameters)
                    success, message = outcome
                    track = getattr(outcome, "changed", True) or key in previous_by_key
                results.append({**entry, "success": bool(success), "message": str(message)})
            except Exception as error:
                success = False
                results.append({**entry, "success": False, "message": str(error)})
            if success:
                if track:
                    retained.append(item)
            elif key in previous_by_key:
                retained.append(previous_by_key[key])
            elif (name in SCREEN_RULES and history.contains(key)) or key in files.assignments():
                retained.append(item)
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
            raise ValueError("Kilitli veya parolasız bir hesap için parola döndürülemez.")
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
        native.set_password_age(account, rotation_days, bool(policy.get("enforce_max_age", True)))
        native.set_password(account, password)
        result = {
            "success": True,
            "account": account,
            "password": password,
            "expires_at": expires.isoformat() if expires else None,
        }
        return result

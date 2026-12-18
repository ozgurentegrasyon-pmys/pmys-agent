import hashlib
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from pmys_agent.local_access import approved_entries
from pmys_agent.transport import TransportError


class Plugin:
    def __init__(self, context):
        self.context = context
        self.directory = Path(context.data_dir) / "compliance"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.database = self.directory / "files.sqlite3"
        self.settings_file = self.directory / "settings.json"
        self.watch_file = self.directory / "watch.json"
        self.status = "Idle"
        self.models = {}
        self.analyzer = None
        self.lock = threading.RLock()
        with self.db() as connection:
            connection.execute(
                "CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, size INTEGER, mtime INTEGER, scan_mode TEXT, module_code INTEGER)"
            )

            connection.execute(
                "CREATE TABLE IF NOT EXISTS file_model_signatures (path TEXT PRIMARY KEY, signature TEXT NOT NULL)"
            )

    @contextmanager
    def db(self):
        connection = sqlite3.connect(self.database, timeout=30)
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def settings(self):
        if self.settings_file.exists():
            return json.loads(self.settings_file.read_text(encoding="utf-8"))
        return {"is_active": False, "scan_mode": "basic", "module_code": 1}

    def save_settings(self, values):
        target = self.settings_file.with_suffix(".new")
        target.write_text(json.dumps(values), encoding="utf-8")
        target.replace(self.settings_file)

    def cancelled(self):
        event = getattr(self.context, "cancel_event", None)
        return event is not None and event.is_set()

    def close(self):
        with self.lock:
            for model in self.models.values():
                model.close()
            self.models.clear()

    def manifests(self, scan_mode, module):
        if scan_mode == "basic":
            return {}
        modes = (
            ("kvkk", "rekabet")
            if module == 3
            else ("kvkk",)
            if module == 1
            else ("rekabet",)
        )
        return {
            mode: self.context.model_manifest("compliance-" + mode) for mode in modes
        }

    @staticmethod
    def model_signature(manifests):
        if not manifests:
            return ""
        identity = {mode: spec.inference_identity() for mode, spec in manifests.items()}
        return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()

    def collect(self):
        configuration = self.settings()
        changed = []
        if configuration["is_active"] and self.status == "Idle":
            with self.db() as connection:
                rows = connection.execute(
                    "SELECT files.path, size, mtime, scan_mode, module_code, COALESCE(signature, '') "
                    "FROM files LEFT JOIN file_model_signatures USING(path)"
                ).fetchall()
            signature = None
            if rows:
                try:
                    signature = self.model_signature(
                        self.manifests(
                            configuration["scan_mode"], configuration["module_code"]
                        )
                    )
                except (ValueError, TransportError):
                    self.context.logger.warning(
                        "Etkin uyumluluk modeli bildirimi alınamadı."
                    )
            roots = self.local_roots()
            watched = None
            scope = None
            if self.watch_file.exists():
                try:
                    watched = json.loads(self.watch_file.read_text(encoding="utf-8"))
                    scope = list(self.paths(watched["path"], roots))
                except (OSError, ValueError, TypeError, KeyError):
                    scope = []
                    watched = None
            for name, size, mtime, mode, module, recorded in rows:
                if scope is not None and not any(Path(name).is_relative_to(root) for root in scope):
                    continue
                if not self.allowed(Path(name), roots, document=True):
                    continue
                try:
                    stat = Path(name).stat()
                    differs = (
                        stat.st_size,
                        stat.st_mtime_ns,
                        configuration["scan_mode"],
                        configuration["module_code"],
                    ) != (size, mtime, mode, module) or (
                        signature is not None and signature != recorded
                    )
                except FileNotFoundError:
                    differs = True
                except OSError:
                    continue
                if differs:
                    changed.append(name)
                if len(changed) == 100:
                    break
            if len(changed) < 100 and watched is not None:
                known = {row[0] for row in rows}
                try:
                    for path in self.enumerate_files(watched):
                        if str(path) not in known:
                            changed.append(str(path))
                        if len(changed) == 100:
                            break
                except (OSError, ValueError):
                    pass
        source = Path(__file__).parent.parent / "vendor" / "compliance"
        digest = hashlib.sha256()
        for path in sorted(source.glob("*.py")):
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
        digest.update(Path(__file__).read_bytes())
        return {
            "status": self.status,
            "integrity_hash": digest.hexdigest(),
            "changed_files": changed,
            "settings": configuration,
        }

    def load_model(self, manifest):
        from llama_cpp import Llama

        parameters = manifest.parameters
        threads = parameters["num_threads"] or max(1, min(4, os.cpu_count() or 1))
        key = (manifest.digest, parameters["num_ctx"], threads)
        if key not in self.models:
            path = self.context.get_model(manifest.slot, manifest)
            self.close()
            self.models[key] = Llama(
                model_path=str(path),
                n_ctx=parameters["num_ctx"],
                n_threads=threads,
                n_threads_batch=threads,
                verbose=False,
            )
        return self.models[key]

    def analyze(self, text, scan_mode, module_code, manifests):
        from pmys_agent.vendor.compliance.pii_analyzer import BasicPIIAnalyzer
        from pmys_agent.vendor.compliance.ai_engine import advanced_check

        if self.analyzer is None:
            self.analyzer = BasicPIIAnalyzer()
        results = []
        modes = (
            ["kvkk", "rekabet"]
            if module_code == 3
            else ["kvkk" if module_code == 1 else "rekabet"]
        )
        for mode in modes:
            if self.cancelled():
                break
            basic = []
            if scan_mode in ("basic", "hybrid"):
                basic = self.analyzer.analyze(text, module_code=1 if mode == "kvkk" else 2)
            assessments = []
            if scan_mode == "advanced" or (scan_mode == "hybrid" and basic):
                manifest = manifests[mode]
                model = self.load_model(manifest)
                assessments = advanced_check(
                    text,
                    model,
                    scan_mode=mode,
                    cancelled=self.cancelled,
                    parameters=manifest.parameters,
                )
                if not assessments and mode == "kvkk" and scan_mode == "advanced":
                    basic = [
                        item for item in self.analyzer.analyze(text, module_code=1)
                        if item["entity"] in {"EMAIL", "PHONE", "IBAN"}
                    ]
            for item in basic:
                score = min(100, max(0, float(item.get("score", 0)) * 100))
                results.append({
                    "entity": item["entity"],
                    "value": "[MASKED]",
                    "score": score,
                    "risk_level": "KRİTİK" if score >= 70 else "YÜKSEK" if score >= 50 else "ORTA",
                    "method": "BASIC_SCAN",
                    "description": "Yerel analizde risk bulundu.",
                    "model_kanun_adi": "with_" + mode,
                })
            for item in assessments:
                results.append({
                    "entity": item["entity"],
                    "score": item["score"],
                    "risk_level": item["risk_level"],
                    "method": item["method"],
                    "model_kanun_adi": item["model_kanun_adi"],
                    "description": item["explanation"],
                })
        return results

    def local_roots(self):
        from pmys_agent.vendor.compliance.file_processor import SYSTEM_PREFIXES

        roots = []
        for entry in sorted(approved_entries(Path("/etc/pmys-agent/scan-roots"))):
            root = Path(entry)
            if (
                not root.is_absolute()
                or len(root.parts) < 3
                or ".." in root.parts
                or any(part.startswith(".") for part in root.parts)
                or any(root.is_relative_to(prefix) for prefix in SYSTEM_PREFIXES)
                or root.resolve() != root
            ):
                raise ValueError("Yerel tarama dizini geçersiz.")
            if root.is_dir():
                roots.append(root)
        return roots

    def allowed(self, path, roots, document=False):
        from pmys_agent.vendor.compliance.file_processor import EXTENSIONS

        if not path.is_absolute() or not any(
            path.is_relative_to(root) for root in roots
        ):
            return False
        if any(part.startswith(".") for part in path.parts) or path.resolve() != path:
            return False
        if not document:
            return True
        sensitive = (
            "passwd",
            "password",
            "credential",
            "secret",
            "private_key",
            "parola",
            "şifre",
        )
        return path.suffix.lower() in EXTENSIONS and not any(
            word in path.name.casefold() for word in sensitive
        )

    def paths(self, value, roots):
        folders = {
            "MASAUSTU": ("Desktop", "Masaüstü", "Masaustu"),
            "BELGELER": ("Documents", "Belgeler"),
            "INDIRILENLER": ("Downloads", "İndirilenler", "Indirilenler"),
        }
        selected = set()
        for name in str(value).split(","):
            name = name.strip()
            if name in {"ALL", "HOME"}:
                selected.update(roots)
            elif name in folders:
                matches = set()
                for root in roots:
                    if any(part in folders[name] for part in root.parts):
                        matches.add(root)
                    else:
                        for leaf in folders[name]:
                            path = root / leaf
                            if self.allowed(path, roots) and path.is_dir():
                                matches.add(path)
                if not matches:
                    raise ValueError("Seçilen konum için izinli bir tarama dizini bulunamadı.")
                selected.update(matches)
            else:
                path = Path(name)
                if not self.allowed(path, roots):
                    raise ValueError("Dosya yolu yerel tarama kapsamının dışında.")
                selected.add(path)
        for path in sorted(selected):
            if not any(parent in selected for parent in path.parents):
                yield path

    @staticmethod
    def walk_error(error):
        raise error

    def enumerate_files(self, payload):
        from pmys_agent.vendor.compliance.file_processor import EXCLUDE_DIRS

        roots = self.local_roots()
        if not roots:
            raise ValueError(
                "Yerel yönetici tarafından onaylanmış tarama dizini bulunmuyor."
            )
        if "files" in payload:
            files = payload["files"]
            if not isinstance(files, list) or not files or len(files) > 512:
                raise ValueError("Dosya listesi geçersiz.")
            for name in dict.fromkeys(files):
                path = Path(name)
                if not self.allowed(path, roots, document=True):
                    raise ValueError("Dosya yerel tarama kapsamının dışında.")
                yield path
            return
        for root in self.paths(payload.get("path", "HOME"), roots):
            if not root.exists():
                raise FileNotFoundError("Seçilen tarama dizini bulunamadı.")
            if root.is_file():
                if not self.allowed(root, roots, document=True):
                    raise ValueError("Dosya tarama kapsamının dışında.")
                yield root
                continue
            for folder, directories, files in os.walk(root, followlinks=False, onerror=self.walk_error):
                directories[:] = [
                    name
                    for name in directories
                    if name not in EXCLUDE_DIRS
                    and not name.startswith(".")
                    and not (Path(folder) / name).is_symlink()
                ]
                for name in files:
                    path = Path(folder) / name
                    if self.allowed(path, roots, document=True):
                        yield path

    def execute(self, action, payload):
        with self.lock:
            if action == "update-settings":
                values = payload.get("client", payload)
                mode = values.get("scan_type", values.get("scan_mode", "basic"))
                module = int(values.get("module_code", 1))
                if mode not in ("basic", "advanced", "hybrid") or module not in (
                    1,
                    2,
                    3,
                ):
                    raise ValueError("Tarama ayarları geçersiz.")
                configuration = {
                    "is_active": values.get("is_active") in (True, 1, "1", "true"),
                    "scan_mode": mode,
                    "module_code": module,
                }
                self.save_settings(configuration)
                return configuration
            if action != "start-scan":
                raise ValueError("Unsupported compliance action")
            configuration = self.settings()
            mode = payload.get(
                "scan_mode", payload.get("scan_type", configuration["scan_mode"])
            )
            module = int(payload.get("module_code", configuration["module_code"]))
            if mode not in ("basic", "advanced", "hybrid") or module not in (1, 2, 3):
                raise ValueError("Tarama ayarları geçersiz.")
            from pmys_agent.vendor.compliance.file_processor import extract_text

            completed = []
            errors = []
            self.status = "Scanning"
            try:
                manifests = self.manifests(mode, module)
                signature = self.model_signature(manifests)
                for path in self.enumerate_files(payload):
                    if self.cancelled():
                        break
                    try:
                        if not path.exists():
                            completed.append(
                                {"file_path": str(path), "results": [], "deleted": True}
                            )
                            with self.db() as connection:
                                connection.execute(
                                    "DELETE FROM files WHERE path = ?", (str(path),)
                                )
                                connection.execute(
                                    "DELETE FROM file_model_signatures WHERE path = ?",
                                    (str(path),),
                                )
                            continue
                        before = path.stat()
                        text = extract_text(path)
                        findings = (
                            self.analyze(text, mode, module, manifests) if text else []
                        )
                        if self.cancelled():
                            break
                        after = path.stat()
                        if (before.st_size, before.st_mtime_ns) != (
                            after.st_size,
                            after.st_mtime_ns,
                        ):
                            raise RuntimeError("File changed during analysis")
                        completed.append({"file_path": str(path), "results": findings})
                        with self.db() as connection:
                            connection.execute(
                                "INSERT OR REPLACE INTO files VALUES (?, ?, ?, ?, ?)",
                                (
                                    str(path),
                                    after.st_size,
                                    after.st_mtime_ns,
                                    mode,
                                    module,
                                ),
                            )
                            connection.execute(
                                "INSERT OR REPLACE INTO file_model_signatures VALUES (?, ?)",
                                (str(path), signature),
                            )
                    except Exception as error:
                        errors.append(
                            {"file_path": str(path), "error": type(error).__name__}
                        )
                if "files" not in payload and not self.cancelled() and not errors:
                    target = self.watch_file.with_suffix(".new")
                    target.write_text(
                        json.dumps({"path": payload.get("path", "HOME")}), encoding="utf-8"
                    )
                    target.replace(self.watch_file)
                successful = not self.cancelled() and (bool(completed) or not errors)
                return {
                    "success": successful,
                    "error": "Hiçbir dosya incelenemedi." if errors and not completed else "",
                    "files": completed,
                    "errors": errors,
                    "scan_mode": mode,
                    "module_code": module,
                    "cancelled": self.cancelled(),
                }
            finally:
                self.close()
                self.status = "Idle"

import hashlib
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from pmys_agent.local_access import approved_entries
from pmys_agent.transport import TransportError


class FileChangedError(RuntimeError):
    pass


class Plugin:
    def __init__(self, context):
        self.context = context
        self.directory = Path(context.data_dir) / "compliance"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.database = self.directory / "files.sqlite3"
        self.settings_file = self.directory / "settings.json"
        self.watch_file = self.directory / "watch.json"
        self.status = "Idle"
        self.progress = {}
        self.retry_files = ()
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
        modes = ("kvkk", "rekabet") if module == 3 else ("kvkk",) if module == 1 else ("rekabet",)
        return {mode: self.context.model_manifest("compliance-" + mode) for mode in modes}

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
                        self.manifests(configuration["scan_mode"], configuration["module_code"])
                    )
                except (ValueError, TransportError):
                    self.context.logger.warning("Etkin uyumluluk modeli bildirimi alınamadı.")
            roots = self.local_roots()
            watched = None
            scope = None
            if self.watch_file.exists():
                try:
                    watched = json.loads(self.watch_file.read_text(encoding="utf-8"))
                    scope = self.watch_scope(watched, roots)
                except (OSError, ValueError, TypeError, KeyError):
                    scope = {}
                    watched = None
            retry_files = self.retry_files
            deferred = set(retry_files)
            eligible = set()

            def consider(name):
                if name in deferred:
                    eligible.add(name)
                else:
                    changed.append(name)

            for name, size, mtime, mode, module, recorded in rows:
                if scope is not None and self.watched_root(Path(name), scope) is None:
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
                    consider(name)
                if len(changed) == 100:
                    break
            if len(changed) < 100 and watched is not None:
                known = {row[0] for row in rows}
                try:
                    for path in self.enumerate_files(watched, errors=[]):
                        if str(path) not in known:
                            consider(str(path))
                        if len(changed) == 100:
                            break
                except (OSError, ValueError):
                    pass
            if len(changed) < 100:
                remaining = tuple(name for name in retry_files if name in eligible)
                if self.retry_files is retry_files:
                    self.retry_files = remaining
                changed.extend(remaining[: 100 - len(changed)])
        source = Path(__file__).parent.parent / "vendor" / "compliance"
        digest = hashlib.sha256()
        for path in sorted(source.glob("*.py")):
            digest.update(path.name.encode())
            digest.update(path.read_bytes())
        digest.update(Path(__file__).read_bytes())
        return {
            "status": self.status,
            "scan_progress": dict(self.progress),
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
            ["kvkk", "rekabet"] if module_code == 3 else ["kvkk" if module_code == 1 else "rekabet"]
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
                self.progress["stage"] = mode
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
                        item
                        for item in self.analyzer.analyze(text, module_code=1)
                        if item["entity"] in {"EMAIL", "PHONE", "IBAN"}
                    ]
            for item in basic:
                score = min(100, max(0, float(item.get("score", 0)) * 100))
                results.append(
                    {
                        "entity": item["entity"],
                        "value": "[MASKED]",
                        "score": score,
                        "risk_level": "KRİTİK"
                        if score >= 70
                        else "YÜKSEK"
                        if score >= 50
                        else "ORTA",
                        "method": "BASIC_SCAN",
                        "description": "Yerel analizde risk bulundu.",
                        "model_kanun_adi": "with_" + mode,
                    }
                )
            for item in assessments:
                results.append(
                    {
                        "entity": item["entity"],
                        "score": item["score"],
                        "risk_level": item["risk_level"],
                        "method": item["method"],
                        "model_kanun_adi": item["model_kanun_adi"],
                        "description": item["explanation"],
                    }
                )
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

        if not path.is_absolute() or not any(path.is_relative_to(root) for root in roots):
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

    def watch_scope(self, watch, roots):
        selected = self.scan_roots(watch["path"], [], roots, existing=False)
        return {root: root.is_dir() for root in selected}

    @staticmethod
    def watched_root(path, scope):
        for root, directory in scope.items():
            if path == root or (directory and path.is_relative_to(root)):
                return root
        return None

    def scan_roots(self, target, errors, roots, existing=True):
        requested = list(dict.fromkeys(part.strip() for part in str(target).split(",")))
        selected = set()
        for part in requested:
            try:
                paths = list(self.paths(part, roots))
            except ValueError as exc:
                if len(requested) == 1 or part not in {"MASAUSTU", "BELGELER", "INDIRILENLER"}:
                    raise
                errors.append({"file_path": part, "error": str(exc)})
                continue
            for path in paths:
                if not existing or path.is_file() or path.is_dir():
                    selected.add(path)
                elif len(requested) == 1:
                    raise FileNotFoundError("Seçilen tarama dizini bulunamadı.")
                else:
                    errors.append({"file_path": str(path), "error": "Tarama konumu bulunamadı."})
        return sorted(path for path in selected if not selected.intersection(path.parents))

    def reconcile_deleted(self, scanned, pending, completed):
        if not scanned or pending == set():
            return []
        analyzed = {entry["file_path"] for entry in completed}
        roots = self.local_roots()
        missing = []
        with self.db() as connection:
            for (name,) in connection.execute("SELECT path FROM files"):
                if self.cancelled():
                    return []
                if name in analyzed or (pending is not None and name not in pending):
                    continue
                path = Path(name)
                if not any(root in scanned for root in path.parents):
                    continue
                try:
                    path.lstat()
                except FileNotFoundError:
                    try:
                        if self.allowed(path, roots, document=True):
                            missing.append((name,))
                    except (OSError, RuntimeError):
                        continue
                except OSError:
                    continue
            for path, original in scanned.items():
                try:
                    if not os.path.samestat(original, path.lstat()):
                        return []
                except OSError:
                    return []
            if self.cancelled():
                return []
            connection.executemany("DELETE FROM files WHERE path = ?", missing)
            connection.executemany("DELETE FROM file_model_signatures WHERE path = ?", missing)
        return [{"file_path": name, "results": [], "deleted": True} for (name,) in missing]

    def enumerate_files(self, payload, errors=None, scanned=None):
        from pmys_agent.vendor.compliance.file_processor import EXCLUDE_DIRS, EXTENSIONS

        roots = self.local_roots()
        if not roots:
            raise ValueError("Yerel yönetici tarafından onaylanmış tarama dizini bulunmuyor.")
        if "files" in payload:
            files = payload["files"]
            if not isinstance(files, list) or not files or len(files) > 512:
                raise ValueError("Dosya listesi geçersiz.")
            scope = None
            try:
                watch = json.loads(self.watch_file.read_text(encoding="utf-8"))
                scope = self.watch_scope(watch, roots)
            except FileNotFoundError:
                pass
            for name in dict.fromkeys(files):
                path = Path(name)
                if not self.allowed(path, roots, document=True):
                    raise ValueError("Dosya yerel tarama kapsamının dışında.")
                if scope is not None:
                    root = self.watched_root(path, scope)
                    if root is None:
                        continue
                    if scanned is not None:
                        base = root.parent if root == path else root
                        if base.is_dir() and base not in scanned:
                            scanned[base] = base.stat()
                yield path
            return

        def walk_error(error):
            if errors is None:
                raise error
            errors.append({"file_path": str(error.filename or root), "error": type(error).__name__})

        target = payload.get("path", "HOME")
        roots_to_scan = (
            self.scan_roots(target, errors, roots)
            if errors is not None
            else self.paths(target, roots)
        )
        for root in roots_to_scan:
            if not root.exists():
                raise FileNotFoundError("Seçilen tarama dizini bulunamadı.")
            if root.is_file():
                if root.suffix.lower() not in EXTENSIONS:
                    raise ValueError("Dosya biçimi desteklenmiyor.")
                if not self.allowed(root, roots, document=True):
                    raise ValueError("Dosya tarama kapsamının dışında.")
                yield root
                continue
            if scanned is not None:
                scanned[root] = root.stat()
            for folder, directories, files in os.walk(root, followlinks=False, onerror=walk_error):
                if scanned is not None and self.cancelled():
                    return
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
            mode = payload.get("scan_mode", payload.get("scan_type", configuration["scan_mode"]))
            module = int(payload.get("module_code", configuration["module_code"]))
            if mode not in ("basic", "advanced", "hybrid") or module not in (1, 2, 3):
                raise ValueError("Tarama ayarları geçersiz.")
            from pmys_agent.vendor.compliance.file_processor import extract_text

            completed = []
            errors = []
            self.progress = {
                "timestamp": payload.get("timestamp"),
                "stage": "preparing",
                "processed": 0,
                "errors": 0,
            }
            self.status = "Scanning"
            try:
                manifests = self.manifests(mode, module)
                signature = self.model_signature(manifests)
                scanned = {}
                pending = set() if "files" in payload else None
                for path in self.enumerate_files(payload, errors, scanned):
                    if self.cancelled():
                        break
                    try:
                        try:
                            before = path.stat()
                        except FileNotFoundError:
                            if pending is not None:
                                pending.add(str(path))
                            continue
                        self.progress.update(
                            stage="reading", processed=len(completed), errors=len(errors)
                        )
                        text = extract_text(path)
                        findings = self.analyze(text, mode, module, manifests) if text else []
                        if self.cancelled():
                            break
                        after = path.stat()
                        if not os.path.samestat(before, after) or (
                            before.st_size,
                            before.st_mtime_ns,
                            before.st_ctime_ns,
                        ) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                            raise FileChangedError("Belge tarama sırasında değişti.")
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
                        completed.append({"file_path": str(path), "results": findings})
                    except Exception as error:
                        errors.append({"file_path": str(path), "error": type(error).__name__})
                    self.progress.update(
                        stage="searching", processed=len(completed), errors=len(errors)
                    )
                if not self.cancelled() and (pending is not None or not errors):
                    completed.extend(self.reconcile_deleted(scanned, pending, completed))
                if pending is not None and not self.cancelled():
                    attempted = set(payload["files"])
                    remaining = tuple(name for name in self.retry_files if name not in attempted)
                    self.retry_files = remaining + tuple(item["file_path"] for item in errors)
                if "files" not in payload and not self.cancelled() and not errors:
                    target = self.watch_file.with_suffix(".new")
                    target.write_text(
                        json.dumps({"path": payload.get("path", "HOME")}), encoding="utf-8"
                    )
                    target.replace(self.watch_file)
                    self.retry_files = ()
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
                self.progress = {}
                self.status = "Idle"
                self.close()

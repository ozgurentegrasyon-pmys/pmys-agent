import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path
from cryptography.fernet import Fernet


class State:
    def __init__(self, directory):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o700)
        key_path = directory / "results.key"
        try:
            descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(Fernet.generate_key())
                stream.flush()
                os.fsync(stream.fileno())
        self.cipher = Fernet(key_path.read_bytes())
        self.path = directory / "runtime.sqlite3"
        with self.connection() as database:
            database.execute("PRAGMA journal_mode=WAL")
            database.execute(
                "CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            database.execute(
                "CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, module TEXT NOT NULL, state TEXT NOT NULL, task BLOB, result BLOB)"
            )
        self.path.chmod(0o600)

    @contextmanager
    def connection(self):
        database = sqlite3.connect(self.path, timeout=30)
        database.row_factory = sqlite3.Row
        database.execute("PRAGMA synchronous=FULL")
        try:
            with database:
                yield database
        finally:
            database.close()

    def encode(self, value):
        return self.cipher.encrypt(
            json.dumps(value, ensure_ascii=False, allow_nan=False).encode()
        )

    def decode(self, value):
        return json.loads(self.cipher.decrypt(value))

    def get(self, key, default=None):
        with self.connection() as database:
            row = database.execute(
                "SELECT value FROM metadata WHERE key=?", (key,)
            ).fetchone()
        return json.loads(row["value"]) if row else default

    def put(self, key, value):
        with self.connection() as database:
            database.execute(
                "INSERT OR REPLACE INTO metadata VALUES (?, ?)",
                (key, json.dumps(value)),
            )

    def bind(self, server_url, device_id, allow_switch=False):
        owner = {"server_url": server_url.rstrip("/"), "device_id": device_id}
        with self.connection() as database:
            database.execute("BEGIN IMMEDIATE")
            row = database.execute(
                "SELECT value FROM metadata WHERE key='owner'"
            ).fetchone()
            if row and json.loads(row["value"]) != owner:
                pending = database.execute(
                    "SELECT COUNT(*) FROM tasks WHERE state != 'acknowledged'"
                ).fetchone()[0]
                if pending or not allow_switch:
                    raise ValueError(
                        "Agent state belongs to another server or device; deliver pending results before changing enrollment"
                    )
                database.execute("DELETE FROM tasks")
                database.execute("DELETE FROM metadata WHERE key='claim_request'")
            database.execute(
                "INSERT OR REPLACE INTO metadata VALUES ('owner', ?)",
                (json.dumps(owner),),
            )

    def check_server_switch(self, server_url):
        owner = self.get("owner")
        if owner and owner["server_url"] != server_url.rstrip("/"):
            with self.connection() as database:
                pending = database.execute(
                    "SELECT COUNT(*) FROM tasks WHERE state != 'acknowledged'"
                ).fetchone()[0]
            if pending:
                raise ValueError(
                    "Pending tasks must be delivered to the current server before changing enrollment"
                )

    def claim_id(self):
        with self.connection() as database:
            database.execute("BEGIN IMMEDIATE")
            row = database.execute(
                "SELECT value FROM metadata WHERE key='claim_request'"
            ).fetchone()
            if row:
                return json.loads(row["value"])
            request_id = str(uuid.uuid4())
            database.execute(
                "INSERT INTO metadata VALUES ('claim_request', ?)",
                (json.dumps(request_id),),
            )
            return request_id

    def accept_claim(self, task):
        with self.connection() as database:
            if task:
                database.execute(
                    "INSERT OR IGNORE INTO tasks VALUES (?, ?, 'claimed', ?, NULL)",
                    (task["id"], task["module"], self.encode(task)),
                )
            database.execute("DELETE FROM metadata WHERE key='claim_request'")

    def recover(self):
        with self.connection() as database:
            rows = database.execute(
                "SELECT id FROM tasks WHERE state='executing'"
            ).fetchall()
            for row in rows:
                failure = {
                    "success": False,
                    "result": {"indeterminate": True},
                    "error": "Agent restarted while this task was running. The task was not executed again.",
                }
                database.execute(
                    "UPDATE tasks SET state='completed',result=? WHERE id=?",
                    (self.encode({"public_schema": 1, "outcome": failure}), row["id"]),
                )
        return len(rows)

    def next_task(self):
        with self.connection() as database:
            row = database.execute(
                "SELECT task FROM tasks WHERE state='claimed' ORDER BY rowid LIMIT 1"
            ).fetchone()
        return self.decode(row["task"]) if row else None

    def start(self, task_id):
        with self.connection() as database:
            cursor = database.execute(
                "UPDATE tasks SET state='executing' WHERE id=? AND state='claimed'",
                (task_id,),
            )
        return cursor.rowcount == 1

    def complete(self, task_id, result):
        encrypted = self.encode({"public_schema": 1, "outcome": result})
        with self.connection() as database:
            database.execute(
                "UPDATE tasks SET state='completed',result=? WHERE id=? AND state='executing'",
                (encrypted, task_id),
            )

    def pending_results(self):
        with self.connection() as database:
            rows = database.execute(
                "SELECT id,result FROM tasks WHERE state='completed' ORDER BY rowid"
            ).fetchall()
        pending = []
        for row in rows:
            entry = self.decode(row["result"])
            if entry.get("public_schema") == 1:
                outcome = entry["outcome"]
            else:
                outcome = {
                    "success": False,
                    "result": {},
                    "error": "Önceki dağıtımın bekleyen çıktısı aktarılmadı.",
                }
            pending.append((row["id"], outcome))
        return pending

    def acknowledge_claim(self, task_id):
        with self.connection() as database:
            database.execute(
                "UPDATE tasks SET state='acknowledged',task=NULL WHERE id=? AND state='claimed'",
                (task_id,),
            )

    def acknowledge_result(self, task_id):
        with self.connection() as database:
            database.execute(
                "UPDATE tasks SET state='acknowledged',task=NULL,result=NULL WHERE id=? AND state='completed'",
                (task_id,),
            )

import json
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from pmys_agent.plugins.compliance import Plugin


class RescanTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "örnek"
        self.docs = self.home / "Belgeler"
        self.desktop = self.home / "Masaüstü"
        self.docs.mkdir(parents=True)
        self.desktop.mkdir()
        self.one = self.docs / "İşlem.txt"
        self.two = self.desktop / "örnek.TXT"
        for doc in (self.one, self.two):
            doc.write_text("İletişim: test@example.invalid", encoding="utf-8")
        self.event = threading.Event()
        self.agent = Plugin(SimpleNamespace(data_dir=self.root, cancel_event=self.event))
        if hasattr(self.agent, "local_roots"):
            self.agent.local_roots = lambda: [self.home]
        else:
            self.agent.home_directories = lambda: [self.home]
        self.agent.execute("update-settings", {"is_active": True})
        self.agent.analyze = lambda *args: []

    def scan(self, path):
        return self.agent.execute("start-scan", {"path": path})

    def changed(self, paths):
        return self.agent.execute("start-scan", {"files": list(map(str, paths))})

    def known(self):
        with self.agent.db() as connection:
            return {row[0] for row in connection.execute("SELECT path FROM files")}

    def test_unreadable_batch_cannot_hide_new_files(self):
        self.scan("BELGELER")
        broken = [self.docs / f"belge-{i}.txt" for i in range(100)]
        for path in broken:
            path.write_text("Önceki içerik")
        self.scan("BELGELER")
        for path in broken:
            path.write_bytes(b"\x00\x01")
        initial = self.agent.collect()["changed_files"]
        self.assertEqual(len(initial), 100)
        self.assertEqual(len(self.changed(initial)["errors"]), 100)
        new = self.docs / "eklenen.txt"
        new.write_text("Yeni kayıt")
        following = self.agent.collect()["changed_files"]
        self.assertIn(str(new), following)
        self.assertLessEqual(len(following), 100)
        self.assertTrue(self.changed(following)["success"])
        self.assertIn(str(new), self.known())
        self.assertTrue(set(self.agent.collect()["changed_files"]).issubset(set(initial)))
        broken[0].write_text("Düzeltildi")
        self.assertIn(str(broken[0]), self.agent.collect()["changed_files"])
        self.assertTrue(self.changed([broken[0]])["success"])
        self.assertNotIn(str(broken[0]), self.agent.collect()["changed_files"])

    def test_incremental_deletion_is_independent_of_unreadable_peer(self):
        self.scan("BELGELER")
        self.one.unlink()
        broken = self.docs / "eksik.pdf"
        broken.write_bytes(b"broken")
        result = self.changed([self.one, broken])
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(
            result["files"], [{"file_path": str(self.one), "deleted": True, "results": []}]
        )
        self.assertFalse(self.known())

    def test_replaced_document_with_preserved_timestamp_cannot_be_indexed(self):
        import os

        def replace(*args):
            previous = self.one.stat()
            other = self.docs / "new.tmp"
            other.write_bytes(b"x" * previous.st_size)
            os.utime(other, ns=(previous.st_atime_ns, previous.st_mtime_ns))
            other.replace(self.one)
            return []

        self.agent.analyze = replace
        result = self.scan("BELGELER")
        self.assertEqual([e["error"] for e in result["errors"]], ["FileChangedError"])
        self.assertFalse(self.known())

    def test_large_file_returns_specific_reason(self):
        with self.one.open("wb") as sample:
            sample.truncate(16 * 1024 * 1024 + 1)
        result = self.scan("BELGELER")
        self.assertEqual([e["error"] for e in result["errors"]], ["DocumentTooLargeError"])
        self.assertFalse(self.known())

    def test_partial_target_selection_still_processes_available_folders(self):
        self.scan("BELGELER")
        result = self.scan("INDIRILENLER,MASAUSTU,BELGELER,MASAUSTU")
        self.assertTrue(result["success"])
        self.assertEqual({f["file_path"] for f in result["files"]}, {str(self.one), str(self.two)})
        self.assertEqual(len(result["files"]), 2)
        self.assertEqual(len(result["errors"]), 1)
        self.assertEqual(json.loads(self.agent.watch_file.read_text())["path"], "BELGELER")

    def test_partial_custom_path_selection_handles_missing_directory(self):
        response = self.scan(f"{self.home / 'kayip'},BELGELER")
        self.assertEqual(len(response["files"]), 1)
        self.assertEqual(len(response["errors"]), 1)

    def test_manual_scan_reports_removed_files_only_under_completed_scope(self):
        self.scan("HOME")
        self.one.unlink()
        self.two.unlink()
        result = self.scan("BELGELER")
        self.assertEqual(
            result["files"], [{"file_path": str(self.one), "deleted": True, "results": []}]
        )
        self.assertEqual(self.known(), {str(self.two)})
        self.assertEqual(self.scan("BELGELER")["files"], [])
        self.assertEqual(self.agent.collect()["changed_files"], [])

    def test_stale_incremental_task_cannot_remove_out_of_scope_files(self):
        self.scan("BELGELER")
        self.one.unlink()
        self.scan("MASAUSTU")
        result = self.changed([self.one, self.home / "unknown.txt"])
        self.assertFalse(result["files"])
        self.assertIn(str(self.one), self.known())

    def test_inaccessible_file_keeps_its_index_and_previous_findings(self):
        self.scan("BELGELER")
        self.one.unlink()
        broken = self.docs / "bozuk.pdf"
        broken.write_bytes(b"not a pdf")
        result = self.scan("BELGELER")
        self.assertFalse(result["success"])
        self.assertTrue(result["errors"])
        self.assertIn(str(self.one), self.known())
        self.assertFalse(result["files"])

    def test_cancelled_rescan_does_not_drop_previous_results(self):
        self.scan("HOME")
        self.one.unlink()
        self.event.set()
        result = self.scan("HOME")
        self.assertTrue(result["cancelled"])
        self.assertFalse(result["files"])
        self.assertEqual(self.known(), {str(self.one), str(self.two)})

    def test_existing_file_cannot_be_marked_deleted_by_a_stat_error(self):
        self.scan("BELGELER")
        with patch.object(Path, "exists", return_value=False):
            result = self.changed([self.one])
        self.assertFalse(any(f.get("deleted") for f in result["files"]))
        self.assertIn(str(self.one), self.known())

    def test_symlink_replacement_never_deletes_saved_findings(self):
        self.scan("BELGELER")
        self.one.unlink()
        self.one.symlink_to(self.docs / "missing")
        self.assertFalse(self.scan("BELGELER")["files"])
        self.assertIn(str(self.one), self.known())

    def test_old_incremental_scan_cannot_overwrite_other_documents(self):
        self.scan("BELGELER")
        self.scan("MASAUSTU")
        self.one.write_text("Yeni belge")
        self.assertEqual(self.changed([self.one])["files"], [])
        self.assertIn(str(self.one), self.known())

    def test_collect_detects_new_documents_after_cancel(self):
        self.scan("BELGELER")
        self.event.set()
        self.scan("MASAUSTU")
        extra = self.docs / "yeni.TXT"
        extra.write_text("Örnek")
        self.assertEqual(self.agent.collect()["changed_files"], [str(extra)])

    def test_all_missing_targets_fail_and_preserve_watch(self):
        self.scan("BELGELER")
        response = self.scan(f"INDIRILENLER,{self.home / 'eksik'}")
        self.assertFalse(response["success"])
        self.assertEqual(len(response["errors"]), 2)
        self.assertEqual(json.loads(self.agent.watch_file.read_text())["path"], "BELGELER")

    def test_unreadable_subfolder_prevents_false_deletions(self):
        self.scan("HOME")
        self.one.unlink()
        with patch("os.scandir", side_effect=PermissionError(13, "İzin yok", str(self.docs))):
            result = self.scan("BELGELER")
        self.assertFalse(result["success"])
        self.assertEqual(result["errors"][0]["file_path"], str(self.docs))
        self.assertEqual(result["errors"][0]["error"], "PermissionError")
        self.assertIn(str(self.one), self.known())

    def test_only_removed_watched_file_is_reported(self):
        self.scan("HOME")
        self.scan(str(self.one))
        self.one.unlink()
        self.two.unlink()
        self.assertEqual(self.agent.collect()["changed_files"], [str(self.one)])
        result = self.changed([self.one, self.two])
        self.assertEqual(
            result["files"], [{"file_path": str(self.one), "deleted": True, "results": []}]
        )
        self.assertEqual(self.known(), {str(self.two)})
        self.assertFalse(self.agent.collect()["changed_files"])

    def test_missing_watched_folder_keeps_other_folders_active(self):
        self.scan("BELGELER,MASAUSTU")
        self.two.unlink()
        self.desktop.rmdir()
        self.one.write_text("Yeni belge")
        extra = self.docs / "yeni.TXT"
        extra.write_text("Yeni dosya")
        self.assertEqual(set(self.agent.collect()["changed_files"]), {str(self.one), str(extra)})
        result = self.changed([self.one, extra, self.two])
        self.assertEqual({f["file_path"] for f in result["files"]}, {str(self.one), str(extra)})
        self.assertIn(str(self.two), self.known())
        self.assertEqual(self.agent.collect()["changed_files"], [])

    def test_missing_custom_root_does_not_clear_saved_findings(self):
        self.scan(f"{self.docs},{self.desktop}")
        self.two.unlink()
        self.desktop.rmdir()
        extra = self.docs / "yeni.TXT"
        extra.write_text("Yeni dosya")
        self.assertEqual(self.agent.collect()["changed_files"], [str(extra)])
        result = self.changed([extra, self.two])
        self.assertEqual([f["file_path"] for f in result["files"]], [str(extra)])
        self.assertIn(str(self.two), self.known())
        self.assertEqual(self.agent.collect()["changed_files"], [])

    def test_scan_progress_is_scoped_and_never_contains_paths(self):
        (self.docs / "ikinci.txt").write_text("örnek", encoding="utf-8")
        states = []

        def inspect(*args):
            states.append(self.agent.collect()["scan_progress"])
            return []

        self.agent.analyze = inspect
        result = self.agent.execute("start-scan", {"path": str(self.docs), "timestamp": "request"})
        self.assertTrue(result["success"])
        self.assertEqual(
            states,
            [
                {"stage": "reading", "timestamp": "request", "processed": count, "errors": 0}
                for count in (0, 1)
            ],
        )
        self.assertEqual(self.agent.collect()["scan_progress"], {})

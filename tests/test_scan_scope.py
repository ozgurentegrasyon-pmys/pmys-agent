import json
import threading
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from pmys_agent.plugins.compliance import Plugin


class ScanScopeTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.first = self.root / "Belgeler"
        self.second = self.root / "Masaüstü"
        for folder in (self.first, self.second):
            folder.mkdir()
            (folder / "örnek.txt").write_text("Deneme")
        self.cancel = threading.Event()
        self.agent = Plugin(SimpleNamespace(data_dir=self.root, cancel_event=self.cancel))
        if hasattr(self.agent, "local_roots"):
            self.agent.local_roots = lambda: [self.root]
        else:
            self.agent.home_directories = lambda: [self.root]
        self.agent.execute("update-settings", {"is_active": True})
        self.agent.analyze = lambda *args: []

    def scan(self, path):
        return self.agent.execute("start-scan", {"path": path})

    def test_unsupported_file_is_not_reported_as_permission_error(self):
        file = self.first / "ornek.csv"
        file.write_text("örnek")
        with self.assertRaisesRegex(ValueError, "Dosya biçimi desteklenmiyor"):
            self.scan(str(file))

    def test_unknown_target_does_not_replace_watch(self):
        self.scan("BELGELER")
        for target in ("INDIRILENLER", str(self.root / "yanlis")):
            with self.assertRaises((ValueError, FileNotFoundError)):
                self.scan(target)
            self.assertEqual(json.loads(self.agent.watch_file.read_text())["path"], "BELGELER")

    def test_cancelled_or_unreadable_target_does_not_replace_watch(self):
        self.scan("BELGELER")
        self.cancel.set()
        self.assertTrue(self.scan("MASAUSTU")["cancelled"])
        self.cancel.clear()
        with patch.object(self.agent, "analyze", side_effect=ValueError):
            self.assertFalse(self.scan("MASAUSTU")["success"])
        self.assertEqual(json.loads(self.agent.watch_file.read_text())["path"], "BELGELER")

    def test_watched_scope_changes_only_on_complete_scan(self):
        self.scan("BELGELER")
        self.scan("MASAUSTU")
        (self.first / "örnek.txt").write_text("Değişti")
        doc = self.second / "örnek.txt"
        doc.unlink()
        self.assertEqual(self.agent.collect()["changed_files"], [str(doc)])
        result = self.agent.execute("start-scan", {"files": [str(doc)]})
        self.assertTrue(result["files"][0]["deleted"])
        self.assertEqual(self.agent.collect()["changed_files"], [])
        (self.second / "yeni.txt").write_text("Yeni")
        self.assertEqual(self.agent.collect()["changed_files"], [str(self.second / "yeni.txt")])

    def test_shortcuts_do_not_repeat_documents(self):
        result = self.scan("MASAUSTU,BELGELER,MASAUSTU")
        self.assertEqual(len(result["files"]), 2)
        with self.assertRaises(ValueError):
            self.agent.execute("start-scan", {"files": []})


class ScopeClassificationTests(TestCase):
    def setUp(self):
        from pmys_agent.vendor.compliance.pii_analyzer import BasicPIIAnalyzer
        from unittest.mock import Mock

        with patch.dict("sys.modules", {"spacy": Mock()}):
            self.analyzer = BasicPIIAnalyzer()
        self.analyzer.spacy_nlp = None

    def test_ip_address_is_not_a_competition_finding(self):
        content = "Sunucu 192.0.2.15, sürüm 999.4.15.2026, hatalı 400.256.0.3"
        self.assertFalse(self.analyzer.analyze(content, 2))
        found = self.analyzer.analyze(content, 1)
        self.assertEqual([row["entity"] for row in found], ["IP_ADDRESS"])

    def test_neutral_office_terms_do_not_raise_competition_alerts(self):
        for text in (
            "Toplantı gündemi ve haftalık çalışma takvimi.",
            "Grup toplantısı için mesaj gönderildi.",
            "Rakip takım toplantıya zamanında geldi.",
            "Telefon görüşmesi sonrasında karar ve protokol arşivlendi.",
            "Dosya paylaşım ayarları ve WhatsApp bildirimleri.",
            "İhale için teklif belgelerini güncelleyin.",
            "Fiyat listesi ve maliyet hesabı ektedir.",
        ):
            with self.subTest(text=text):
                self.assertFalse(self.analyzer.analyze(text, 2))

    def test_risky_language_survives_context_filter(self):
        for text in (
            "Rakiplerle fiyat konusunda anlaşalım.",
            "Fiyatları sabitleyelim.",
            "Pazarı paylaşalım.",
            "Rakip firmalarla ihale tekliflerini paylaşmak",
            "FİYAT SABİTLEME",
            "Bölge paylaşımı",
            "Müşteri paylaşımı",
            "Rakipler arasında gizli anlaşma",
            "İhalede danışıklı teklif",
        ):
            with self.subTest(text=text):
                self.assertTrue(self.analyzer.analyze(text, 2))
        self.assertEqual(
            len(
                self.analyzer.analyze(
                    "Toplantı notlarında fiyat sabitleme ve pazar paylaşımı var.", 2
                )
            ),
            2,
        )

    def test_compound_risk_phrase_is_counted_once(self):
        text = "FİYAT SABİTLEME ve pazar paylaşımı"
        result = self.analyzer.analyze(text, 2)
        self.assertEqual(
            [text[r["start"] : r["end"]] for r in result], ["FİYAT SABİTLEME", "pazar paylaşımı"]
        )
        self.assertEqual(self.analyzer.analyze("Biyometrik ölçüm", 1)[0]["entity"], "KVKK_HASSAS")


class ScanModelResponseTests(TestCase):
    def test_missing_truncated_and_invalid_decisions_are_rejected(self):
        from pmys_agent.vendor.compliance.ai_engine import assessment

        for raw in (
            '{"compliance_score":75,',
            "{}",
            '{"compliance_score":false,"risk_level":"low"}',
            '{"compliance_score":60,"risk_level":"?"}',
            '{"compliance_score":101,"risk_level":"high"}',
        ):
            with self.assertRaises(ValueError):
                assessment(raw, "rekabet")
        with self.assertRaises(ValueError):
            assessment(
                '{"compliance_score":75,"contains_pii":"yes","compliance_label":"compliant"}',
                "kvkk",
            )

    def test_findings_and_clear_documents_are_distinct(self):
        from pmys_agent.vendor.compliance.ai_engine import assessment

        kvkk = {"contains_pii": False, "compliance_label": "compliant", "compliance_score": 100}
        self.assertIsNone(assessment(json.dumps(kvkk), "kvkk"))
        kvkk.update(contains_pii=True, compliance_score=20, explanation=":[], ")
        finding = assessment(json.dumps(kvkk), "kvkk")
        self.assertEqual(finding["score"], 80)
        self.assertEqual(finding["explanation"], "Metinde kişisel veri tespit edildi.")
        self.assertIsNone(assessment('{"compliance_score":98,"risk_level":"low"}', "rekabet"))
        risk = assessment('{"compliance_score":40,"risk_level":"high"}', "rekabet")
        self.assertEqual(risk["model_kanun_adi"], "with_rekabet")
        self.assertEqual(risk["score"], 60)

    def test_model_clearance_does_not_hide_a_detected_email(self):
        from pmys_agent.vendor.compliance import ai_engine
        from unittest.mock import Mock

        with TemporaryDirectory() as tmp, patch.dict("sys.modules", {"spacy": Mock()}):
            plugin = Plugin(SimpleNamespace(data_dir=tmp))
            plugin.load_model = Mock()
            from pmys_agent.vendor.compliance.pii_analyzer import BasicPIIAnalyzer

            plugin.analyzer = BasicPIIAnalyzer()
            plugin.analyzer.spacy_nlp = None
            with patch.object(ai_engine, "advanced_check", return_value=[]):
                found = plugin.analyze("deneme@example.invalid", "advanced", 1, {"kvkk": Mock()})
            self.assertEqual([item["entity"] for item in found], ["EMAIL"])
            self.assertEqual(found[0]["method"], "BASIC_SCAN")
            self.assertNotIn("deneme@", json.dumps(found))

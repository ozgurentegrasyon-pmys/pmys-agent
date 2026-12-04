import re
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from pmys_agent.vendor.compliance.pii_analyzer import BasicPIIAnalyzer


class TurkishNameDetectionTests(unittest.TestCase):
    def analyze(self, text, phrases=(), module=1):
        analyzer = BasicPIIAnalyzer.__new__(BasicPIIAnalyzer)
        analyzer.dictionary, analyzer.regex_patterns = {}, {}
        spans = [re.search(re.escape(value), text) for value in phrases]
        analyzer.spacy_nlp = Mock(return_value=SimpleNamespace(ents=[
            SimpleNamespace(start_char=m.start(), end_char=m.end(), label_="PERSON") for m in spans
        ]))
        return [f for f in analyzer.analyze(text, module) if f["entity"] == "PERSON"]

    def test_neutral_words_and_headings(self):
        for value in ("sade metin", "genel açıklama", "Toplantı Başlığı", "Sade metin"):
            self.assertEqual(self.analyze(value + ".", [value]), [])
        for value in ("Ad Soyad: bilgi yok.", "İsim: bilinmiyor", "İlgili kişi: ---"):
            self.assertEqual(self.analyze(value), [])

    def test_names_in_fields_and_text(self):
        for name in ("ayşe yılmaz", "AYŞE YILMAZ", "Çağla", "Ali Can Demir", "Jean-Luc Dupont"):
            text = "Adı Soyadı: " + name + "."
            found, = self.analyze(text, [name])
            self.assertEqual(text[found["start"]:found["end"]], name)
            self.assertNotIn(name, found["value"])
        self.assertTrue(self.analyze("Ayşe Yılmaz katıldı.", ["Ayşe"]))
        self.assertTrue(self.analyze("Ali Can Demir konuştu.", ["Ali Can Demir"]))
        self.assertFalse(self.analyze("İsim: Çağla", module=2))

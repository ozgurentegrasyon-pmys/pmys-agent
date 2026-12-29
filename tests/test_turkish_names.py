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
        analyzer.spacy_nlp = Mock(
            return_value=SimpleNamespace(
                ents=[
                    SimpleNamespace(start_char=m.start(), end_char=m.end(), label_="PERSON")
                    for m in spans
                ]
            )
        )
        return [f for f in analyzer.analyze(text, module) if f["entity"] == "PERSON"]

    def test_neutral_words_and_headings(self):
        for value in ("sade metin", "genel açıklama", "Toplantı Başlığı", "Sade metin"):
            self.assertEqual(self.analyze(value + ".", [value]), [])
        for value in ("Ad Soyad: bilgi yok.", "İsim: bilinmiyor", "İlgili kişi: ---"):
            self.assertEqual(self.analyze(value), [])

    def test_names_in_fields_and_text(self):
        for name in ("ayşe yılmaz", "AYŞE YILMAZ", "Çağla", "Ali Can Demir", "Jean-Luc Dupont"):
            text = "Adı Soyadı: " + name + "."
            (found,) = self.analyze(text, [name])
            self.assertEqual(text[found["start"] : found["end"]], name)
            self.assertNotIn(name, found["value"])
        self.assertTrue(self.analyze("Ayşe Yılmaz katıldı.", ["Ayşe"]))
        self.assertTrue(self.analyze("Ali Can Demir konuştu.", ["Ali Can Demir"]))
        self.assertFalse(self.analyze("İsim: Çağla", module=2))

    def test_single_person_in_a_sentence_does_not_require_a_capitalized_neighbor(self):
        for text, name in (("Alice signed the form.", "Alice"), ("Dün değil, Ayşe geldi.", "Ayşe")):
            with self.subTest(text=text):
                (found,) = self.analyze(text, [name])
                self.assertEqual(text[found["start"] : found["end"]], name)
                self.assertEqual(found["value"], "[GİZLENMİŞ VERİ]")
        label_text = "İlgili kişi: mehmet öz"
        (field,) = self.analyze(label_text, ["İlgili"])
        self.assertEqual(label_text[field["start"] : field["end"]], "mehmet öz")
        self.assertEqual(self.analyze("İlgili kişi: bilgi yok.", ["İlgili"]), [])


class NamedEntityTests(unittest.TestCase):
    def analyze_entity(self, text, label):
        analyzer = BasicPIIAnalyzer.__new__(BasicPIIAnalyzer)
        analyzer.dictionary, analyzer.regex_patterns = {}, {}
        entity = SimpleNamespace(start_char=0, end_char=len(text), label_=label)
        analyzer.spacy_nlp = Mock(return_value=SimpleNamespace(ents=[entity]))
        return analyzer.analyze(text)

    def test_document_headings_and_inflections_are_not_proper_names(self):
        for value in (
            "Toplantıda",
            "Müşterilerle",
            "Rakiplerle",
            "Katılımcılar",
            "Görüşüldü",
            "Gündem Maddeleri",
            "Yönetim Kurulu Toplantısı",
            "GENEL AÇIKLAMALAR",
            "Sonuç ve Değerlendirme",
            "Sözleşmelerde",
            "katıldı",
            "konusunda anlaşma önerildi",
        ):
            for label in ("PERSON", "GPE", "ORG"):
                with self.subTest(value=value, label=label):
                    self.assertEqual(self.analyze_entity(value, label), [])

    def test_proper_names_with_common_words_and_acronyms_remain_detectable(self):
        for value, label in (
            ("Ayşe", "PERSON"),
            ("Metin", "PERSON"),
            ("Mehmet Gündem", "PERSON"),
            ("Ali Can Demir", "PERSON"),
            ("İstanbul", "GPE"),
            ("Ankara’da", "GPE"),
            ("New York City", "GPE"),
            ("Gündem Gazetesi", "ORG"),
            ("Türkiye İş Bankası", "ORG"),
            ("Bank of America", "ORG"),
            ("IBM", "ORG"),
            ("eBay", "ORG"),
        ):
            with self.subTest(value=value, label=label):
                (item,) = self.analyze_entity(value, label)
                self.assertEqual(item["entity"], label)
                self.assertEqual(item["value"], "[GİZLENMİŞ VERİ]")

    def test_installed_model_on_turkish_documents(self):
        from importlib.util import find_spec

        if find_spec("en_core_web_sm") is None:
            self.skipTest("en_core_web_sm kurulu değil.")
        analyzer = BasicPIIAnalyzer()
        self.assertIsNotNone(analyzer.spacy_nlp)
        for text in (
            "Gündem maddeleri görüşüldü.",
            "Toplantıda gündem maddeleri görüşüldü.",
            "Müşterilerle görüşmeler yapıldı.",
            "Görüşüldü ve onaylandı.",
        ):
            with self.subTest(text=text):
                self.assertEqual(analyzer.analyze(text), [])
        sample = (
            "ornek@example.invalid\n"
            "Rakiplerle fiyat sabitleme ve pazar paylaşımı konusunda anlaşma önerildi."
        )
        self.assertCountEqual(
            [item["entity"] for item in analyzer.analyze(sample, 3)],
            ["EMAIL", "REKABET_RISK", "REKABET_RISK"],
        )
        for text, expected in (
            (
                "Ali Can Demir, İstanbul ve Ankara ofislerini ziyaret etti.",
                {("Ali Can Demir", "PERSON"), ("İstanbul", "GPE"), ("Ankara", "GPE")},
            ),
            ("Microsoft opened an office in Ankara.", {("Microsoft", "ORG"), ("Ankara", "GPE")}),
        ):
            values = {
                (text[item["start"] : item["end"]], item["entity"])
                for item in analyzer.analyze(text)
            }
            self.assertTrue(expected.issubset(values))

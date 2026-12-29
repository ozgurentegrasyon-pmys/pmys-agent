from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from pmys_agent.vendor.compliance.file_processor import extract_text
from pmys_agent.vendor.compliance.pii_analyzer import BasicPIIAnalyzer


class DocumentScanTests(unittest.TestCase):
    def test_only_whole_phone_numbers_are_reported(self):
        with patch.dict("sys.modules", {"spacy": Mock()}):
            analyzer = BasicPIIAnalyzer()
        analyzer.spacy_nlp = None
        for number in (
            "+90 212 555 01 23",
            "0532 555 01 23",
            "(312) 555 01 23",
            "+1 (202) 555-0123",
        ):
            text = f"04.12.2026 tarihinde 125 adet. İletişim {number}."
            with self.subTest(number=number):
                found = [row for row in analyzer.analyze(text) if row["entity"] == "PHONE"]
                self.assertEqual([text[row["start"] : row["end"]] for row in found], [number])

    def test_headers_footers_and_nested_tables_are_read_once(self):
        try:
            from docx import Document
            from docx.enum.section import WD_SECTION
        except ModuleNotFoundError:
            self.skipTest("python-docx kurulu değil.")
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "kayit.docx"
            doc = Document()
            doc.add_paragraph("govde@example.invalid")
            doc.add_table(rows=1, cols=1).cell(0, 0).add_table(rows=1, cols=1).cell(
                0, 0
            ).text = "hucre@example.invalid"
            section = doc.sections[0]
            doc.settings.odd_and_even_pages_header_footer = True
            section.different_first_page_header_footer = True
            markers = ["govde", "hucre"]
            for area in (
                "header",
                "first_page_header",
                "even_page_header",
                "footer",
                "first_page_footer",
                "even_page_footer",
            ):
                getattr(section, area).paragraphs[0].text = f"{area}@example.invalid"
                markers.append(area)
            doc.add_section(WD_SECTION.NEW_PAGE)
            doc.save(path)
            actual = extract_text(path).splitlines()
            for marker in markers:
                self.assertEqual(actual.count(f"{marker}@example.invalid"), 1)

    def test_turkish_text_exports_preserve_names_and_words(self):
        sample = "İletişim adresi qa@example.invalid\r\nMüşteri paylaşımı"
        with TemporaryDirectory() as folder:
            path = Path(folder) / "rapor.TXT"
            for encoding in ("utf-8-sig", "utf-16", "utf-32", "cp1254"):
                with self.subTest(encoding=encoding):
                    path.write_bytes(sample.encode(encoding))
                    self.assertEqual(extract_text(path).splitlines(), sample.splitlines())

    def test_broken_text_is_not_classified_as_clean(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "bozuk.txt"
            for content in (b"\xff\xfe\x01", b"\x00\x00\x01abc", b"\xef\xbb\xbf\xff"):
                with self.subTest(content=content):
                    path.write_bytes(content)
                    with self.assertRaises(ValueError):
                        extract_text(path)

    def test_image_only_pdf_is_not_classified_as_clean(self):
        import fitz

        with TemporaryDirectory() as folder:
            path = Path(folder) / "tarama.pdf"
            with fitz.open() as doc:
                page = doc.new_page()
                pixels = fitz.Pixmap(fitz.csRGB, fitz.IRect(0, 0, 4, 4), False)
                pixels.clear_with(90)
                page.insert_image(page.rect, pixmap=pixels)
                doc.save(path)
            with self.assertRaisesRegex(ValueError, "metin"):
                extract_text(path)

    def test_layout_whitespace_keeps_the_original_finding_offsets(self):
        with patch.dict("sys.modules", {"spacy": Mock()}):
            analyzer = BasicPIIAnalyzer()
        analyzer.spacy_nlp = None
        for expression in ("FİYAT\nSABİTLEME", "pazar\xa0paylaşımı", "müşteri\t paylaşımı"):
            with self.subTest(expression=expression):
                text = "Örnek " + expression + "."
                found = analyzer.analyze(text, 2)
                self.assertEqual([text[f["start"] : f["end"]] for f in found], [expression])
        self.assertFalse(analyzer.analyze("Fiyat\n\nsabitleme", 2))

    def test_email_alias_is_detected_with_its_full_address(self):
        with patch.dict("sys.modules", {"spacy": Mock()}):
            analyzer = BasicPIIAnalyzer()
        analyzer.spacy_nlp = None
        address = "kayit+test@example.invalid"
        text = "Adres " + address + "."
        found = [item for item in analyzer.analyze(text, 1) if item["entity"] == "EMAIL"]
        self.assertEqual([text[row["start"] : row["end"]] for row in found], [address])

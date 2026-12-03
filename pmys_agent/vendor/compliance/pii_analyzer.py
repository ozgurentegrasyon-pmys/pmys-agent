import re


class BasicPIIAnalyzer:
    def __init__(self):
        self.regex_patterns = {
            "EMAIL": (re.compile("[\\w\\.-]+@[\\w\\.-]+\\.\\w+"), 0.95),
            "PHONE": (re.compile("\\+?\\d{1,3}?[-.\\s]?\\(?\\d+\\)?[-.\\s]?\\d+"), 0.9),
            "CREDIT_CARD": (re.compile("\\b(?:\\d[ -]*?){13,16}\\b"), 0.95),
            "IP_ADDRESS": (re.compile("\\b\\d{1,3}(?:\\.\\d{1,3}){3}\\b"), 0.9),
            "IBAN": (re.compile("TR\\d{2}\\s?(?:\\d{4}\\s?){5}\\d{2}"), 0.98),
            "TC_KIMLIK": (re.compile("\\b[1-9][0-9]{10}\\b"), 0.9),
        }
        try:
            import spacy

            self.spacy_nlp = spacy.load("en_core_web_sm", disable=["parser", "splitter"])
        except Exception as e:
            print(f" Spacy yükleme hatası: {e}. Sadece Regex ve Sözlük çalışacak.")
            self.spacy_nlp = None
        self.dictionary = {
            "KVKK_HASSAS": [
                "din",
                "mezhep",
                "etnik",
                "felsefi",
                "dernek",
                "vakıf",
                "sendika",
                "sağlık",
                "cinsel",
                "sabıka",
                "biometrik",
                "genetik",
                "hastalık",
                "tanı",
                "teşhis",
            ],
            "REKABET_RISK": [
                "fiyat",
                "iskonto",
                "maliyet",
                "kar marjı",
                "liste fiyatı",
                "zam",
                "tavsiye fiyat",
                "fiyat belirleme",
                "fiyat sabitleme",
                "indirim oranı",
                "kampanya koşulu",
                "oran",
                "rakip",
                "pazar payı",
                "bölge paylaşımı",
                "müşteri paylaşımı",
                "ihale",
                "teklif",
                "paylaşım",
                "pazar gücü",
                "hakim durum",
                "tekel",
                "toplantı",
                "görüşme",
                "whatsapp",
                "grup",
                "mesaj",
                "telefon görüşmesi",
                "mailleşme",
                "bilgi değişimi",
                "bayi",
                "distribütör",
                "münhasırlık",
                "satış yasağı",
                "kota",
                "internet satışı",
                "protokol",
                "centilmenlik",
                "gizli anlaşma",
                "paralel hareket",
                "boykot",
                "karar",
            ],
        }

    def analyze(self, text, module_code=1):
        if not text:
            return []
        findings = []
        text_lower = text.replace("İ", "i").replace("I", "ı").lower()
        for label, (pattern, base_score) in self.regex_patterns.items():
            if module_code == 2 and label not in ["IP_ADDRESS"]:
                continue
            for match in pattern.finditer(text):
                val = match.group()
                masked_val = val[:2] + "*" * (len(val) - 4) + val[-2:] if len(val) > 4 else "****"
                findings.append(
                    {
                        "entity": label,
                        "value": f"[MASKELİ] {masked_val}",
                        "start": match.start(),
                        "end": match.end(),
                        "method": "REGEX",
                        "score": base_score,
                    }
                )
        if self.spacy_nlp and module_code in [1, 3]:
            doc = self.spacy_nlp(text[:50000])
            for ent in doc.ents:
                if ent.label_ in ["PERSON", "GPE", "ORG"]:
                    findings.append(
                        {
                            "entity": ent.label_,
                            "value": "[GİZLENMİŞ VERİ]",
                            "start": ent.start_char,
                            "end": ent.end_char,
                            "method": "SPACY",
                            "score": 0.8,
                        }
                    )
        target_labels = []
        if module_code == 1:
            target_labels = ["KVKK_HASSAS"]
        elif module_code == 2:
            target_labels = ["REKABET_RISK"]
        elif module_code == 3:
            target_labels = ["KVKK_HASSAS", "REKABET_RISK"]
        for label in target_labels:
            words = self.dictionary.get(label, [])
            for w in words:
                pattern = re.compile("\\b" + re.escape(w.lower()) + "\\b")
                for m in pattern.finditer(text_lower):
                    findings.append(
                        {
                            "entity": label,
                            "value": w.upper(),
                            "start": m.start(),
                            "end": m.end(),
                            "method": "DICTIONARY",
                            "score": 0.85 if label == "REKABET_RISK" else 0.7,
                        }
                    )
        return sorted(findings, key=lambda x: x["score"], reverse=True)


class BasicComplianceChecker:
    def __init__(self, analyzer):
        self.analyzer = analyzer

    def check_compliance(self, text, module_code=1):
        return self.analyzer.analyze(text, module_code)

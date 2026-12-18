import re
from ipaddress import IPv4Address


NAME_FIELD = re.compile(
    r"(?im)(?:^|[;|\t])[^\S\r\n]*(?:ad[ıi]?[^\S\r\n]*(?:ve[^\S\r\n]+)?soyad[ıi]?|isim[^\S\r\n]+soyisim|"
    r"ilgili kişi|ad[ıi]?|isim|gönderen)[^\S\r\n]*[:=][^\S\r\n]*"
    r"(?P<name>[^\r\n;|,.:=!?\t]{1,100})(?=[\r\n;|,.:!?\t]|$)"
)
NAME_WORD = re.compile(r"[^\W\d_]+(?:[-’'][^\W\d_]+)*")
NON_NAME_WORDS = {
    "başlığı", "bilgi", "bilinmiyor", "belirsiz", "bulunamadı", "bulunmuyor", "değil", "deneme",
    "dosya", "dosyası", "girilmedi", "içeriği", "kayıt", "metni", "örnek",
    "rapor", "sade", "sütun", "test", "toplantı", "veri", "yok",
}


def name_words(value):
    parts = value.split()
    if not 1 <= len(parts) <= 4 or not all(NAME_WORD.fullmatch(p) for p in parts):
        return []
    if any(p.translate(str.maketrans("Iİ", "ıi")).lower() in NON_NAME_WORDS for p in parts):
        return []
    return parts


def named_person(text, entity):
    value = text[entity.start_char:entity.end_char]
    parts = name_words(value)
    return bool(parts) and all(part[0].isupper() for part in parts)


class BasicPIIAnalyzer:
    def __init__(self):
        self.regex_patterns = {
            "EMAIL": (re.compile("[\\w\\.-]+@[\\w\\.-]+\\.\\w+"), 0.95),
            "PHONE": (re.compile(
                r"(?<![\w+])(?:(?:(?:\+90|0090|0)[ .-]?)?"
                r"(?:\([23458][0-9]{2}\)|[23458][0-9]{2})[ .-]?"
                r"[0-9]{3}[ .-]?[0-9]{2}[ .-]?[0-9]{2}"
                r"|(?:\+|00)[1-9](?:[ .()-]{0,3}[0-9]){7,14})(?!\w)"
            ), 0.9),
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
                "biyometrik",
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
                "pazar paylaşımı",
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
            if module_code == 2:
                continue
            for match in pattern.finditer(text):
                val = match.group()
                if label == "IP_ADDRESS":
                    try:
                        IPv4Address(val)
                    except ValueError:
                        continue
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
        name_spans = []
        field_labels = []
        if module_code in (1, 3):
            for field in NAME_FIELD.finditer(text[:50000]):
                field_labels.append((field.start(), field.start("name")))
                name = field["name"].strip()
                if name_words(name):
                    start = field.start("name") + len(field["name"]) - len(field["name"].lstrip())
                    name_spans.append((start, start + len(name)))
                    findings.append({
                        "entity": "PERSON", "value": "[GİZLENMİŞ VERİ]", "start": start,
                        "end": start + len(name), "method": "NAME_FIELD", "score": 0.85,
                    })
        if self.spacy_nlp and module_code in (1, 3):
            doc = self.spacy_nlp(text[:50000])
            for ent in doc.ents:
                if ent.label_ == "PERSON":
                    if not named_person(text, ent):
                        continue
                    if any(start < ent.end_char and ent.start_char < end for start, end in field_labels):
                        continue
                if any(start < ent.end_char and ent.start_char < end for start, end in name_spans):
                    continue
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
            alternatives = "|".join(re.escape(word) for word in sorted(words, key=len, reverse=True))
            for match in re.finditer(r"\b(?:" + alternatives + r")\b", text_lower):
                findings.append(
                    {
                        "entity": label,
                        "value": match.group().translate(str.maketrans("iı", "İI")).upper(),
                        "start": match.start(),
                        "end": match.end(),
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

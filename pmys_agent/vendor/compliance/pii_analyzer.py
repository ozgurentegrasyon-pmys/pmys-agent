import re
from ipaddress import IPv4Address


COMPETITOR = re.compile(r"\braki(?:p|b)\w*\b|\brekabet eden firmalar\w*\b")
COMMERCIAL_TERMS = re.compile(
    r"\b(?:fiyat|maliyet|iskonto|ihale|teklif|kampanya|kota|indirim|zam(?:\b|m|lar|dan|da|ı)|"
    r"pazar payı|kar marjı|kâr marjı|bayi|distribütör)\w*\b"
)
COORDINATION = re.compile(
    r"\b(?:anlaş|uzlaş|paylaş|belirle|sabitle|koordin|kararlaştır|bildir|gönder|"
    r"görüş|toplantı|ortak|birlikte|ilete|iletim|bilgi değişimi)\w*\b"
)


def competition_matches(text, terms):
    if "\n" in text:
        text = re.sub(r"\n(?![^\S\n]*\n)", " ", text)
    for sentence in re.finditer(r"[^.!?;\n]+", text):
        part = sentence.group()
        matches = list(terms.finditer(text, *sentence.span()))
        if matches:
            yield from matches
        elif COMPETITOR.search(part) and COORDINATION.search(part):
            match = COMMERCIAL_TERMS.search(text, *sentence.span())
            if match:
                yield match


NAME_FIELD = re.compile(
    r"(?im)(?:^|[;|\t])[^\S\r\n]*(?:ad[ıi]?[^\S\r\n]*(?:ve[^\S\r\n]+)?soyad[ıi]?|isim[^\S\r\n]+soyisim|"
    r"ilgili kişi|ad[ıi]?|isim|gönderen)[^\S\r\n]*[:=][^\S\r\n]*"
    r"(?P<name>[^\r\n;|,.:=!?\t]{1,100})(?=[\r\n;|,.:!?\t]|$)"
)
NAME_WORD = re.compile(r"[^\W\d_]+(?:[-’'][^\W\d_]+)*")
NON_NAME_WORDS = {
    "başlığı",
    "bilgi",
    "bilinmiyor",
    "belirsiz",
    "bulunamadı",
    "bulunmuyor",
    "değil",
    "deneme",
    "dosya",
    "dosyası",
    "girilmedi",
    "içeriği",
    "kayıt",
    "metni",
    "örnek",
    "rapor",
    "sade",
    "sütun",
    "test",
    "toplantı",
    "veri",
    "yok",
}


TURKISH_CASE = str.maketrans("Iİ", "ıi")
DOCUMENT_WORDS = re.compile(
    r"(?:açıklama|ad|anlaşma|başlık|başlığ|belge|bilgi|değerlendirme|dosya|dönem|duyuru|"
    r"fiyat|geliştirme|genel|görüşme|gündem|güvenlik|güvenliğ|hesap|ilgili|isim|iş|karar|"
    r"katılımcı|kayıt|kişi|konu|kurul|kurum|liste|madde|müşteri|not|öneri|özet|"
    r"paylaşım|pazar|plan|politika|proje|rakip|rapor|sabitleme|saha|sonraki|sonuç|soyad|"
    r"sözleşme|tarih|teklif|teslim|toplantı|veri|yapılacak|yönetim)"
    r"(?:lar|ler)?(?:s?[ıiuü])?(?:[yn]?(?:[ae]|[ıiuü]n|[dt][ae]n?|l[ae]))?"
)
INFLECTED_WORD = re.compile(
    r"(?:lar(?:la|da|dan)|ler(?:le|de|den)|[ıiuü]yor|m[ae]kt[ae]d[ıi]r|"
    r"(?:[ıiuü][ln]|l[ae]n|[ae]ş)(?:d[ıiuü]|m[ıiuü]ş)(?:lar|ler)?)$"
)


def has_proper_name(value):
    for token in NAME_WORD.findall(value):
        if not any(char.isupper() for char in token):
            continue
        word = token.translate(TURKISH_CASE).lower()
        if word in NON_NAME_WORDS or DOCUMENT_WORDS.fullmatch(word):
            continue
        if "'" not in word and "’" not in word and INFLECTED_WORD.search(word):
            continue
        return True
    return False


def name_words(value):
    parts = value.split()
    if not 1 <= len(parts) <= 4 or not all(NAME_WORD.fullmatch(p) for p in parts):
        return []
    if any(p.translate(TURKISH_CASE).lower() in NON_NAME_WORDS for p in parts):
        return []
    return parts


def named_person(text, entity):
    value = text[entity.start_char : entity.end_char]
    parts = name_words(value)
    return bool(parts) and all(part[0].isupper() for part in parts)


class BasicPIIAnalyzer:
    def __init__(self):
        self.regex_patterns = {
            "EMAIL": (re.compile(r"[\w.+-]+@[\w.-]+\.\w+"), 0.95),
            "PHONE": (
                re.compile(
                    r"(?<![\w+])(?:(?:(?:\+90|0090|0)[ .-]?)?"
                    r"(?:\([23458][0-9]{2}\)|[23458][0-9]{2})[ .-]?"
                    r"[0-9]{3}[ .-]?[0-9]{2}[ .-]?[0-9]{2}"
                    r"|(?:\+|00)[1-9](?:[ .()-]{0,3}[0-9]){7,14})(?!\w)"
                ),
                0.9,
            ),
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
                "fiyat belirleme",
                "fiyat sabitleme",
                "fiyat anlaşması",
                "fiyatları sabitleme",
                "fiyatları sabitleyelim",
                "ortak fiyat",
                "asgari satış fiyatı",
                "yeniden satış fiyatı",
                "pazar paylaşımı",
                "bölge paylaşımı",
                "müşteri paylaşımı",
                "pazar bölüşümü",
                "müşteri bölüşümü",
                "kartel",
                "danışıklı teklif",
                "ihaleye fesat",
                "ihale paylaşımı",
                "teklif rotasyonu",
                "gizli anlaşma",
                "paralel hareket",
                "satış yasağı",
                "boykot",
                "hakim durum",
                "hâkim durum",
                "münhasırlık",
                "centilmenlik anlaşması",
                "üretim kotası",
                "rekabete duyarlı bilgi",
                "fiyat koordinasyonu",
                "pazarı paylaşalım",
                "bölgeleri paylaşalım",
                "müşterileri paylaşalım",
            ],
        }

    def analyze(self, text, module_code=1):
        if not text:
            return []
        findings = []
        text_lower = text.translate(TURKISH_CASE).lower()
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
                    findings.append(
                        {
                            "entity": "PERSON",
                            "value": "[GİZLENMİŞ VERİ]",
                            "start": start,
                            "end": start + len(name),
                            "method": "NAME_FIELD",
                            "score": 0.85,
                        }
                    )
        if self.spacy_nlp and module_code in (1, 3):
            doc = self.spacy_nlp(text[:50000])
            for ent in doc.ents:
                if ent.label_ not in {"PERSON", "GPE", "ORG"}:
                    continue
                if not has_proper_name(text[ent.start_char : ent.end_char]):
                    continue
                if ent.label_ == "PERSON":
                    if not named_person(text, ent):
                        continue
                    if any(
                        start < ent.end_char and ent.start_char < end for start, end in field_labels
                    ):
                        continue
                if any(start < ent.end_char and ent.start_char < end for start, end in name_spans):
                    continue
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
            if not words:
                continue
            alternatives = "|".join(
                re.escape(word).replace(r"\ ", r"\s+")
                for word in sorted(words, key=len, reverse=True)
            )
            terms = re.compile(r"\b(?:" + alternatives + r")\b")
            matches = (
                competition_matches(text_lower, terms)
                if label == "REKABET_RISK"
                else terms.finditer(text_lower)
            )
            for match in matches:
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

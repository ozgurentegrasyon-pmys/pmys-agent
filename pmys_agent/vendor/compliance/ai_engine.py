import json

from .file_processor import split_text_safely


def model_grammar(scan_mode):
    from llama_cpp import LlamaGrammar

    if scan_mode == "kvkk":
        fields = (
            ("contains_pii", ("true", "false")),
            ("compliance_label", ('"compliant"', '"non_compliant"')),
        )
    else:
        fields = (("risk_level", ('"high"', '"medium"', '"low"')),)
    parts = []
    for key, values in fields:
        prefix = ("{" if not parts else ",") + json.dumps(key) + ":"
        parts.extend((json.dumps(prefix), "(" + " | ".join(map(json.dumps, values)) + ")"))
    parts.extend((json.dumps(',"compliance_score":'), '("100" | [1-9] [0-9]? | "0")', '"}"'))
    return LlamaGrammar.from_string("root ::= " + " ".join(parts), verbose=False)


def get_risk_level(score):
    if score <= 30:
        return "KRİTİK"
    if score <= 50:
        return "YÜKSEK"
    if score <= 80:
        return "ORTA"
    return "DÜŞÜK"


def model_prompt(chunk, scan_mode):
    if scan_mode == "rekabet":
        task = (
            "Assess competition law risk. Consider price fixing, bid rigging, market sharing, "
            "competitor information exchange and abuse of dominance. "
            "Return risk_level (high, medium or low) and compliance_score."
        )
    else:
        task = (
            "Check the text for personal data under KVKK and GDPR. "
            "Return contains_pii (boolean), compliance_label (compliant or non_compliant) "
            "and compliance_score."
        )
    return (
        f"{task} Score compliance from 0 (highest risk) to 100 (fully compliant). "
        f"Return only JSON.\n\nTEXT:\n{chunk}\n\nJSON:"
    )


def fitting_chunks(text, llm, mode, parameters):
    context = parameters["num_ctx"]
    base_length = len(llm.tokenize(model_prompt("", mode).encode(), special=True))
    if base_length + 2 >= context:
        raise ValueError("Modelin bağlam uzunluğu değerlendirme talimatına yetmiyor.")
    reserve = min(parameters["num_predict"], max(1, (context - base_length) // 2))
    for paragraph in split_text_safely(text, max_chars=2400):
        pending = [paragraph]
        while pending:
            chunk = pending.pop()
            if (
                len(llm.tokenize(model_prompt(chunk, mode).encode(), special=True))
                <= context - reserve
            ):
                yield chunk
                continue
            if len(chunk) < 2:
                raise ValueError("Metin modelin bağlamına sığmıyor.")
            midpoint = len(chunk) // 2
            split = chunk.rfind(" ", midpoint // 2, midpoint + 1)
            if split <= 0:
                split = midpoint
            pending.extend((chunk[split:], chunk[:split]))


def run_gemma_model(llm, chunk, scan_mode, cancelled, parameters):
    try:
        options = {"stopping_criteria": lambda ids, logits: bool(cancelled())} if cancelled else {}
        response = llm.create_completion(
            prompt=model_prompt(chunk, scan_mode),
            max_tokens=parameters["num_predict"],
            temperature=parameters["temperature"],
            top_p=parameters["top_p"],
            top_k=parameters["top_k"],
            repeat_penalty=parameters["repeat_penalty"],
            stop=["}"],
            grammar=model_grammar(scan_mode),
            **options,
        )
        if cancelled and cancelled():
            raise InterruptedError("Model analysis cancelled")
        result = response["choices"][0]["text"].strip()
        if response["choices"][0].get("finish_reason") == "stop" and not result.endswith("}"):
            result += "}"
        return result
    except InterruptedError:
        raise
    except Exception as e:
        raise RuntimeError("Model analysis failed") from e


def assessment(result, scan_mode):
    data = json.loads(result)
    if not isinstance(data, dict):
        raise ValueError("Model yanıtı geçersiz.")
    score = data.get("compliance_score")
    if type(score) not in (int, float) or not 0 <= score <= 100:
        raise ValueError("Uyumluluk puanı geçersiz.")
    if scan_mode == "rekabet":
        level = data.get("risk_level")
        if level not in ("low", "medium", "high"):
            raise ValueError("Rekabet riski belirtilmedi.")
        if score >= 85 and level == "low":
            return None
        reason = "Metin, rekabet hukuku açısından incelenmelidir."
    else:
        pii = data.get("contains_pii")
        label = data.get("compliance_label")
        if type(pii) is not bool or label not in ("compliant", "non_compliant"):
            raise ValueError("Kişisel veri değerlendirmesi eksik.")
        if not pii and score >= 80 and label == "compliant":
            return None
        reason = (
            "Metinde kişisel veri tespit edildi."
            if pii
            else "Metin, kişisel verilerin korunması açısından incelenmelidir."
        )
    return {
        "entity": "REKABET_IHLALI" if scan_mode == "rekabet" else "KVKK_IHLALI",
        "method": "AI_ANALYSIS",
        "risk_level": get_risk_level(score),
        "score": 100 - score,
        "explanation": reason,
        "model_kanun_adi": "with_" + scan_mode,
    }


def advanced_check(text, llm, scan_mode, cancelled, parameters):
    if not text.strip():
        return []
    detected_risks = []
    for chunk in fitting_chunks(text, llm, scan_mode, parameters):
        if cancelled and cancelled():
            raise InterruptedError("Model analysis cancelled")
        output = run_gemma_model(llm, chunk, scan_mode, cancelled, parameters)
        risk = assessment(output, scan_mode)
        if risk:
            detected_risks.append(risk)
    return detected_risks

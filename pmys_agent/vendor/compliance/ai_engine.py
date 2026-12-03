import re
import json
from .file_processor import split_text_safely


def model_grammar(scan_mode):
    from llama_cpp import LlamaGrammar

    properties = {
        "compliance_score": {"type": "number", "minimum": 0, "maximum": 100},
        "explanation": {"type": "string"},
    }
    if scan_mode == "rekabet":
        properties.update(
            risk_factors={"type": "array", "items": {"type": "string"}},
            risk_level={"type": "string", "enum": ["high", "medium", "low"]},
        )
    else:
        properties.update(
            contains_pii={"type": "boolean"},
            compliance_label={"type": "string", "enum": ["compliant", "non_compliant"]},
        )
    schema = {
        "type": "object",
        "properties": properties,
        "required": list(properties),
        "additionalProperties": False,
    }
    return LlamaGrammar.from_json_schema(json.dumps(schema), verbose=False)


def get_risk_level(score):
    try:
        s = float(score)
        if s <= 30:
            return "KRİTİK"
        if s <= 50:
            return "YÜKSEK"
        if s <= 80:
            return "ORTA"
        return "DÜŞÜK"
    except Exception:
        return "BELİRSİZ"


def convert_to_json(s, scan_mode="kvkk"):
    data = {}
    try:
        json_match = re.search("(\\{.*\\})", s.replace("\n", " "), re.DOTALL)
        if json_match:
            data = json.loads(json_match.group(1))
            return data
    except Exception:
        pass
    clean_s = s.replace("```json", "").replace("```", "").strip()
    lines = clean_s.split("\n")
    valid_keys = [
        "contains_pii",
        "compliance_label",
        "compliance_score",
        "explanation",
        "risk_factors",
        "risk_level",
    ]
    for line in lines:
        line = line.strip()
        if ":" in line:
            parts = line.split(":", 1)
            key = parts[0].strip().replace('"', "").replace("{", "").lower()
            val = parts[1].strip().replace('"', "").replace(",", "").replace("}", "")
            if key in valid_keys:
                data[key] = val
    return data


def model_prompt(chunk, scan_mode):
    privacy_instruction = "IMPORTANT: Never include the actual sensitive data (names, phone numbers, IBANs, etc.) in your explanation. Use placeholders like [DATA] or [MASKED].\n"
    if scan_mode == "rekabet":
        prompt = f'{privacy_instruction}You are a Competition Law compliance analyzer.\nRisk exists only when pricing, agreements, tenders, market sharing, information exchange or dominance abuse are present.\nReturn the result STRICTLY as a JSON object with these EXACT keys:\n{{\n"risk_factors": "string or list",\n"risk_level": "high|medium|low",\n"compliance_score": 0-100,\n"explanation": "string"\n}}\n\nTEXT TO ANALYZE:\n{chunk}\n\nJSON:'
    else:
        prompt = f'{privacy_instruction}You are an AI assistant to evaluate the given text for GDPR and KVKK compliance.\nReturn the result STRICTLY as a JSON object with EXACTLY these keys:\n{{\n"contains_pii": true|false,\n"compliance_label": "compliant"|"non_compliant",\n"compliance_score": 0-100,\n"explanation": "string"\n}}\n\nTEXT:\n{chunk}\n\nJSON:'
    return prompt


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
        if not result.endswith("}"):
            result += "}"
        return result
    except InterruptedError:
        raise
    except Exception as e:
        raise RuntimeError("Model analysis failed") from e


def advanced_check(text, llm, scan_mode, cancelled, parameters):
    if not text.strip():
        return []
    paragraphs = fitting_chunks(text, llm, scan_mode, parameters)
    detected_risks = []
    for p in paragraphs:
        if cancelled and cancelled():
            raise InterruptedError("Model analysis cancelled")
        output_str = run_gemma_model(llm, p, scan_mode, cancelled, parameters)
        data = convert_to_json(output_str, scan_mode)
        if not data:
            raise ValueError("Model returned no structured result")
        is_violation = False
        match = re.fullmatch(r"\s*(\d+(?:[.,]\d+)?)\s*%?\s*", str(data.get("compliance_score", "")))
        if not match:
            raise ValueError("Model returned an invalid compliance score")
        score = float(match.group(1).replace(",", "."))
        if not 0 <= score <= 100:
            raise ValueError("Model compliance score is outside its range")
        if scan_mode == "kvkk" and not ("contains_pii" in data or "compliance_label" in data):
            raise ValueError("Model returned no privacy assessment")
        if scan_mode == "rekabet" and not ("risk_level" in data or "risk_factors" in data):
            raise ValueError("Model returned no competition assessment")
        if scan_mode == "rekabet":
            r_level = str(data.get("risk_level", "")).lower()
            if score < 85 or "high" in r_level or "medium" in r_level:
                is_violation = True
        else:
            c_pii = str(data.get("contains_pii", "")).lower()
            c_label = str(data.get("compliance_label", "")).lower()
            if "yes" in c_pii or "true" in c_pii or "non_compliant" in c_label or (score < 80):
                is_violation = True
        if is_violation:
            raw_explanation = data.get("explanation", "İhlal tespiti.")
            detected_risks.append(
                {
                    "entity": "REKABET_IHLALI" if scan_mode == "rekabet" else "KVKK_IHLALI",
                    "method": "AI_ANALYSIS",
                    "risk_level": get_risk_level(score),
                    "score": 100 - score,
                    "explanation": raw_explanation,
                    "detail": f"{scan_mode.upper()} Taraması",
                    "model_kanun_adi": "with_rekabet" if scan_mode == "rekabet" else "with_kvkk",
                }
            )
    return detected_risks

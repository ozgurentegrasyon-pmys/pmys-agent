import re
from dataclasses import dataclass


IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9-]{0,79}")
PARAMETER_LIMITS = {
    "num_ctx": (4096, 512, 131072),
    "num_predict": (400, 1, 32768),
    "temperature": (0.1, 0, 2),
    "top_p": (0.95, 0, 1),
    "top_k": (40, 0, 200),
    "repeat_penalty": (1.0, 0.1, 3),
    "num_threads": (0, 0, 64),
}


@dataclass(frozen=True)
class ModelManifest:
    slot: str
    model_id: str
    digest: str
    size: int | None
    url: str
    parameters: dict

    @classmethod
    def parse(cls, slot, data):
        if not isinstance(data, dict) or not IDENTIFIER.fullmatch(slot):
            raise ValueError("Geçersiz model bildirimi.")
        model_id = data.get("model_id", slot)
        digest = data.get("sha256")
        size = data.get("size")
        url = data.get("url")
        if not isinstance(model_id, str) or not IDENTIFIER.fullmatch(model_id):
            raise ValueError("Geçersiz model kimliği.")
        if not isinstance(digest, str) or not re.fullmatch("[a-fA-F0-9]{64}", digest):
            raise ValueError("Model SHA256 doğrulama değeri geçersiz.")
        if size is not None and (type(size) is not int or size < 4):
            raise ValueError("Geçersiz model boyutu.")
        if not isinstance(url, str) or not url:
            raise ValueError("Model dosyası adresi belirtilmemiş.")
        overrides = data.get("parameters", {})
        if not isinstance(overrides, dict):
            raise ValueError("Model parametreleri geçersiz.")
        parameters = {}
        for key, (default, low, high) in PARAMETER_LIMITS.items():
            value = overrides.get(key, default)
            if type(default) is int:
                valid_type = type(value) is int
            else:
                valid_type = type(value) in (int, float)
            if not valid_type or not low <= value <= high:
                raise ValueError(f"Model parametresi izin verilen aralığın dışında ({key}).")
            parameters[key] = type(default)(value)
        if parameters["num_predict"] >= parameters["num_ctx"]:
            raise ValueError("Yanıt sınırı modelin bağlam uzunluğundan küçük olmalıdır.")
        return cls(slot, model_id, digest.lower(), size, url, parameters)

    def inference_identity(self):
        return (self.model_id, self.digest, self.parameters)

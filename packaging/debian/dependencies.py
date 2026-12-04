from importlib.util import find_spec


REQUIRED = {
    "ai": ("psutil",),
    "policy": ("psutil", "netifaces"),
    "aeks": ("psutil", "cryptography"),
    "compliance": ("docx", "fitz", "llama_cpp", "spacy", "en_core_web_sm"),
}
MODULES = tuple(REQUIRED)


class Dependencies:
    def __init__(self, state, logger, enabled=True):
        self.enabled = enabled

    def ensure(self, module):
        if module not in REQUIRED:
            raise ValueError("Bilinmeyen modül.")
        if self.enabled:
            missing = [name for name in REQUIRED[module] if find_spec(name) is None]
            if missing:
                raise RuntimeError("Ajan paketinde eksik bileşen var: " + ", ".join(missing))

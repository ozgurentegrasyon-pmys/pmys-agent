import ctypes
import importlib.util
import ssl
from pathlib import Path

import certifi
import cryptography
import docx
import llama_cpp
import netifaces
import numpy as np
import psutil
import pymupdf
import requests
import spacy

assert importlib.util.find_spec("pip") is None
assert ssl.create_default_context(cafile=certifi.where()).get_ca_certs()
assert requests.__version__ and cryptography.__version__ and psutil.cpu_count()
assert isinstance(netifaces.interfaces(), list)
assert np.dot([1, 2], [3, 4]) == 11
assert spacy.load("en_core_web_sm")("Pardus")[0].text == "Pardus"
assert docx.Document().add_paragraph("Pardus").text == "Pardus"
with pymupdf.open() as document:
    page = document.new_page()
    page.insert_text((30, 30), "Pardus")
    assert page.get_text().strip() == "Pardus"
engine = ctypes.CDLL(str(Path(llama_cpp.__file__).parent / "lib/libggml.so"))
engine.ggml_backend_reg_count.restype = ctypes.c_size_t
engine.ggml_backend_reg_get.argtypes = [ctypes.c_size_t]
engine.ggml_backend_reg_get.restype = ctypes.c_void_p
engine.ggml_backend_reg_name.argtypes = [ctypes.c_void_p]
engine.ggml_backend_reg_name.restype = ctypes.c_char_p
backends = {
    engine.ggml_backend_reg_name(engine.ggml_backend_reg_get(i))
    for i in range(engine.ggml_backend_reg_count())
}
assert {b"CPU", b"BLAS"} <= backends
print("Python, TLS, CPU/BLAS, belge okuma ve dil modeli doğrulandı.")

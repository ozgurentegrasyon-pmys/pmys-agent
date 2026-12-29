import argparse
import io
import sqlite3
import ssl
import sys
import tempfile
from pathlib import Path

import docx
import fitz
import numpy
import psutil
import spacy
from cryptography.fernet import Fernet
from llama_cpp import Llama
from pmys_agent.dependencies import Dependencies, MODULES
from pmys_agent.state import State


def main(model):
    assert sys.prefix == "/opt/pmys-agent/runtime"
    assert not any("dist-packages" in path for path in sys.path)
    ca = Path("/etc/ssl/certs/ca-certificates.crt")
    if not ca.is_file():
        ca = Path(sys.prefix) / "cacert.pem"
    assert ssl.create_default_context(cafile=ca).cert_store_stats()["x509_ca"] > 0
    assert psutil.virtual_memory().total > 0
    cipher = Fernet(Fernet.generate_key())
    assert cipher.decrypt(cipher.encrypt(b"pardus")) == b"pardus"
    with tempfile.TemporaryDirectory() as tmp:
        state = State(Path(tmp))
        state.put("offline", "pardus")
        assert state.get("offline") == "pardus"
    with sqlite3.connect(":memory:") as db:
        assert db.execute("select 2 + 2").fetchone() == (4,)
    packages = Dependencies(None, None)
    for module in MODULES:
        packages.ensure(module)
    print("Python, TLS, SQLite, kripto ve modül bağımlılıkları çalıştı.", flush=True)

    pdf = fitz.open()
    pdf.new_page().insert_text((20, 30), "Pardus")
    with fitz.open(stream=pdf.tobytes(), filetype="pdf") as read:
        assert read[0].get_text().strip() == "Pardus"
    pdf.close()
    stream = io.BytesIO()
    document = docx.Document()
    document.add_paragraph("Pardus")
    document.save(stream)
    assert docx.Document(stream).paragraphs[0].text == "Pardus"
    assert spacy.load("en_core_web_sm")("A computer runs.")[1].pos_
    print("PDF, DOCX ve spaCy çalıştı.", flush=True)

    engine = Llama(
        model_path=str(model), n_ctx=64, n_threads=1, n_gpu_layers=0, logits_all=True, verbose=False
    )
    try:
        tokens = engine.tokenize(b"Once upon a time")
        engine.eval(tokens)
        assert engine.n_tokens == len(tokens) > 0
        assert numpy.isfinite(engine.scores[: engine.n_tokens]).all()
        token = engine.sample(temp=0)
        assert 0 <= token < engine.n_vocab()
    finally:
        engine.close()
    print("Yerel GGUF dosyası ile CPU üzerinde çıkarım tamamlandı.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Kurulu ajanın bağımlılıklarını ve CPU model motorunu sınar."
    )
    parser.add_argument("model", type=Path, help="Testte kullanılacak küçük GGUF dosyası")
    main(parser.parse_args().model)

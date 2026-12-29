EXTENSIONS = (".pdf", ".docx", ".txt", ".odt")
MAX_CHARS = 3000
SYSTEM_PREFIXES = (
    "/etc",
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/opt",
    "/snap",
    "/var",
    "/run",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/lost+found",
    "/srv",
)
EXCLUDE_DIRS = {
    "proc",
    "sys",
    "dev",
    "run",
    "tmp",
    "var",
    "boot",
    "venv",
    "menv",
    ".venv",
    "site-packages",
    "__pycache__",
    "node_modules",
    ".npm",
    ".yarn",
    ".m2",
    ".gradle",
    ".nuget",
    ".cargo",
    "target",
    "pkg",
    "bin",
    ".git",
    ".svn",
    ".hg",
    ".vscode",
    ".idea",
    ".vs",
    ".vscode-server",
    "docker",
    ".docker",
    "containers",
    "virtualbox",
    "vagrant",
    ".cache",
    ".local",
    ".config",
    ".mozilla",
    ".chrome",
    ".chromium",
}


class DocumentTooLargeError(ValueError):
    pass


class NoReadableTextError(ValueError):
    pass


class InvalidTextError(ValueError):
    pass


def decode_text(data):
    import codecs

    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        text = data.decode("utf-32")
    elif data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = data.decode("utf-16")
    elif data.startswith(codecs.BOM_UTF8):
        text = data.decode("utf-8-sig")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("cp1254")
    if "\0" in text:
        raise InvalidTextError("Metin dosyasının karakter kodlaması okunamadı.")
    return text


def pdf_text(document):
    text = "\n".join(page.get_text() for page in document)
    if not text.strip() and any(page.get_image_info() for page in document):
        raise NoReadableTextError("PDF içinde okunabilir metin bulunamadı.")
    return text


def extract_text(path):
    import io
    import os
    import stat
    import zipfile

    parent = os.open("/", os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            os.close(parent)
            parent = child
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if metadata.st_size > 16 * 1024 * 1024:
                raise DocumentTooLargeError("Belge boyut sınırını aşıyor.")
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError(
                    "Belge tek bağlantılı normal bir dosya olmalı ve en fazla 16 MiB olmalıdır."
                )
            data = stream.read(16 * 1024 * 1024 + 1)
            if len(data) > 16 * 1024 * 1024:
                raise DocumentTooLargeError("Belge boyut sınırını aşıyor.")
    finally:
        os.close(parent)
    suffix = path.suffix.lower()
    if suffix in (".docx", ".odt"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            files = archive.infolist()
            if len(files) > 4000 or sum(item.file_size for item in files) > 32 * 1024 * 1024:
                raise DocumentTooLargeError("Belge açıldığında boyut sınırını aşıyor.")
    if suffix == ".pdf":
        import fitz

        with fitz.open(stream=data, filetype="pdf") as document:
            return pdf_text(document)
    if suffix == ".docx":
        from docx import Document
        from docx.opc.constants import RELATIONSHIP_TYPE as RT
        from docx.text.paragraph import Paragraph

        document = Document(io.BytesIO(data))
        parts = [document.element.body]
        parts.extend(
            rel.target_part.element
            for rel in document.part.rels.values()
            if not rel.is_external and rel.reltype in (RT.HEADER, RT.FOOTER)
        )
        return "\n".join(
            Paragraph(node, None).text for part in parts for node in part.xpath(".//w:p")
        )
    if suffix == ".odt":
        import zipfile
        from xml.etree import ElementTree

        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            root = ElementTree.fromstring(archive.read("content.xml"))
        return "\n".join(
            (
                "".join(element.itertext())
                for element in root.iter()
                if element.tag.endswith(("}p", "}h"))
            )
        )
    if suffix == ".txt":
        return decode_text(data)
    raise ValueError("Unsupported file format")


def split_text_safely(text, max_chars=MAX_CHARS):
    start = 0
    text_len = len(text)
    while start < text_len:
        end = start + max_chars
        if end < text_len:
            last_space = text.rfind(" ", start, end)
            if last_space != -1 and last_space > start:
                end = last_space
        yield text[start:end].strip()
        start = end


def count_tokens(text: str) -> int:
    return len(text.split())

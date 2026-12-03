import os
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend


def create_ca_cert_and_key(ca_cert_path, ca_key_path):
    print("[Bilgi] CA sertifikası ve anahtarı bulunamadı, oluşturuluyor...")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    serial = x509.random_serial_number()
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "PMYS Device CA " + format(serial, "x")),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GIYS NAC"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TR"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256(), default_backend())
    )
    os.makedirs(os.path.dirname(ca_key_path), exist_ok=True)
    save_private_key(key, ca_key_path)
    with open(ca_cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"[Bilgi] CA sertifikası ve anahtarı oluşturuldu:\n  - {ca_cert_path}\n  - {ca_key_path}")


def ca_is_usable(cert_path, key_path):
    if not os.path.isfile(cert_path) or not os.path.isfile(key_path):
        return False
    certificate = load_cert(cert_path)
    key = load_private_key(key_path)
    if certificate is None or key is None:
        return False
    try:
        certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        authority = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False
    public_format = (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return (
        authority
        and certificate.not_valid_after_utc > datetime.now(timezone.utc)
        and certificate.public_key().public_bytes(*public_format)
        == key.public_key().public_bytes(*public_format)
    )


def load_rsa_public_key_from_file(filepath):
    try:
        with open(filepath, "rb") as f:
            public_key = serialization.load_pem_public_key(f.read(), backend=default_backend())
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise TypeError("Yüklenen anahtar bir RSA public key değil.")
        return public_key
    except Exception as e:
        print(f"[HATA] Public key yüklenirken hata: {e}")
        return None


def load_private_key(filepath):
    try:
        with open(filepath, "rb") as f:
            private_key = serialization.load_pem_private_key(
                f.read(), password=None, backend=default_backend()
            )
        return private_key
    except Exception as e:
        print(f"[HATA] Private key yüklenirken hata: {e}")
        return None


def load_cert(filepath):
    try:
        with open(filepath, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read(), default_backend())
        return cert
    except Exception as e:
        print(f"[HATA] Sertifika yüklenirken hata: {e}")
        return None


def save_cert(cert, filepath):
    try:
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        with open(filepath, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    except Exception as e:
        print(f"[HATA] Sertifika '{filepath}' dosyasına kaydedilirken hata: {e}")


def save_private_key(key, filepath):
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    temporary = filepath + ".new"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        os.chmod(temporary, 0o600)
        stream.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, filepath)


def create_cert_for_device_id(device_id, ca_cert_path, ca_key_path, subject_cn=None):
    ca_cert = load_cert(ca_cert_path)
    ca_key = load_private_key(ca_key_path)
    if not ca_cert or not ca_key:
        raise Exception("CA sertifikası veya CA özel anahtarı yüklenemedi.")
    private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048, backend=default_backend()
    )
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, subject_cn or device_id),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, device_id),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "GIYS NAC"),
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TR"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.utcnow())
        .not_valid_after(datetime.utcnow() + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256(), backend=default_backend())
    )
    return (cert, private_key)


if __name__ == "__main__":
    TEST_DIR = os.path.dirname(os.path.abspath(__file__))
    ek_public_key_file = os.path.join(TEST_DIR, "ek_pub.pem")
    ca_cert_file = os.path.join(TEST_DIR, "ca.crt")
    ca_key_file = os.path.join(TEST_DIR, "ca.key")
    ek_cert_file = os.path.join(TEST_DIR, "ek_cert.pem")
    if not os.path.exists(ca_cert_file) or not os.path.exists(ca_key_file):
        create_ca_cert_and_key(ca_cert_file, ca_key_file)

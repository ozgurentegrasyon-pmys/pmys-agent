import socket
from datetime import datetime, timezone
import json
import hashlib
import os
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from .utils import (
    get_system_uuid,
    get_baseboard_serial,
    get_main_disk_serial,
    get_main_mac_address,
    get_intel_cpu_info,
)
from .cert_utils import (
    create_cert_for_device_id,
    load_cert,
    load_private_key,
    save_cert,
    save_private_key,
)


def get_real_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.connect(("8.8.8.8", 80))
            return connection.getsockname()[0]
    except OSError:
        return None


def get_hostname():
    return socket.gethostname()


def get_system_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_network_info_detailed():
    return {"ip_address": get_real_ip(), "mac_address": get_main_mac_address()}


def get_tpm_public_key_content(pem_file_path):
    if os.path.exists(pem_file_path):
        print("[DEBUG-TPM] PEM dosyası bulundu.")
        try:
            with open(pem_file_path, "r") as f:
                raw_key_content = f.read().strip()
            if not raw_key_content:
                print("[DEBUG-TPM] UYARI: PEM dosyası içeriği boş.")
                return None
            key_content_cleaned = (
                raw_key_content.replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace("\n", "")
                .replace(" ", "")
            )
            return key_content_cleaned.strip()
        except Exception as e:
            print(f"[ERROR] TPM public key dosyası okunurken KRİTİK HATA: {e}")
            return None
    print("[DEBUG-TPM] HATA: PEM dosyası bulunamadı!")
    return None


def generate_device_unique_id(
    identifying_content, bios_uuid, main_mac, disk_serial, baseboard_serial
):
    parts = [
        identifying_content if identifying_content else "N/A_TPM_ID",
        bios_uuid if bios_uuid else "N/A_BIOS_UUID",
        main_mac if main_mac else "N/A_MAC",
        disk_serial if disk_serial else "N/A_DISK",
        baseboard_serial if baseboard_serial else "N/A_BOARD",
    ]
    unique_string = "_".join(parts)
    return hashlib.sha256(unique_string.encode("utf-8")).hexdigest()


def collect_device_info(
    pem_file_path,
    ca_cert_path,
    ca_key_path,
    device_cert_path,
    cert_content=None,
    device_key_path=None,
):
    tpm_ek_pub_content = get_tpm_public_key_content(pem_file_path)
    identifying_content = tpm_ek_pub_content
    bios_uuid = get_system_uuid()
    baseboard_serial = get_baseboard_serial()
    main_mac = get_main_mac_address()
    main_disk_serial = get_main_disk_serial()
    cpu_model, _ = get_intel_cpu_info()
    device_unique_id = generate_device_unique_id(
        identifying_content, bios_uuid, main_mac, main_disk_serial, baseboard_serial
    )
    device_key_path = device_key_path or os.path.splitext(device_cert_path)[0] + ".key"
    existing_cert = load_cert(device_cert_path) if os.path.exists(device_cert_path) else None
    existing_key = load_private_key(device_key_path) if os.path.exists(device_key_path) else None
    matching_key = (
        existing_cert
        and existing_key
        and existing_cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        == existing_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    if matching_key:
        identity_attributes = existing_cert.subject.get_attributes_for_oid(
            NameOID.ORGANIZATIONAL_UNIT_NAME
        )
        authority = load_cert(ca_cert_path)
        matching_key = (
            authority is not None
            and existing_cert.issuer == authority.subject
            and any(attribute.value == device_unique_id for attribute in identity_attributes)
            and existing_cert.not_valid_after_utc > datetime.now(timezone.utc)
        )
    if matching_key:
        os.chmod(device_key_path, 0o600)
    device_cert_content = None
    if os.path.exists(device_cert_path):
        try:
            with open(device_cert_path, "r") as f:
                device_cert_content = f.read().strip()
        except Exception as e:
            print(f"[HATA] Cihaza özel sertifika dosyası okunurken hata: {e}")
    if not (os.path.exists(ca_cert_path) and os.path.exists(ca_key_path)):
        print("[HATA] CA sertifikası veya anahtarı bulunamadı, önce CA sertifikası oluşturun.")
    elif not matching_key:
        try:
            cert, private_key = create_cert_for_device_id(
                device_unique_id, ca_cert_path, ca_key_path
            )
            save_private_key(private_key, device_key_path)
            save_cert(cert, device_cert_path)
            device_cert_content = cert.public_bytes(serialization.Encoding.PEM).decode().strip()
            print("Cihaza özel sertifika oluşturuldu")
        except Exception as e:
            print(f"[HATA] Cihaza özel sertifika oluşturulurken hata: {e}")
    else:
        print("[Bilgi] Cihaza özel sertifika mevcut")
    info = {
        "hostname": get_hostname() or None,
        "ip_address": get_real_ip(),
        "mac_address": main_mac,
        "request_time": get_system_time(),
        "tpm_ek_key": tpm_ek_pub_content,
        "bios_uuid": bios_uuid,
        "disk_serial": main_disk_serial,
        "baseboard_serial": baseboard_serial,
        "cpu_model": cpu_model,
        "device_unique_id": device_unique_id,
        "device_unique_id_509X": device_cert_content,
    }
    return info


def get_device_info_json(pem_file_path, ca_cert_path, ca_key_path, device_cert_path):
    info = collect_device_info(pem_file_path, ca_cert_path, ca_key_path, device_cert_path)
    return json.dumps(info, indent=4)


if __name__ == "__main__":
    print(get_device_info_json())

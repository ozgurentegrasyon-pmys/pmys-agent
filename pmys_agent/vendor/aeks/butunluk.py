import os
import hashlib
import json

TARGET_EXT = ".py"


def get_file_hash(file_path):
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def calculate_master_hash(directory):
    hashes = []
    for root, _, files in os.walk(directory):
        for file in sorted(files):
            if file.endswith(TARGET_EXT):
                full_path = os.path.join(root, file)
                file_hash = get_file_hash(full_path)
                hashes.append(file_hash)
    combined = "".join(hashes).encode("utf-8")
    return hashlib.sha256(combined).hexdigest()


def save_master_hash(master_hash, baseline_file_path):
    with open(baseline_file_path, "w") as f:
        json.dump({"master_hash": master_hash}, f, indent=4)


def load_master_hash(baseline_file_path):
    if not os.path.exists(baseline_file_path):
        return None
    try:
        with open(baseline_file_path, "r") as f:
            data = json.load(f)
            return data.get("master_hash")
    except (IOError, json.JSONDecodeError):
        return None


def check_integrity(integrity_directory, baseline_file_path):
    try:
        current_master_hash = calculate_master_hash(integrity_directory)
        stored_master_hash = load_master_hash(baseline_file_path)
        if stored_master_hash is None:
            save_master_hash(current_master_hash, baseline_file_path)
            return ("INITIAL", current_master_hash)
        if current_master_hash == stored_master_hash:
            return ("OK", current_master_hash)
        else:
            save_master_hash(current_master_hash, baseline_file_path)
            return ("VIOLATION", current_master_hash)
    except Exception as e:
        print(f"[HATA] Bütünlük kontrolü sırasında hata oluştu: {e}")
        return ("ERROR", None)

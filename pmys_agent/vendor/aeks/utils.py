import subprocess
import re
import psutil
import socket
import os
import logging

logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")


def run_command(cmd_list, timeout=10):
    try:
        result = subprocess.run(
            cmd_list, capture_output=True, text=True, check=True, timeout=timeout
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError:
        logging.error("Komut çalıştırılamadı: %s", " ".join(cmd_list))
        return None
    except subprocess.TimeoutExpired:
        logging.error("Komut zaman aşımına uğradı: %s", " ".join(cmd_list))
        return None
    except FileNotFoundError:
        logging.error("Komut bulunamadı: %s", " ".join(cmd_list))
        return None
    except Exception as e:
        logging.error("Genel hata: %s", e)
        return None


def run_command_with_pipe(cmd1_list, cmd2_list):
    try:
        p1 = subprocess.Popen(cmd1_list, stdout=subprocess.PIPE, text=True)
        p2 = subprocess.Popen(cmd2_list, stdin=p1.stdout, stdout=subprocess.PIPE, text=True)
        p1.stdout.close()
        output = p2.communicate()[0]
        return output.strip()
    except Exception as e:
        logging.error("Borulu komut çalıştırılırken hata: %s", e)
        return None


def get_intel_cpu_info():
    model_name = run_command_with_pipe(["lscpu"], ["grep", "Model name"])
    if not model_name:
        return (None, None)
    model_name = model_name.split(":", 1)[-1].strip()
    match = re.search("i\\d-(\\d+)", model_name)
    if not match:
        return (model_name, None)
    model_number = match.group(1)
    if len(model_number) >= 5 and model_number.startswith(("10", "11", "12", "13", "14")):
        return (model_name, int(model_number[:2]))
    elif len(model_number) >= 4:
        return (model_name, int(model_number[0]))
    return (model_name, None)


def format_hex(data, width=64):
    hex_str = data.hex()
    return "\n".join((hex_str[i : i + width] for i in range(0, len(hex_str), width)))


def get_system_uuid():
    uuid = run_command(["cat", "/sys/class/dmi/id/product_uuid"])
    if not uuid:
        uuid = run_command(["dmidecode", "-s", "system-uuid"])
    return uuid


def get_baseboard_serial():
    serial = None
    try:
        with open("/sys/class/dmi/id/board_serial", encoding="utf-8") as stream:
            serial = stream.read().strip()
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError) as error:
        logging.error("Anakart seri numarası okunamadı: %s", error)
    if not serial:
        serial = run_command(["dmidecode", "-s", "baseboard-serial-number"])
    return serial


def get_main_disk_serial():
    df_output = run_command(["df", "-P", "/"])
    if not df_output:
        return None
    lines = df_output.strip().split("\n")
    if len(lines) < 2:
        return None
    root_partition = lines[1].split()[0]
    disk_device = (
        re.sub("p\\d+$", "", root_partition)
        if "nvme" in root_partition
        else re.sub("\\d+$", "", root_partition)
    )
    if "nvme" in disk_device:
        dev_name = os.path.basename(disk_device)
        sysfs_path = f"/sys/block/{dev_name}/device/serial"
        try:
            with open(sysfs_path, "r") as f:
                for line in f.read().strip().splitlines():
                    if line and (not line.lower().startswith("nqn.")):
                        return line.strip()
        except Exception as e:
            logging.debug("Sysfs okunamadı: %s", e)
        serial = run_command_with_pipe(["nvme", "id-ctrl", disk_device], ["grep", "-i", "sn"])
        if serial:
            match = re.search("sn\\s*:\\s*(\\S+)", serial, re.IGNORECASE)
            if match:
                return match.group(1)
    else:
        result = run_command_with_pipe(["hdparm", "-i", disk_device], ["grep", "SerialNo"])
        if result:
            match = re.search("SerialNo=([\\w\\-]+)", result)
            if match:
                return match.group(1).strip()
    return None


def get_main_mac_address():
    interfaces = psutil.net_if_addrs()
    for addresses in interfaces.values():
        if not any(
            (
                address.family == socket.AF_INET and (not address.address.startswith("127."))
                for address in addresses
            )
        ):
            continue
        for address in addresses:
            if address.family == psutil.AF_LINK and address.address != "00:00:00:00:00:00":
                return address.address.lower().replace("-", ":")
    return None

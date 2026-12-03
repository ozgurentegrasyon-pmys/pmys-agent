#!/bin/sh
set -eu
umask 077
server=
key_file=
replace=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --server) server=$2; shift 2 ;;
        --key-file) key_file=$2; shift 2 ;;
        --replace) replace=--replace; shift ;;
        *) printf '%s\n' "Geçersiz seçenek: $1" >&2; exit 2 ;;
    esac
done
[ "$(id -u)" -eq 0 ] || { printf '%s\n' "Kurulumu sudo ile çalıştırın." >&2; exit 1; }
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
install_dir=/opt/pmys-agent
config=/etc/pmys-agent/config.json
if [ -n "$key_file" ]; then
    key_file=$(realpath -- "$key_file")
fi
unit=/etc/systemd/system/pmys-agent.service
install -d -m 755 "$install_dir"
install_dir=$(CDPATH= cd -- "$install_dir" && pwd -P)
exec 9>>"$install_dir/.install.lock"
flock -n 9 || { printf '%s\n' "Başka bir ajan kurulumu devam ediyor." >&2; exit 1; }

pending=$install_dir/.pmys-install-pending
stage=

recover() {
    if [ ! -e "$pending" ] && [ ! -L "$pending" ]; then return 0; fi
    if [ -L "$pending" ] || [ ! -d "$pending" ] || [ ! -f "$pending/transaction" ]; then
        printf '%s\n' "Kurulum dizininde tanınmayan bir güncelleme klasörü var." >&2
        return 1
    fi
    if [ -f "$pending/changing-unit" ]; then
        if systemctl is-active --quiet pmys-agent; then
            systemctl stop pmys-agent || return 1
        fi
        if [ ! -f "$pending/enabled" ] && systemctl is-enabled --quiet pmys-agent.service; then
            systemctl disable pmys-agent.service || return 1
        fi
        rm -f -- "$unit" || return 1
        if [ -e "$pending/unit" ] || [ -L "$pending/unit" ]; then
            cp -a -- "$pending/unit" "$unit" || return 1
        fi
        systemctl daemon-reload || return 1
        if [ -f "$pending/enabled" ] && ! systemctl is-enabled --quiet pmys-agent.service; then
            systemctl enable pmys-agent.service || return 1
        fi
    fi
    if [ -d "$pending/previous-code" ]; then
        rm -rf -- "$install_dir/pmys_agent" || return 1
        mv -T -- "$pending/previous-code" "$install_dir/pmys_agent" || return 1
    elif [ -f "$pending/first-code" ]; then
        rm -rf -- "$install_dir/pmys_agent" || return 1
    fi
    if [ -f "$pending/changing-requirements" ]; then
        rm -f -- "$install_dir/requirements.txt" || return 1
        if [ -e "$pending/requirements" ] || [ -L "$pending/requirements" ]; then
            cp -a -- "$pending/requirements" "$install_dir/requirements.txt" || return 1
        fi
    fi
    if [ -f "$pending/active" ]; then
        systemctl start pmys-agent.service || return 1
    fi
    recovered=$(mktemp -d "$install_dir/.pmys-recovered.XXXXXXXX") || return 1
    mv -T -- "$pending" "$recovered" || return 1
    rm -rf -- "$recovered"
}

on_exit() {
    status=$?
    trap - EXIT HUP INT TERM
    if [ "$status" -ne 0 ] && ! recover; then
        printf '%s\n' "Önceki kurulum geri yüklenemedi. Kurulum yeniden çalıştırıldığında tekrar denenecek." >&2
    fi
    if [ -n "$stage" ]; then rm -rf -- "$stage"; fi
    exit "$status"
}

recover
if [ ! -f "$config" ] && [ -z "$server" ]; then
    printf '%s\n' "--server adresi gerekli." >&2
    exit 2
fi
if [ -n "$replace" ] && [ -z "$server" ]; then
    printf '%s\n' "--replace için --server adresi gerekli." >&2
    exit 2
fi
trap on_exit EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends python3-venv python3-apt python3-dev build-essential ca-certificates iproute2
stage=$(mktemp -d "$install_dir/.pmys-stage.XXXXXXXX")
touch "$stage/transaction"
python3 - "$source_dir" "$install_dir" "$config" "$stage" <<'PY'
import json
import shutil
import sys
from pathlib import Path

source, destination, config, stage = map(Path, sys.argv[1:])
live = destination / "pmys_agent"
if live.is_symlink() or (live.exists() and not live.is_dir()):
    sys.exit("Kurulu ajan paket yolu normal bir dizin olmalıdır.")
if config.is_file():
    if config.resolve().is_relative_to(live.resolve()):
        sys.exit("Ajan yapılandırması kod klasöründe. Güncellemeden önce yapılandırmayı ayırın.")
    data = json.loads(config.read_text(encoding="utf-8")).get("data_dir", "/var/lib/pmys-agent")
    if (destination / data).resolve().is_relative_to(live.resolve()):
        sys.exit("Ajan veri dizini kod klasöründe. Güncellemeden önce veri dizinini ayırın.")

manifest = source / "pmys-agent.files"
if manifest.is_symlink() or (manifest.exists() and not manifest.is_file()):
    sys.exit("Paket dosya listesi normal dosya olmalıdır.")
if manifest.is_file():
    for name in manifest.read_text(encoding="utf-8").splitlines():
        parts = name.split("/")
        if len(parts) < 2 or parts[0] != "pmys_agent" or any(part in ("", ".", "..") for part in parts):
            sys.exit("Paket dosya listesi geçersiz bir yol içeriyor.")
        path = source / name
        target = stage / "next" / name
        if not path.is_file() or path.resolve() != path or target.exists():
            sys.exit("Paket listesi eksik, yinelenen veya bağlantılı bir dosya içeriyor.")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)
elif source != destination:
    shutil.copytree(source / "pmys_agent", stage / "next" / "pmys_agent", symlinks=True)
else:
    sys.exit(0)
code = stage / "next" / "pmys_agent"
if not all((code / filename).is_file() for filename in ("__init__.py", "__main__.py")):
    sys.exit("Ajan paketinin giriş dosyaları eksik.")
PY
cp -- "$source_dir/requirements.txt" "$stage/next-requirements"
cp -- "$source_dir/systemd/pmys-agent.service" "$stage/next-unit"
if [ -e "$install_dir/requirements.txt" ] || [ -L "$install_dir/requirements.txt" ]; then
    cp -a -- "$install_dir/requirements.txt" "$stage/requirements"
fi
if [ -e "$unit" ] || [ -L "$unit" ]; then cp -a -- "$unit" "$stage/unit"; fi
install -d -m 700 /etc/pmys-agent /var/lib/pmys-agent
if systemctl is-active --quiet pmys-agent; then touch "$stage/active"; fi
if systemctl is-enabled --quiet pmys-agent.service; then touch "$stage/enabled"; fi
mv -T -- "$stage" "$pending"
if [ -f "$pending/active" ]; then systemctl stop pmys-agent; fi
python3 -m venv --system-site-packages "$install_dir/.venv"
"$install_dir/.venv/bin/python" -m pip install --disable-pip-version-check -r "$pending/next-requirements"
if [ -d "$pending/next/pmys_agent" ]; then
    if [ -d "$install_dir/pmys_agent" ]; then
        mv -T -- "$install_dir/pmys_agent" "$pending/previous-code"
    else
        touch "$pending/first-code"
    fi
    mv -T -- "$pending/next/pmys_agent" "$install_dir/pmys_agent"
fi
touch "$pending/changing-requirements"
mv -T -- "$pending/next-requirements" "$install_dir/requirements.txt"
cd "$install_dir"
if [ ! -f "$config" ] || [ -n "$replace" ]; then
    if [ -n "$key_file" ]; then
        "$install_dir/.venv/bin/python" -m pmys_agent enroll --server "$server" --key-file "$key_file" --config "$config" $replace
    else
        "$install_dir/.venv/bin/python" -m pmys_agent enroll --server "$server" --config "$config" $replace
    fi
fi
"$install_dir/.venv/bin/python" -m pmys_agent prepare --config "$config"
touch "$pending/changing-unit"
install -m 644 "$pending/next-unit" "$unit"
systemctl daemon-reload
systemctl enable --now pmys-agent.service
mv -T -- "$pending" "$stage"
printf '%s\n' "PMYS ajanı kuruldu ve başlatıldı."

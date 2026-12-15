#!/bin/bash
set -Eeuo pipefail
umask 022
arch=${1:?architecture required}
uid=${2:?uid required}
gid=${3:?gid required}
case "$arch" in amd64|arm64) ;; *) echo 'Invalid architecture' >&2; exit 1;; esac
[[ "$uid" =~ ^[0-9]+$ && "$gid" =~ ^[0-9]+$ && "$uid" != 0 && "$gid" != 0 ]]
. /etc/os-release
[[ "$ID" = debian && "$VERSION_ID" = 12 && "$(dpkg --print-architecture)" = "$arch" ]]
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends ca-certificates python3 php8.2-cli php8.2-common php8.2-sqlite3 php8.2-mbstring php8.2-gd ffmpeg xdg-utils
# Match host ownership, while enforcing non-root collector execution.
if ! getent group "$gid" >/dev/null; then groupadd -g "$gid" bskqa; fi
if getent passwd "$uid" >/dev/null; then echo 'UID conflict' >&2; exit 1; fi
useradd -m -u "$uid" -g "$gid" -s /bin/bash bskqa
runuser -u bskqa -- env PYTHONDONTWRITEBYTECODE=1 python3 /src/test-collector.py
runuser -u bskqa -- env PYTHONDONTWRITEBYTECODE=1 python3 /src/collect-linux-r6.py --out /out
f="bsk-runtime-linux-$arch-r6.tar.gz"
cd /out
[[ -s "$f" ]]
sha256sum "$f" > "$f.sha256"
sha256sum -c "$f.sha256"
# Log only provenance; do not copy any app source or user files.
cat /etc/os-release > "build-$arch.txt"
printf '\nArchitecture: %s\n' "$(dpkg --print-architecture)" >> "build-$arch.txt"
printf '\nInstalled Debian package versions:\n' >> "build-$arch.txt"
dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\n' >> "build-$arch.txt"

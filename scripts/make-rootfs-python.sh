#!/bin/bash
# Build a rootfs with Python for the box: Alpine Linux (tiny) + python3.
# Run inside the Lima VM:  scripts/make-rootfs-python.sh
# Default path: /var/lib/agentbox/rootfs-python
# Remove:       sudo rm -rf /var/lib/agentbox/rootfs-python
set -euo pipefail

ROOT="${1:-/var/lib/agentbox/rootfs-python}"
ARCH="$(uname -m)"   # aarch64 in Lima on a Mac, x86_64 in CI
BASE="https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/$ARCH"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. find the newest Alpine "minirootfs" (a ~4 MB base system) and its checksum
curl -fsSL "$BASE/latest-releases.yaml" -o "$TMP/releases.yaml"
FILE="$(grep -E 'file: alpine-minirootfs-.*\.tar\.gz' "$TMP/releases.yaml" | head -1 | awk '{print $2}')"
SHA="$(awk -v f="$FILE" '$2==f{found=1} found && /sha256:/{print $2; exit}' "$TMP/releases.yaml")"
echo "base: $FILE"

# 2. download and check it is the real file
curl -fsSL "$BASE/$FILE" -o "$TMP/$FILE"
echo "$SHA  $TMP/$FILE" | sha256sum -c --quiet

# 3. unpack
sudo mkdir -p "$ROOT"
sudo tar -xzf "$TMP/$FILE" -C "$ROOT"

# 4. install python3 inside it (needs the host's DNS for this one step)
sudo cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
sudo chroot "$ROOT" /sbin/apk add --no-cache --quiet python3
sudo rm -f "$ROOT/etc/resolv.conf"   # the box has no network anyway

# 5. same extras as the busybox rootfs
echo 'agentbox' | sudo tee "$ROOT/etc/hostname" >/dev/null
for d in null zero urandom; do
  sudo touch "$ROOT/dev/$d"           # mount spots for /dev bind mounts
done
sudo mkdir -p "$ROOT/attacks"
sudo cp "$REPO"/attacks/*.sh "$ROOT/attacks/"

echo "rootfs ready: $ROOT ($(sudo du -sh "$ROOT" | cut -f1)), $(sudo chroot "$ROOT" python3 --version)"

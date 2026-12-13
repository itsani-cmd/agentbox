#!/bin/bash
# Build a tiny Linux folder (rootfs) for the box, using busybox.
# Run inside the Lima VM:  scripts/make-rootfs.sh
# Default path: /var/lib/agentbox/rootfs (on the VM's own disk, not the Mac share).
set -euo pipefail

ROOT="${1:-/var/lib/agentbox/rootfs}"
BUSYBOX="$(command -v busybox)"

# busybox must be static: the box has no libraries to load.
if ! file "$BUSYBOX" | grep -q static; then
  echo "need a static busybox: sudo apt install -y busybox-static" >&2
  exit 1
fi

sudo mkdir -p "$ROOT"/{bin,dev,etc,proc,root,tmp}
# rm first: a bad old run may have left a symlink here.
sudo rm -f "$ROOT/bin/busybox"
sudo cp "$BUSYBOX" "$ROOT/bin/busybox"

# One link per tool: ls, sh, ps, ping, ip, cat, ...
# Skip busybox itself, or the link would point to itself.
for app in $("$BUSYBOX" --list); do
  [ "$app" = busybox ] && continue
  sudo ln -sf busybox "$ROOT/bin/$app"
done

echo 'root:x:0:0:root:/root:/bin/sh' | sudo tee "$ROOT/etc/passwd" >/dev/null
echo 'root:x:0:'                     | sudo tee "$ROOT/etc/group"  >/dev/null
echo 'agentbox'                      | sudo tee "$ROOT/etc/hostname" >/dev/null
sudo chmod 1777 "$ROOT/tmp"

# Empty files as mount spots for /dev/null, /dev/zero, /dev/urandom.
# The box can't make device files (no mknod in a user namespace),
# so agentbox bind-mounts the host's ones onto these.
for d in null zero urandom; do
  sudo touch "$ROOT/dev/$d"
done

# Attack scripts, so the box can run them as /attacks/<name>.sh
REPO="$(cd "$(dirname "$0")/.." && pwd)"
sudo mkdir -p "$ROOT/attacks"
sudo cp "$REPO"/attacks/*.sh "$ROOT/attacks/"

echo "rootfs ready: $ROOT ($(sudo du -sh "$ROOT" | cut -f1), $(ls "$ROOT/bin" | wc -l) tools)"

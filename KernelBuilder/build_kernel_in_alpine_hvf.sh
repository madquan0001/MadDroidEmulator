#!/bin/zsh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CACHE_DIR="$HOME/Library/Caches/MadDroidKernelBuilder"
ALPINE_DIR="$CACHE_DIR/alpine"
SHARE_DIR="$CACHE_DIR/share"
OUT_DIR="$SHARE_DIR/out"
BUILD_DISK="$CACHE_DIR/build_disk.img"
MKE2FS="/opt/homebrew/opt/e2fsprogs/sbin/mke2fs"
QEMU="/opt/homebrew/bin/qemu-system-aarch64"

mkdir -p "$SHARE_DIR/drivers" "$OUT_DIR"
cp -f "$SCRIPT_DIR/apply_maddroid_patches.py" "$SHARE_DIR/"
cp -f "$SCRIPT_DIR/maddroid_gki61.fragment" "$SHARE_DIR/"
cp -f "$SCRIPT_DIR/stock_gki_6.1.config" "$SHARE_DIR/"
cp -f "$SCRIPT_DIR/drivers/"* "$SHARE_DIR/drivers/"
rm -f "$OUT_DIR/maddroid_gki61_arm64_Image.gz" "$OUT_DIR/build.exitcode"

# Sparse 16 GiB case-sensitive ext4 disk for Linux kernel source + build objects
if [ ! -f "$BUILD_DISK" ]; then
  echo "[KernelBuilder] Creating sparse 16 GiB ext4 build disk..."
  "$MKE2FS" -t ext4 -b 4096 -E lazy_itable_init=1,lazy_journal_init=1,nodiscard -F -q "$BUILD_DISK" 16G
fi

# Package Alpine apkovl / build runner script triggered automatically on boot
cat <<'EOS' > "$SHARE_DIR/run_kernel_build.sh"
#!/bin/sh
set -eux
export HOME=/root
mkdir -p /root

echo "=== [Alpine ARM64 HVF Builder] Booted: $(uname -a), CPUs=$(nproc) ==="
mkdir -p /build /mnt/src
mount /dev/vda /build || { mkfs.ext4 -F /dev/vda && mount /dev/vda /build; }
mount -t 9p -o trans=virtio,version=9p2000.L,msize=512000,ro hostsrc /mnt/src

# Bring up VirtIO networking via DHCP for apk packages
ip link set eth0 up || true
udhcpc -i eth0 -q -n || true
echo "nameserver 1.1.1.1" > /etc/resolv.conf
echo "nameserver 8.8.8.8" >> /etc/resolv.conf

# Install kernel build toolchain using persistent /build/apk-cache on ext4 disk
mkdir -p /build/apk-cache
if ! command -v gcc >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  cat <<'REPO' > /etc/apk/repositories
https://dl-cdn.alpinelinux.org/alpine/v3.21/main
https://dl-cdn.alpinelinux.org/alpine/v3.21/community
REPO
  apk update --cache-dir /build/apk-cache
  apk add --cache-dir /build/apk-cache \
    build-base gcc g++ make flex bison bc perl python3 \
    elfutils-dev openssl-dev linux-headers xz gzip cpio \
    findutils git bash diffutils patch coreutils ncurses-dev \
    rsync gmp-dev mpfr-dev mpc1-dev
fi

git config --global --add safe.directory '*'

# Copy git repos to case-sensitive ext4 /build and do clean git checkout -f (resolves APFS netfilter collisions!)
if [ ! -d /build/common/.git ]; then
  echo "=== Copying android14-6.1 common git repo to case-sensitive ext4 ==="
  mkdir -p /build/common /build/virtual-device
  cp -a /mnt/src/common/.git /build/common/.git
  chown -R root:root /build/common/.git
  cd /build/common
  git checkout -f HEAD
  cp -a /mnt/src/virtual-device/. /build/virtual-device/
else
  echo "=== Incrementally refreshing patched kernel files (preserving 79k untouched mtimes) ==="
  chown -R root:root /build/common/.git || true
  cd /build/common
  if [ ! -f Makefile ]; then
    git checkout -f HEAD
  else
    git checkout -- \
      drivers/Makefile \
      drivers/platform/Makefile \
      fs/proc/version.c \
      fs/proc/cmdline.c \
      arch/arm64/kernel/cpuinfo.c \
      arch/arm64/kernel/cacheinfo.c \
      arch/arm64/kernel/cpufeature.c \
      arch/arm64/kernel/proton-pack.c \
      drivers/base/core.c \
      drivers/base/cpu.c \
      drivers/base/cacheinfo.c \
      drivers/base/arch_topology.c \
      drivers/virtio/virtio_input.c \
      drivers/net/wireless/mac80211_hwsim.c \
      net/wireless/reg.c || true
    rm -rf include/uapi/goldfish
  fi
  rm -rf /build/virtual-device
  mkdir -p /build/virtual-device
  cp -a /mnt/src/virtual-device/. /build/virtual-device/
fi

echo "=== Applying MadDroid Stage 5 custom kernel patches ==="
python3 /host/apply_maddroid_patches.py /build/common /build/virtual-device /host/drivers

echo "=== Configuring Linux 6.1 ARM64 GKI kernel ==="
mkdir -p /build/out
cd /build/common
if [ ! -f /build/out/.config ] || [ /host/maddroid_gki61.fragment -nt /build/out/.config ]; then
  cp -f /host/stock_gki_6.1.config /build/out/.config
  # Merge fragment on top of stock Android 14 GKI 6.1 .config using scripts/kconfig/merge_config.sh
  bash scripts/kconfig/merge_config.sh -m -O /build/out /build/out/.config /host/maddroid_gki61.fragment
  make O=/build/out ARCH=arm64 olddefconfig
  scripts/config --file /build/out/.config --disable WERROR
  make O=/build/out ARCH=arm64 olddefconfig
fi

echo "=== Compiling custom Linux 6.1 ARM64 Image.gz with $(nproc) HVF cores ==="
make O=/build/out ARCH=arm64 -j"$(nproc)" Image.gz

cp -f /build/out/arch/arm64/boot/Image.gz /host/out/maddroid_gki61_arm64_Image.gz
cp -f /build/out/.config /host/out/maddroid_gki61_arm64.config
ls -lh /host/out/maddroid_gki61_arm64_Image.gz
echo "0" > /host/out/build.exitcode
sync
echo "=== KERNEL_BUILD_SUCCESS ==="
poweroff -f
EOS
chmod +x "$SHARE_DIR/run_kernel_build.sh"

# Build a tiny custom initramfs overlay that auto-runs /host/run_kernel_build.sh after Alpine boots
OVL_TMP="$(mktemp -d)"
trap 'rm -rf "$OVL_TMP"' EXIT
mkdir -p "$OVL_TMP/etc/local.d" "$OVL_TMP/etc/runlevels/default"
cat <<'LOCAL' > "$OVL_TMP/etc/local.d/maddroid_build.start"
#!/bin/sh
exec > /dev/ttyAMA0 2>&1
set -x
mkdir -p /host /.modloop /lib
if [ ! -d /lib/modules ]; then
  wget -q http://10.0.2.2:18923/modloop-virt -O /tmp/modloop-virt
  mount -t squashfs -o loop /tmp/modloop-virt /.modloop
  ln -sfn /.modloop/modules /lib/modules
fi
modprobe virtio_blk || true
modprobe ext4 || true
modprobe 9pnet_virtio || true
modprobe 9p || true
mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 hostshare /host
if [ -x /host/run_kernel_build.sh ]; then
  sh /host/run_kernel_build.sh || {
    RC=$?
    echo "$RC" > /host/out/build.exitcode
    echo "=== KERNEL_BUILD_FAILED RC=$RC ==="
    sync
    poweroff -f
  }
else
  echo "=== ERROR: /host/run_kernel_build.sh missing ==="
  poweroff -f
fi
LOCAL
chmod +x "$OVL_TMP/etc/local.d/maddroid_build.start"
ln -sf /etc/init.d/local "$OVL_TMP/etc/runlevels/default/local"

# Create Alpine apkovl tarball and serve it + modloop-virt locally via 10.0.2.2 (QEMU user-net host)
HTTP_DIR="$CACHE_DIR/http_serve"
mkdir -p "$HTTP_DIR"
tar -C "$OVL_TMP" -czf "$HTTP_DIR/builder.apkovl.tar.gz" etc
cp -f "$ALPINE_DIR/modloop-virt" "$HTTP_DIR/modloop-virt"

HTTP_PORT=18923
python3 -m http.server "$HTTP_PORT" --bind 127.0.0.1 --directory "$HTTP_DIR" >/dev/null 2>&1 &
HTTP_PID=$!
trap 'kill "$HTTP_PID" 2>/dev/null || true; rm -rf "$OVL_TMP"' EXIT
sleep 0.5

echo "[KernelBuilder] Launching 12-core Apple Silicon HVF Alpine Linux ARM64 builder VM..."
"$QEMU" \
  -machine virt,highmem=on,gic-version=3 \
  -accel hvf \
  -cpu host \
  -smp 12 \
  -m 8192 \
  -nographic \
  -no-reboot \
  -kernel "$ALPINE_DIR/vmlinuz-virt" \
  -initrd "$ALPINE_DIR/initramfs-virt" \
  -append "console=ttyAMA0 ip=dhcp alpine_repo=http://dl-cdn.alpinelinux.org/alpine/v3.21/main modloop=http://10.0.2.2:${HTTP_PORT}/modloop-virt apkovl=http://10.0.2.2:${HTTP_PORT}/builder.apkovl.tar.gz modules=loop,squashfs,ext4,virtio_blk,virtio_net,9p,9pnet_virtio" \
  -drive "if=virtio,file=$BUILD_DISK,format=raw" \
  -fsdev "local,id=fsdev0,path=$SHARE_DIR,security_model=none" \
  -device "virtio-9p-pci,fsdev=fsdev0,mount_tag=hostshare" \
  -fsdev "local,id=fsdev1,path=$CACHE_DIR/src,security_model=none,readonly=on" \
  -device "virtio-9p-pci,fsdev=fsdev1,mount_tag=hostsrc" \
  -netdev "user,id=net0" \
  -device "virtio-net-pci,netdev=net0" \
  | tee "$CACHE_DIR/kernel_build.log" || true

if [ -f "$OUT_DIR/maddroid_gki61_arm64_Image.gz" ] && [ "$(cat "$OUT_DIR/build.exitcode" 2>/dev/null || echo 1)" = "0" ]; then
  mkdir -p "$REPO_ROOT/GuestNative/build/arm64-v8a"
  cp -f "$OUT_DIR/maddroid_gki61_arm64_Image.gz" "$REPO_ROOT/GuestNative/build/arm64-v8a/maddroid_gki61_arm64_Image.gz"
  ls -lh "$REPO_ROOT/GuestNative/build/arm64-v8a/maddroid_gki61_arm64_Image.gz"
  echo "[KernelBuilder] SUCCESS: Custom Linux 6.1 ARM64 GKI kernel built!"
else
  echo "[KernelBuilder] FAILED — see $CACHE_DIR/kernel_build.log"
  exit 1
fi

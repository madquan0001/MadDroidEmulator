#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
KERNEL_SRC_DIR="${1:-}"
OUT_DIR="${2:-$SCRIPT_DIR/out/arm64}"

if [[ -z "$KERNEL_SRC_DIR" || ! -d "$KERNEL_SRC_DIR" ]]; then
  echo "Usage: $0 <path-to-android-gki-kernel-source> [output-dir]" >&2
  echo "Example: git clone --depth 1 -b android14-6.1 https://android.googlesource.com/kernel/common /tmp/gki-6.1" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "FATAL: docker CLI not found" >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "FATAL: Docker daemon is not running. Start Docker Desktop first." >&2
  exit 1
fi

IMAGE_TAG="maddroid-gki-builder:latest"
docker build -t "$IMAGE_TAG" -f "$SCRIPT_DIR/Dockerfile.gki-builder" "$SCRIPT_DIR"

mkdir -p "$OUT_DIR"

docker run --rm \
  -v "$KERNEL_SRC_DIR:/workspace/kernel" \
  -v "$SCRIPT_DIR/patches:/workspace/patches:ro" \
  -v "$OUT_DIR:/workspace/out" \
  "$IMAGE_TAG" \
  bash -euo pipefail -c '
    cd /workspace/kernel
    for p in /workspace/patches/*.patch; do
      echo "[GKI] Applying $(basename "$p")..."
      patch -p1 --forward --dry-run < "$p" && patch -p1 --forward < "$p"
    done
    make ARCH=arm64 LLVM=1 LLVM_IAS=1 gki_defconfig
    make ARCH=arm64 LLVM=1 LLVM_IAS=1 -j"$(nproc)" Image.gz
    cp arch/arm64/boot/Image.gz /workspace/out/Image.gz
    ls -lh /workspace/out/Image.gz
  '

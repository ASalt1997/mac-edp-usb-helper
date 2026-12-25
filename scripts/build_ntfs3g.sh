#!/bin/zsh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VENDOR="$ROOT/vendor"
mkdir -p "$VENDOR"
cd "$VENDOR"

if [ ! -f ntfs-3g.tgz ]; then
  curl -fsSL -o ntfs-3g.tgz https://tuxera.com/opensource/ntfs-3g_ntfsprogs-2022.10.3.tgz
fi
rm -rf ntfs-3g_ntfsprogs-2022.10.3
tar xzf ntfs-3g.tgz
cd ntfs-3g_ntfsprogs-2022.10.3
patch -p1 < "$ROOT/scripts/ntfs3g_write_log.patch"

./configure \
  --disable-shared --enable-static \
  --with-fuse=external --disable-ldconfig --disable-mtab --disable-library --enable-ntfsprogs \
  PKG_CONFIG=/usr/bin/true \
  FUSE_MODULE_CFLAGS="-I/usr/local/include/fuse -D_FILE_OFFSET_BITS=64" \
  FUSE_MODULE_LIBS="-L/usr/local/lib -lfuse -pthread" \
  CFLAGS="-O2 -arch arm64"

make -j"$(sysctl -n hw.ncpu)"
echo "Built ntfs-3g tools successfully."

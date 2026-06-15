#!/usr/bin/env bash
# 打包 constant-time 检测工具，供平台集成方使用
# 用法: bash scripts/package_release.sh
# 输出: dist/constant-time-toolkit-<date>.tar.gz

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="constant-time-toolkit"
STAMP="$(date +%Y%m%d)"
OUT_DIR="$ROOT/dist"
STAGE="$OUT_DIR/$NAME"

rm -rf "$STAGE"
mkdir -p "$STAGE"

copy() {
  mkdir -p "$STAGE/$(dirname "$1")"
  cp -r "$ROOT/$1" "$STAGE/$1"
}

fix_sh_crlf() {
  find "$STAGE" -type f \( -name '*.sh' -o -name 'Makefile' \) -print0 \
    | while IFS= read -r -d '' f; do
        sed -i 's/\r$//' "$f" 2>/dev/null || sed -i '' 's/\r$//' "$f"
      done
}

echo "Staging release to $STAGE ..."

copy include/dudect_runner.h
copy dudect/src/dudect.h
copy dudect/LICENSE
copy Makefile
copy requirements.txt
copy requirements-system.txt
copy USAGE.md
copy verify_project.sh

for f in test_aes_openssl.c test_hmac_openssl.c test_chacha20_openssl.c \
         test_aes_mbedtls.c test_hmac_mbedtls.c test_chacha20_mbedtls.c; do
  copy "$f"
done

copy scripts/run_constant_time_tests.py
copy scripts/run_all_tests.sh
copy scripts/package_release.sh

copy mbedtls/mbedtls-2.18.1/include
copy mbedtls/mbedtls-2.18.1/crypto

find "$STAGE/mbedtls" -name '*.o' -delete 2>/dev/null || true
find "$STAGE/mbedtls" -name 'libmbedcrypto.a' -delete 2>/dev/null || true

fix_sh_crlf

chmod +x "$STAGE/scripts/run_all_tests.sh" \
         "$STAGE/scripts/package_release.sh" \
         "$STAGE/verify_project.sh"

mkdir -p "$OUT_DIR"
ARCHIVE="$OUT_DIR/${NAME}-${STAMP}.tar.gz"
tar -czf "$ARCHIVE" -C "$OUT_DIR" "$NAME"

echo "Done: $ARCHIVE"
echo "Size: $(du -h "$ARCHIVE" | cut -f1)"

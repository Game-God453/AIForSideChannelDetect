#!/bin/bash

# 使用方法: ./project_preprocessor.sh <项目源码目录> <输出结果目录> <目标二进制名>

PROJECT_DIR=$(readlink -f "$1")
OUTPUT_DIR=$(readlink -f "$2")
TARGET_BIN="$3"

# 1. 环境与依赖检查
commands=("wllvm" "extract-bc" "clang")
for cmd in "${commands[@]}"; do
    if ! command -v "$cmd" &> /dev/null; then
        echo "[-] 错误: 未找到 $cmd，请先安装"
        exit 1
    fi
done

# 2. 配置环境变量
export LLVM_COMPILER=clang
export CC=wllvm
export CXX=wllvm++
export CFLAGS="-fcommon -fgnu89-inline -O2"
export CXXFLAGS="-fcommon -fgnu89-inline -O2"
export FORCE_UNSAFE_CONFIGURE=1

echo "[*] 正在进入项目目录: $PROJECT_DIR"
mkdir -p "$OUTPUT_DIR"
cd "$PROJECT_DIR" || exit

# 3. 清理与构建
MAKEFILE_OPT=""
if [ -f "./Makefile" ]; then
    MAKEFILE_OPT=""
elif [ -f "./makefile" ]; then
    MAKEFILE_OPT="-f ./makefile"
elif [ -f "./Makefile.txt" ]; then
    # 兼容仅提供 Makefile.txt 的测试样例目录，不改动原文件。
    MAKEFILE_OPT="-f ./Makefile.txt"
fi

if [ -n "$MAKEFILE_OPT" ]; then
    make $MAKEFILE_OPT clean &> /dev/null
fi

if [ -f "./configure" ]; then
    echo "[*] 正在运行 configure..."
    ./configure CFLAGS="$CFLAGS" CXXFLAGS="$CXXFLAGS" --disable-shared --enable-static
elif [ -f "./config" ] && grep -q "OpenSSL" ./config 2>/dev/null; then
    echo "[*] 正在运行 OpenSSL config..."
    ./config $CFLAGS no-shared no-hw no-asm
elif [ -f "./CMakeLists.txt" ]; then
    echo "[*] 正在配置 CMake..."
    cmake -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_CXX_FLAGS="$CXXFLAGS" -DCMAKE_C_COMPILER=wllvm -DCMAKE_CXX_COMPILER=wllvm++ .
fi

echo "[*] 开始编译..."
make $MAKEFILE_OPT CC="$CC" CXX="$CXX" LDCMD="$CC" -j$(nproc) || \
make $MAKEFILE_OPT CC="$CC" CXX="$CXX" LDCMD="$CC" build_apps || \
make $MAKEFILE_OPT CC="$CC" CXX="$CXX" LDCMD="$CC" -j1

# 4. 提取 Bitcode
if [ -n "$TARGET_BIN" ]; then
    FIND_BIN=$(find . -name "$TARGET_BIN" -type f -executable | head -n 1)
else
    FIND_BIN=$(find . -maxdepth 3 -type f -executable \( -name "*.so" -o -name "*.a" -o ! -name "*.*" \) | xargs du -b 2>/dev/null | sort -nr | head -n 1 | awk '{print $2}')
fi

if [ -n "$FIND_BIN" ] && [ -f "$FIND_BIN" ]; then
    echo "[+] 找到目标: $FIND_BIN，开始提取 bc..."
    extract-bc "$FIND_BIN"
    cp "${FIND_BIN}.bc" "$OUTPUT_DIR/" || cp "$(basename ${FIND_BIN}).bc" "$OUTPUT_DIR/" 2>/dev/null
else
    echo "[-] 警告：未找到可用的二进制文件。"
fi

# 5. 生成 Joern CPG
echo "[*] 开始生成 Joern CPG..."
if command -v joern-parse &> /dev/null; then
    joern-parse "$PROJECT_DIR" --language newc -o "$OUTPUT_DIR/cpg.bin"
elif [ -f "$HOME/bin/joern/joern-cli/joern-parse" ]; then
    "$HOME/bin/joern/joern-cli/joern-parse" "$PROJECT_DIR" --language newc -o "$OUTPUT_DIR/cpg.bin"
else
    echo "[-] 警告：未找到 joern-parse。"
fi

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
# 清理上一次分析残留，避免误选旧 .bc / cpg
rm -f "$OUTPUT_DIR"/*.bc "$OUTPUT_DIR"/cpg.bin "$OUTPUT_DIR"/ai_audit_report.txt 2>/dev/null || true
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
if make $MAKEFILE_OPT CC="$CC" CXX="$CXX" LDCMD="$CC" -j$(nproc); then
    :
elif make $MAKEFILE_OPT CC="$CC" CXX="$CXX" LDCMD="$CC" build_apps; then
    :
elif make $MAKEFILE_OPT CC="$CC" CXX="$CXX" LDCMD="$CC" -j1; then
    :
else
    echo "[-] 警告：make 编译失败，将尝试源码级 bitcode 回退方案。"
fi

# 4. 提取 Bitcode
if [ -n "$TARGET_BIN" ]; then
    FIND_BIN=$(find . -name "$TARGET_BIN" -type f -executable | head -n 1)
else
    FIND_BIN=$(find . -maxdepth 3 -type f -executable \( -name "*.so" -o -name "*.a" -o ! -name "*.*" \) | xargs -r du -b 2>/dev/null | sort -nr | head -n 1 | awk '{print $2}')
fi

if [ -n "$FIND_BIN" ] && [ -f "$FIND_BIN" ]; then
    echo "[+] 找到目标: $FIND_BIN，开始提取 bc..."
    if extract-bc "$FIND_BIN"; then
        if [ -f "${FIND_BIN}.bc" ]; then
            cp "${FIND_BIN}.bc" "$OUTPUT_DIR/"
        elif [ -f "$(basename "${FIND_BIN}").bc" ]; then
            cp "$(basename "${FIND_BIN}").bc" "$OUTPUT_DIR/"
        else
            echo "[-] 警告：extract-bc 执行后未找到产出的 .bc 文件。"
        fi
    else
        echo "[-] 警告：extract-bc 失败。"
    fi
else
    echo "[-] 警告：未找到可用的二进制文件。"
fi

# 4.1 回退：若依旧没有 .bc，则直接对源码进行 clang -emit-llvm 编译
if ! ls "$OUTPUT_DIR"/*.bc >/dev/null 2>&1; then
    echo "[*] 未检测到任何 .bc，尝试源码级回退编译..."
    FALLBACK_COUNT=0
    while IFS= read -r src; do
        rel="${src#./}"
        stem="${rel%.*}"
        safe_name="$(echo "$stem" | tr '/ ' '__')"
        out_bc="$OUTPUT_DIR/${safe_name}.bc"
        echo "[*] fallback clang -emit-llvm: $rel -> $(basename "$out_bc")"
        if clang -emit-llvm -c -g -O0 "$src" -o "$out_bc"; then
            FALLBACK_COUNT=$((FALLBACK_COUNT + 1))
        fi
    done < <(find . -maxdepth 4 -type f \( -name "*.c" -o -name "*.cc" -o -name "*.cpp" \))

    if [ "$FALLBACK_COUNT" -gt 0 ]; then
        echo "[+] 回退编译成功，生成 $FALLBACK_COUNT 个 .bc 文件。"
    else
        echo "[-] 回退编译失败：未能从源码生成任何 .bc 文件。"
    fi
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

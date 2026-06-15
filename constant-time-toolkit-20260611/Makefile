# Dudect Crypto Tests — 纯 Makefile，无需 CMake
#
#   make        编译 6 个测试
#   make run    依次运行全部 6 个（发现泄漏也不会中断）

GCC      ?= gcc
CFLAGS   = -O2 -Wall -Wextra -Wno-unused-result -fno-lto -std=c99
INCLUDES = -I. -Iinclude -Idudect/src
LDFLAGS  = -lm

MINGW_PREFIX ?= /mingw64

OPENSSL_INC = -I$(MINGW_PREFIX)/include
OPENSSL_LIB = -L$(MINGW_PREFIX)/lib -lssl -lcrypto

MBEDTLS_SRC      = mbedtls/mbedtls-2.18.1
MBEDTLS_CRYPTO_A = $(MBEDTLS_SRC)/crypto/library/libmbedcrypto.a
MBEDTLS_INC_BUNDLED = -I$(MBEDTLS_SRC)/include

HAS_SYSTEM_MBEDTLS := $(shell test -f $(MINGW_PREFIX)/include/mbedtls/aes.h && \
    ( test -f $(MINGW_PREFIX)/lib/libmbedcrypto.a || test -f $(MINGW_PREFIX)/lib/libmbedcrypto.dll.a ) && echo yes)

ifeq ($(HAS_SYSTEM_MBEDTLS),yes)
  MBEDTLS_INC  = -I$(MINGW_PREFIX)/include
  MBEDTLS_LINK = -L$(MINGW_PREFIX)/lib -lmbedcrypto
  MBEDTLS_DEPS =
else
  MBEDTLS_INC  = $(MBEDTLS_INC_BUNDLED)
  MBEDTLS_LINK = $(MBEDTLS_CRYPTO_A)
  MBEDTLS_DEPS = $(MBEDTLS_CRYPTO_A)
endif

ifeq ($(OS),Windows_NT)
  LDFLAGS += -lbcrypt
  MBEDTLS_MAKE_FLAGS = WINDOWS=1
endif

OPENSSL_TARGETS = test_aes_openssl test_hmac_openssl test_chacha20_openssl
MBEDTLS_TARGETS = test_aes_mbedtls test_hmac_mbedtls test_chacha20_mbedtls
ALL_TARGETS     = $(OPENSSL_TARGETS) $(MBEDTLS_TARGETS)

# 快速筛查：30 轮（约 3 万条测量，|t| 未到 10 会标为 INCONCLUSIVE，不是“无漏洞”）
DUDECT_MAX_ROUNDS ?= 30

.PHONY: all clean openssl mbedtls mbedtls-lib run run-full run-openssl run-mbedtls help

all: $(ALL_TARGETS)

$(MBEDTLS_CRYPTO_A):
	@echo "[mbedTLS] 编译 libmbedcrypto.a（无需 cmake）..."
	$(MAKE) -C $(MBEDTLS_SRC)/crypto/library libmbedcrypto.a $(MBEDTLS_MAKE_FLAGS)

mbedtls-lib: $(MBEDTLS_DEPS)
	@true

openssl: $(OPENSSL_TARGETS)
mbedtls: mbedtls-lib $(MBEDTLS_TARGETS)

test_aes_openssl: test_aes_openssl.c
	$(GCC) $(CFLAGS) $(INCLUDES) $(OPENSSL_INC) $< -o $@ $(OPENSSL_LIB) $(LDFLAGS)

test_hmac_openssl: test_hmac_openssl.c
	$(GCC) $(CFLAGS) $(INCLUDES) $(OPENSSL_INC) $< -o $@ $(OPENSSL_LIB) $(LDFLAGS)

test_chacha20_openssl: test_chacha20_openssl.c
	$(GCC) $(CFLAGS) $(INCLUDES) $(OPENSSL_INC) $< -o $@ $(OPENSSL_LIB) $(LDFLAGS)

test_aes_mbedtls: test_aes_mbedtls.c mbedtls-lib
	$(GCC) $(CFLAGS) $(INCLUDES) $(MBEDTLS_INC) $< -o $@ $(MBEDTLS_LINK) $(LDFLAGS)

test_hmac_mbedtls: test_hmac_mbedtls.c mbedtls-lib
	$(GCC) $(CFLAGS) $(INCLUDES) $(MBEDTLS_INC) $< -o $@ $(MBEDTLS_LINK) $(LDFLAGS)

test_chacha20_mbedtls: test_chacha20_mbedtls.c mbedtls-lib
	$(GCC) $(CFLAGS) $(INCLUDES) $(MBEDTLS_INC) $< -o $@ $(MBEDTLS_LINK) $(LDFLAGS)

# exit 1 = 检测到泄漏，属正常结果；run 不因泄漏而中断
run: $(ALL_TARGETS)
	@echo "运行全部 6 个 constant-time 测试 (DUDECT_MAX_ROUNDS=$(DUDECT_MAX_ROUNDS))..."
	@i=0; \
	for t in $(ALL_TARGETS); do \
	  i=$$((i+1)); \
	  echo ""; \
	  echo "======== [$$i/6] $$t ========"; \
	  DUDECT_MAX_ROUNDS=$(DUDECT_MAX_ROUNDS) DUDECT_JSON=1 ./$$t; \
	  rc=$$?; \
	  if [ $$rc -eq 1 ]; then echo ">>> $$t: 检测到时序泄漏 (NOT_CONSTANT_TIME)"; \
	  elif [ $$rc -eq 0 ]; then echo ">>> $$t: 完成 (见 INCONCLUSIVE 或 NO_LEAKAGE)"; \
	  else echo ">>> $$t: 异常 exit $$rc"; fi; \
	done; \
	echo ""; echo "全部 6 个测试已跑完。"; \
	echo "快速模式 DUDECT_MAX_ROUNDS=$(DUDECT_MAX_ROUNDS)。要跑到有结论: make run-full"

run-full: $(ALL_TARGETS)
	@echo "完整模式: 无轮数上限，直到 dudect |t|>10 或 Ctrl-C..."
	@$(MAKE) run DUDECT_MAX_ROUNDS=0

run-openssl: $(OPENSSL_TARGETS)
	@for t in $(OPENSSL_TARGETS); do \
	  echo "=== $$t ==="; DUDECT_MAX_ROUNDS=$(DUDECT_MAX_ROUNDS) DUDECT_JSON=1 ./$$t || true; \
	done

run-mbedtls: mbedtls-lib $(MBEDTLS_TARGETS)
	@for t in $(MBEDTLS_TARGETS); do \
	  echo "=== $$t ==="; DUDECT_MAX_ROUNDS=$(DUDECT_MAX_ROUNDS) DUDECT_JSON=1 ./$$t || true; \
	done

clean:
	rm -f $(ALL_TARGETS) *.o
	-$(MAKE) -C $(MBEDTLS_SRC)/crypto/library clean $(MBEDTLS_MAKE_FLAGS)

help:
	@echo "make           编译 6 个测试"
	@echo "make run       快速筛查 (默认 30 轮，结果可能为 INCONCLUSIVE)"
	@echo "make run-full  完整检测 (无轮数上限，与之前 Copilot 行为接近)"
	@echo "make run-openssl / make run-mbedtls"
	@echo "make clean"
	@echo ""
	@echo "单测示例 (OpenSSL AES，禁用 AES-NI 走软件实现，更易测到 T-table 泄漏):"
	@echo "  OPENSSL_ia32cap='~0x200000200000000' DUDECT_MAX_ROUNDS=0 ./test_aes_openssl"

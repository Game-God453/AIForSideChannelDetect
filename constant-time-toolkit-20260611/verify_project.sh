#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

check() { test -e "$1" && echo "OK  $1" || { echo "MISS $1"; exit 1; }; }

echo "Checking project files..."
check dudect/src/dudect.h
check include/dudect_runner.h
check test_aes_openssl.c
check test_aes_mbedtls.c
check test_hmac_openssl.c
check test_hmac_mbedtls.c
check test_chacha20_openssl.c
check test_chacha20_mbedtls.c
check Makefile
check USAGE.md
check scripts/run_constant_time_tests.py
echo "All required files present."

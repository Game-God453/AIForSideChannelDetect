# Constant-Time 检测工具包 — 集成使用说明

基于 [dudect](https://github.com/oreparaz/dudect) 对 **OpenSSL** / **mbedTLS** 共 6 个密码 API 做常数时间（constant-time）泄漏检测，供侧信道漏洞平台作为独立检测项接入。

---

## 1. 交付物说明

### 1.1 推荐打包方式

在项目根目录执行：

```bash
bash scripts/package_release.sh
```

生成：`dist/constant-time-toolkit-YYYYMMDD.tar.gz`（约 5~15 MB，不含 OpenSSL 源码）。

### 1.2 必须包含的目录/文件

```
constant-time-toolkit/
├── Makefile                          # 编译 6 个测试可执行文件
├── requirements.txt                  # Python 依赖（标准库即可）
├── requirements-system.txt           # 系统依赖说明
├── USAGE.md                          # 本文档
├── verify_project.sh                 # 完整性检查
├── include/
│   └── dudect_runner.h               # 统一测试入口 + JSON 输出
├── dudect/
│   ├── src/dudect.h                  # dudect 检测核心（已补 Windows 随机数）
│   └── LICENSE
├── scripts/
│   ├── run_constant_time_tests.py    # ★ 平台推荐调用的 Python 入口
│   ├── run_all_tests.sh              # Shell 封装（5 分钟限时 + JSON）
│   └── package_release.sh            # 打包脚本
├── test_aes_openssl.c                # 6 个测试源码
├── test_hmac_openssl.c
├── test_chacha20_openssl.c
├── test_aes_mbedtls.c
├── test_hmac_mbedtls.c
├── test_chacha20_mbedtls.c
└── mbedtls/
    └── mbedtls-2.18.1/
        ├── include/                  # mbedTLS 头文件
        └── crypto/                   # mbedTLS 源码（首次 make 时编译静态库）
```

### 1.3 不要打包的内容

| 路径 | 原因 |
|------|------|
| `openssl/` | 体积巨大；OpenSSL 使用**系统已安装**的开发库 |
| `dudect/.git`、`dudect/examples/` | 非运行必需 |
| `hello.c`、`test.c`、`simple.c` 等 | 开发调试残留 |
| `*.exe`、`*.o`、`build/` | 编译产物，接收方自行 `make` |
| `.venv/`、`EXPERIMENT_GUIDE.md` 等旧文档 | 非交付必需 |

---

## 2. 依赖安装

### 2.1 Python（requirements.txt）

```bash
# 无需 pip install，Python 3.8+ 即可
python3 --version
```

### 2.2 系统依赖（requirements-system.txt）

**Linux / WSL：**

```bash
sudo apt update
sudo apt install -y build-essential gcc make python3 libssl-dev
```

**Windows（MSYS2 MinGW64 终端）：**

```bash
pacman -S mingw-w64-x86_64-gcc mingw-w64-x86_64-make mingw-w64-x86_64-openssl python
```

**mbedTLS**：若系统未安装 `libmbedcrypto`，工具包会在首次 `make` 时自动编译内置 `mbedtls-2.18.1`。

**硬件**：需要 **x86_64** CPU（dudect 使用 RDTSC）。

---

## 3. 快速开始（集成方自测）

```bash
tar -xzf constant-time-toolkit-YYYYMMDD.tar.gz
cd constant-time-toolkit

bash verify_project.sh    # 检查文件完整
make                      # 编译 6 个可执行文件（首次可能编译 mbedTLS，需 1~3 分钟）

# 平台推荐：Python 入口，每测试 5 分钟超时，输出 JSON
python3 scripts/run_constant_time_tests.py \
  --bin-dir . \
  --max-rounds 0 \
  --timeout 300 \
  --json-out results/report.json
```

或使用 Shell 封装：

```bash
CT_TIMEOUT_SEC=300 bash scripts/run_all_tests.sh
```

---

## 4. 平台集成指南

### 4.1 推荐调用流程

```
1. 解压工具包到固定目录（如 /opt/constant-time-toolkit）
2. 首次或升级后执行: make
3. 平台任务触发时调用 Python 脚本
4. 解析 stdout / JSON 文件，写入平台「constant-time」检测项结果
```

### 4.2 平台调用命令（示例）

```bash
cd /opt/constant-time-toolkit

python3 scripts/run_constant_time_tests.py \
  --bin-dir . \
  --max-rounds 0 \
  --timeout 300 \
  --json-out /tmp/ct_report.json
```

**环境变量（可选）：**

| 变量 | 含义 | 建议值 |
|------|------|--------|
| `CT_TIMEOUT_SEC` | 单测试超时（`run_all_tests.sh`） | `300`（5 分钟） |
| `DUDECT_MAX_ROUNDS` | 单测试最大轮数，`0`=不限 | `0` |
| `DUDECT_JSON` | 每个测试输出 JSON 行 | `1`（脚本已设置） |

**进程退出码：**

| exit code | 含义 |
|-----------|------|
| `0` | 全部跑完，**未**检出泄漏 |
| `1` | 至少 1 项检出 `NOT_CONSTANT_TIME` |
| `2` | 缺少可执行文件（未 `make`） |

### 4.3 解析 JSON 报告

脚本输出结构示例：

```json
{
  "tool": "dudect",
  "summary": {
    "total": 6,
    "leakage_found": 3,
    "inconclusive": 3,
    "errors": 0
  },
  "findings": [
    {
      "test_id": "openssl_aes128_ecb",
      "library": "openssl",
      "category": "block",
      "algorithm": "AES-128-ECB",
      "target_api": "AES_set_encrypt_key + AES_ecb_encrypt",
      "secret_field": "key",
      "verdict": "NOT_CONSTANT_TIME",
      "rounds": 1130,
      "description": "openssl/block: secret-dependent timing variation detected"
    }
  ],
  "results": [ "... 每项完整结果 ..." ]
}
```

**平台字段映射建议：**

| JSON 字段 | 平台展示 |
|-----------|----------|
| `findings[]` | **漏洞/告警列表**（仅泄漏项） |
| `verdict == NOT_CONSTANT_TIME` | 检测项：**未通过** |
| `verdict == INCONCLUSIVE` | 检测项：**本轮通过/待复核**（超时或未达 \|t\| 阈值） |
| `rounds` | 危险等级参考：越小越危险 |
| `category` | block / hash / lightweight |
| `library` | openssl / mbedtls |

每个测试进程 stdout 中还会有一行机器可读摘要：

```text
DUDECT_JSON:{"test_id":"...","verdict":"NOT_CONSTANT_TIME","rounds":1130,...}
```

### 4.4 六个检测项清单

| test_id | 库 | 类别 | 被测 API |
|---------|-----|------|----------|
| `openssl_aes128_ecb` | OpenSSL | 分组 | `AES_set_encrypt_key` + `AES_ecb_encrypt` |
| `openssl_hmac_sha256` | OpenSSL | 哈希 | `HMAC(EVP_sha256(), ...)` |
| `openssl_chacha20` | OpenSSL | 轻量 | `EVP_chacha20()` |
| `mbedtls_aes128_ecb` | mbedTLS | 分组 | `mbedtls_aes_setkey_enc` + `mbedtls_aes_crypt_ecb` |
| `mbedtls_hmac_sha256` | mbedTLS | 哈希 | `mbedtls_md_hmac(SHA256, ...)` |
| `mbedtls_chacha20` | mbedTLS | 轻量 | `mbedtls_chacha20_crypt` |

---

## 5. 运行模式说明

| 模式 | 命令 | 适用场景 |
|------|------|----------|
| **平台生产** | `--max-rounds 0 --timeout 300` | 每测试最多 5 分钟，平衡效率与检出率 |
| 快速筛查 | `make run DUDECT_MAX_ROUNDS=30` | 开发调试，易 INCONCLUSIVE |
| 完整单测 | `DUDECT_MAX_ROUNDS=0 ./test_aes_openssl` | 单项深入，可能长时间运行 |

**Verdict 含义：**

- `NOT_CONSTANT_TIME`：\|t\| ≥ 10，存在与秘密相关的可测时序差异 → **记录为泄漏**
- `INCONCLUSIVE`：超时或轮数用尽仍未 \|t\| ≥ 10 → **本轮未检出，非安全证明**

---

## 6. 常见问题

**Q: `make` 报找不到 OpenSSL？**  
A: 安装 `libssl-dev`（Linux）或 MSYS2 的 `mingw-w64-x86_64-openssl`。

**Q: mbedTLS 编译很慢？**  
A: 仅首次需要；之后 `make` 只链接已有 `libmbedcrypto.a`。

**Q: WSL 与原生 Windows 结果不同？**  
A: 正常。平台生产环境建议与目标部署环境一致（物理机 / 原生 Linux）。

**Q: 如何只跑某一个测试？**  
A: `timeout 300 env DUDECT_MAX_ROUNDS=0 DUDECT_JSON=1 ./test_aes_openssl`

---

## 7. 许可证

- dudect：Public Domain / Unlicense（见 `dudect/LICENSE`）
- mbedTLS：Apache 2.0
- 本工具包测试桩代码：随项目分发

集成方需在平台中保留 dudect 与 mbedTLS 的许可证声明。

---

## 8. 联系与版本

- 工具版本：与压缩包日期一致（`constant-time-toolkit-YYYYMMDD`）
- 检测引擎：dudect（Welch t-test，阈值 \|t\|=10）
- 默认策略：6 项 × 5 分钟超时 × 不限轮数（轮内由 dudect 自行累积样本）

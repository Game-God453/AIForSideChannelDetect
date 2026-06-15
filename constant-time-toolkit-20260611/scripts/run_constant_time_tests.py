#!/usr/bin/env python3
"""
Constant-time 检测编排脚本（供侧信道平台调用）

用法:
  python scripts/run_constant_time_tests.py --build-dir build
  python scripts/run_constant_time_tests.py --bin-dir . --max-rounds 30
  python scripts/run_constant_time_tests.py --json-out results/ct_report.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional

JSON_LINE_RE = re.compile(r"^DUDECT_JSON:(\{.*\})\s*$")

TEST_MATRIX = [
    ("block", "openssl", "test_aes_openssl"),
    ("block", "mbedtls", "test_aes_mbedtls"),
    ("hash", "openssl", "test_hmac_openssl"),
    ("hash", "mbedtls", "test_hmac_mbedtls"),
    ("lightweight", "openssl", "test_chacha20_openssl"),
    ("lightweight", "mbedtls", "test_chacha20_mbedtls"),
]


@dataclass
class TestResult:
    test_id: str
    category: str
    library: str
    executable: str
    exit_code: int
    verdict: str
    state: str
    duration_sec: float
    leakage_detected: bool
    stdout_tail: str = ""
    stderr: str = ""
    metadata: dict = field(default_factory=dict)


def exe_name(base: str) -> str:
    return base + (".exe" if os.name == "nt" else "")


def find_executable(bin_dir: Path, name: str) -> Optional[Path]:
    candidates = [bin_dir / exe_name(name), bin_dir / name]
    for path in candidates:
        if path.is_file():
            return path
    return None


def parse_json_line(stdout: str) -> Optional[dict]:
    for line in stdout.splitlines():
        match = JSON_LINE_RE.match(line.strip())
        if match:
            return json.loads(match.group(1))
    return None


def infer_verdict(exit_code: int, stdout: str, meta: Optional[dict]) -> tuple[str, str, bool]:
    if meta:
        verdict = meta.get("verdict", "UNKNOWN")
        state = meta.get("state", "unknown")
        if verdict == "INCONCLUSIVE":
            return verdict, state, False
        return verdict, state, verdict == "NOT_CONSTANT_TIME"

    if "Definitely not constant time" in stdout or "Probably not constant time" in stdout:
        return "NOT_CONSTANT_TIME", "leakage_found", True
    if "LEAKAGE DETECTED" in stdout:
        return "NOT_CONSTANT_TIME", "leakage_found", True
    if exit_code == 1:
        return "NOT_CONSTANT_TIME", "leakage_found", True
    if "INCONCLUSIVE" in stdout or "Reached round limit" in stdout:
        return "INCONCLUSIVE", "budget_exhausted", False
    if exit_code == 0:
        return "INCONCLUSIVE", "no_leakage_evidence_yet", False
    return "UNKNOWN", "unknown", False


def run_one(
    exe: Path,
    category: str,
    library: str,
    timeout_sec: int,
    max_rounds: int,
) -> TestResult:
    env = os.environ.copy()
    env["DUDECT_JSON"] = "1"
    env["DUDECT_MAX_ROUNDS"] = str(max_rounds)

    start = time.time()
    try:
        proc = subprocess.run(
            [str(exe)],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            env=env,
            cwd=str(exe.parent),
        )
        duration = time.time() - start
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        meta = parse_json_line(stdout)
        verdict, state, leaked = infer_verdict(proc.returncode, stdout, meta)

        return TestResult(
            test_id=meta.get("test_id", exe.stem) if meta else exe.stem,
            category=category,
            library=library,
            executable=exe.name,
            exit_code=proc.returncode,
            verdict=verdict,
            state=state,
            duration_sec=round(duration, 2),
            leakage_detected=leaked,
            stdout_tail="\n".join(stdout.splitlines()[-8:]),
            stderr=stderr.strip(),
            metadata=meta or {},
        )
    except subprocess.TimeoutExpired as exc:
        duration = time.time() - start
        stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
        return TestResult(
            test_id=exe.stem,
            category=category,
            library=library,
            executable=exe.name,
            exit_code=124,
            verdict="INCONCLUSIVE",
            state="timeout",
            duration_sec=round(duration, 2),
            leakage_detected=False,
            stdout_tail=stdout[-2000:],
            stderr=stderr,
        )


def build_report(results: List[TestResult]) -> dict:
    findings = [
        {
            "test_id": r.test_id,
            "library": r.library,
            "category": r.category,
            "algorithm": r.metadata.get("algorithm", ""),
            "target_api": r.metadata.get("target_api", ""),
            "secret_field": r.metadata.get("secret_field", ""),
            "verdict": r.verdict,
            "rounds": r.metadata.get("rounds"),
            "description": (
                f"{r.library}/{r.category}: secret-dependent timing variation detected"
                if r.leakage_detected
                else (
                    f"{r.library}/{r.category}: no leakage within time budget (INCONCLUSIVE)"
                    if r.verdict == "INCONCLUSIVE"
                    else f"{r.library}/{r.category}: no leakage detected"
                )
            ),
        }
        for r in results
        if r.leakage_detected
    ]

    inconclusive = sum(1 for r in results if r.verdict == "INCONCLUSIVE")

    return {
        "tool": "dudect",
        "summary": {
            "total": len(results),
            "leakage_found": sum(1 for r in results if r.leakage_detected),
            "inconclusive": inconclusive,
            "errors": sum(1 for r in results if r.verdict == "UNKNOWN"),
        },
        "findings": findings,
        "results": [asdict(r) for r in results],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run dudect constant-time tests")
    parser.add_argument("--project-root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--build-dir", default="", help="(deprecated) ignored; use --bin-dir after make")
    parser.add_argument("--bin-dir", default="", help="Executable directory (default: project root)")
    parser.add_argument("--max-rounds", type=int, default=0, help="0 = no round limit per test")
    parser.add_argument("--timeout", type=int, default=300, help="Per-test timeout seconds (default 300)")
    parser.add_argument("--json-out", default="", help="Write full JSON report to file")
    parser.add_argument("--build", action="store_true", help="Run 'make' in project root before tests")
    args = parser.parse_args()

    root = Path(args.project_root).resolve()
    bin_dir = Path(args.bin_dir).resolve() if args.bin_dir else root

    if args.build:
        make_cmd = ["make"]
        if os.name == "nt":
            make_cmd = ["mingw32-make"] if shutil.which("mingw32-make") else ["make"]
        subprocess.check_call(make_cmd, cwd=str(root))

    results: List[TestResult] = []
    missing = []

    for category, library, test_name in TEST_MATRIX:
        exe = find_executable(bin_dir, test_name)
        if exe is None:
            missing.append(test_name)
            continue
        results.append(run_one(exe, category, library, args.timeout, args.max_rounds))

    if missing:
        print("Missing executables:", ", ".join(missing), file=sys.stderr)
        print(f"Hint: run `make` in {root}", file=sys.stderr)

    report = build_report(results)
    text = json.dumps(report, indent=2, ensure_ascii=False)
    print(text)

    if args.json_out:
        out = Path(args.json_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"Report written to {out}", file=sys.stderr)

    if missing:
        return 2
    if report["summary"]["leakage_found"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

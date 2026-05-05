import os
import re
import glob
import subprocess
import argparse
import sys
try:
    from .collector import run_detectors, get_available_detectors
    from .ai_engine import SideChannelAI
except ImportError:
    # Fallback for running this file directly in non-package mode.
    from collector import run_detectors, get_available_detectors
    from ai_engine import SideChannelAI


def extract_function_body(func_name, content):
    """从文件内容中提取指定函数的完整代码"""
    pattern = rf"(?:\w+\s+)*{func_name}\s*\([^)]*\)\s*\{{"
    match = re.search(pattern, content)
    
    if not match:
        pattern_loose = rf"{func_name}\s*\([^;]*?\{{"
        match = re.search(pattern_loose, content)
        if not match:
            return None

    start_idx = match.start()
    
    brace_count = 0
    in_string = False
    in_char = False
    in_comment = False
    in_line_comment = False
    
    for i in range(match.end() - 1, len(content)):
        c = content[i]
        
        if not in_string and not in_char and not in_comment and not in_line_comment:
            if c == '"': in_string = True
            elif c == "'": in_char = True
            elif c == '/' and i + 1 < len(content):
                if content[i+1] == '*': in_comment = True
                elif content[i+1] == '/': in_line_comment = True
            elif c == '{': brace_count += 1
            elif c == '}':
                brace_count -= 1
                if brace_count == 0:
                    return content[start_idx:i+1]
        else:
            if in_string and c == '"' and content[i-1] != '\\': in_string = False
            elif in_char and c == "'" and content[i-1] != '\\': in_char = False
            elif in_comment and c == '*' and i + 1 < len(content) and content[i+1] == '/': in_comment = False
            elif in_line_comment and c == '\n': in_line_comment = False

    return None

def find_func_source(func_name, src_dir):
    """在源码目录中快速寻找函数定义并提取函数体"""
    for root, _, files in os.walk(src_dir):
        for file in files:
            if file.endswith((".c", ".cpp", ".h")):
                path = os.path.join(root, file)
                with open(path, 'r', errors='ignore') as f:
                    content = f.read()
                    if func_name in content:
                        func_body = extract_function_body(func_name, content)
                        if func_body:
                            return func_body, path
    return "未找到源码", ""

def default_emit(stage, message, data=None):
    print(f"[{stage}] {message}")

def _env_flag(name, default="0"):
    return str(os.environ.get(name, default)).strip().lower() in {"1", "true", "yes", "on"}

def _env_int(name, default=0):
    raw = str(os.environ.get(name, str(default))).strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default

def _default_debug_candidate_file():
    # 默认写到仓库根目录的 tmp.txt
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tmp.txt"))

def emit_static_candidate_debug(candidates, emit_callback=default_emit):
    """
    调试输出：打印静态模板候选函数名（可通过环境变量开关控制）
    - SC_DEBUG_CANDIDATE_NAMES=1 开启
    - SC_DEBUG_CANDIDATE_LIMIT=数字 限制打印条数（<=0 代表不限制）
    - SC_DEBUG_CANDIDATE_FILE=路径 指定候选函数写入文件（默认 ../tmp.txt）
    """
    if not _env_flag("SC_DEBUG_CANDIDATE_NAMES", "0"):
        return

    limit = _env_int("SC_DEBUG_CANDIDATE_LIMIT", 0)
    seen = set()
    rows = []
    for cand in candidates or []:
        fn = str(cand.get("name", "Unknown")).strip() or "Unknown"
        det = str(cand.get("detector", cand.get("pattern", "unknown"))).strip() or "unknown"
        sig = (fn, det)
        if sig in seen:
            continue
        seen.add(sig)
        rows.append(sig)

    # 文件中始终写全量（不受控制台 limit 截断影响）
    debug_file = os.environ.get("SC_DEBUG_CANDIDATE_FILE", "").strip() or _default_debug_candidate_file()
    try:
        with open(debug_file, "w", encoding="utf-8") as f:
            f.write(f"静态候选函数明细（去重后 {len(rows)} 条）\n")
            for i, (fn, det) in enumerate(rows, 1):
                f.write(f"{i}. {fn} [{det}]\n")
        emit_callback("info", f"[*] [debug] 候选函数已写入: {debug_file}")
    except Exception as e:
        emit_callback("warning", f"[*] [debug] 候选函数写入失败: {debug_file} ({e})")

    emit_callback("info", f"[*] [debug] 静态候选函数明细（去重后 {len(rows)} 条）")
    output_rows = rows if limit <= 0 else rows[:limit]
    for i, (fn, det) in enumerate(output_rows, 1):
        emit_callback("info", f"    [debug] {i}. {fn} [{det}]")

    if limit > 0 and len(rows) > limit:
        emit_callback("info", f"[*] [debug] 已截断输出：展示前 {limit} 条，其余 {len(rows) - limit} 条省略")


def resolve_allowed_attack_types(selected_detectors):
    # 约定：检测模板名即漏洞类型名
    detectors_to_use = selected_detectors or get_available_detectors()
    allowed = []
    for det in detectors_to_use:
        det_name = str(det).strip()
        if det_name and det_name not in allowed:
            allowed.append(det_name)
    return allowed

def preprocess_project(project_dir, output_dir, target_bin, emit_callback=default_emit):
    """调用 shell 脚本对项目进行全量预处理（编译、提取bc、生成cpg）"""
    script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "scripts", "..", "scripts", "project_preprocessor.sh"))
    if not os.path.exists(script_path):
        emit_callback("error", f"[-] 找不到预处理脚本")
        sys.exit(1)
        
    emit_callback("phase_0", "\n[>>> 阶段 0: 项目自动化预处理 (编译 & 提取)]")
    # 赋予执行权限
    subprocess.run(["chmod", "+x", script_path])
    
    cmd = [script_path, project_dir, output_dir]
    if target_bin:
        cmd.append(target_bin)
        
    try:
        emit_callback("info", "正在对项目进行全量预处理和编译，这可能需要较长时间，请耐心稍候...")
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in process.stdout:
            print(line, end="")
            # 取消前端实时的大量编译刷屏
            # emit_callback("preprocess_log", line.strip())
        process.wait()
        if process.returncode != 0:
            raise subprocess.CalledProcessError(process.returncode, cmd)
    except subprocess.CalledProcessError as e:
        emit_callback("error", f"[-] 预处理失败，退出状态码: {e.returncode}")
        sys.exit(1)




import llvmlite.binding as llvm

def build_llvm_debug_map(bc_file):
    """从 bc 文件中解析 DWARF 调试信息，建立 函数名 -> {文件路径, 行号} 的映射"""
    try:
        with open(bc_file, 'rb') as f:
            mod = llvm.parse_bitcode(f.read())
        s = str(mod)
        
        dbg_to_info = {}
        difile_to_path = {}
        func_to_loc = {}
        
        for line in s.splitlines():
            if line.startswith('!'):
                if '!DIFile(' in line:
                    m = re.match(r'!(\d+)\s*=\s*(?:distinct\s*)?!DIFile\(\s*filename:\s*"([^"]+)",\s*directory:\s*"([^"]+)"', line)
                    if m: difile_to_path[m.group(1)] = m.group(3) + '/' + m.group(2)
                elif '!DISubprogram(' in line:
                    node_m = re.match(r'!(\d+)\s*=', line)
                    name_m = re.search(r'name:\s*"([^"]+)"', line)
                    file_m = re.search(r'file:\s*!(\d+)', line)
                    line_m = re.search(r'line:\s*(\d+)', line)
                    if node_m and name_m and file_m and line_m:
                        dbg_to_info[node_m.group(1)] = (name_m.group(1), file_m.group(1), int(line_m.group(1)))
            elif line.startswith('define '):
                m = re.search(r'@([a-zA-Z0-9_.]+)\(', line)
                if m:
                    func_name = m.group(1)
                    m_dbg = re.search(r'!dbg\s+!(\d+)', line)
                    if m_dbg:
                        dbg_id = m_dbg.group(1)
                        if dbg_id in dbg_to_info:
                            fn_name, difile_id, line_no = dbg_to_info[dbg_id]
                            if difile_id in difile_to_path:
                                func_to_loc[func_name] = {
                                    "file": difile_to_path[difile_id],
                                    "line": line_no
                                }
        return func_to_loc
    except Exception as e:
        print(f"[-] 构建调试信息映射失败: {e}")
        return {}

def enrich_candidates_with_source_args(candidates, bc_file, src_dir, emit_callback=default_emit):
    emit_callback("info", "[*] 正在从 LLVM.bc 提取 DebugInfo 行号映射以进行编译级锚点校验...")
    func_to_loc = build_llvm_debug_map(bc_file)
    if func_to_loc:
        emit_callback("info", f"[*] 成功构建 LLVM 级函数 行号定位映射 (解析了 {len(func_to_loc)} 个符号)")
    
    # 预加载源码 (保留行结构，便于从指定行拼接)
    source_files = {}
    for root, _, files in os.walk(src_dir):
        for file in files:
            if file.endswith((".c", ".cpp", ".h")):
                path = os.path.join(root, file)
                try:
                    with open(path, 'r', errors='ignore') as f:
                        source_files[path] = f.readlines()
                except: pass

    for cand in candidates:
        func_name = cand["name"]
        needs_filling = any(arg["name"].startswith("arg_") or not arg["name"] for arg in cand.get("args", []))
        if not needs_filling: continue
            
        real_c_name = func_name.split('.')[0]
        target_info = func_to_loc.get(func_name)
        
        found_args = []
        if target_info:
            target_file = target_info["file"]
            target_line = target_info["line"]
            target_base = os.path.basename(target_file).split('.')[0]
            
            matched_lines = None
            for path, lines in source_files.items():
                if os.path.basename(path).split('.')[0] == target_base:
                    matched_lines = lines
                    break
                    
            if matched_lines and 0 < target_line <= len(matched_lines):
                # 从 target_line - 1 开始贪婪向下拼接最多50行，直到遇到左花括号或者分号
                snippet = ""
                for i in range(target_line - 1, min(target_line + 50, len(matched_lines))):
                    snippet += matched_lines[i]
                    if '{' in matched_lines[i] or ';' in matched_lines[i]:
                        break
                
                # 对提取出的锚点代码块进行局部正则匹配提取参数
                pattern = rf"(?:\w+\s+)*(?:\*)*\s*{real_c_name}\s*\(([^)]*)\)"
                match = re.search(pattern, snippet)
                if match:
                    args_str = match.group(1).strip()
                    if args_str and args_str != "void":
                        for arg in args_str.split(','):
                            arg = re.sub(r'/\*.*?\*/', '', arg).split('=')[0].strip()
                            parts = re.findall(r'[a-zA-Z_]\w*', arg)
                            if parts: found_args.append(parts[-1])
        
        # 降级兼容：如果在调试信息中未找到行号或没提取出(如内联库函数)，采用全局降级正则
        if not found_args:
            # 严格控制正则寻找函数定义的头部，排斥掉函数调用
            #  要求边界，必须有数据类型如 void, int, MPI 
            pattern = rf"\b(?:[a-zA-Z_]\w*\s+)+(?:\*\s*)*{real_c_name}\s*\(([^)]*)\)\s*\{{"
            for path, lines in source_files.items():
                content = "".join(lines)
                if real_c_name in content:
                    match = re.search(pattern, content)
                    if match:
                        args_str = match.group(1).strip()
                        if args_str and args_str != "void":
                            for arg in args_str.split(','):
                                arg = re.sub(r'/\*.*?\*/', '', arg).split('=')[0].strip()
                                parts = re.findall(r'[a-zA-Z_]\w*', arg)
                                if parts: found_args.append(parts[-1])
                        break
                        
        # 匹配出来的个数与LLVM一致则安全替换
        if found_args and len(found_args) == len(cand["args"]):
            for i in range(len(found_args)):
                cand["args"][i]["name"] = found_args[i]

    return candidates

def _normalize_flush_reload_mode(flush_reload_mode):
    mode = str(flush_reload_mode or "").strip().lower()
    if mode in ("relaxed", "strict_enhanced", "strict"):
        return mode
    return ""

def _build_detector_options(detectors, flush_reload_mode, emit_callback=default_emit):
    mode = _normalize_flush_reload_mode(flush_reload_mode)
    if not mode:
        return {}

    active = set(detectors or get_available_detectors())
    if "flush_reload_branch" not in active:
        return {}

    emit_callback("info", f"[*] flush_reload_branch 模式: {mode}")
    return {
        "flush_reload_branch": {
            "mode": mode
        }
    }

def run_analysis(project_dir, output_dir="./analysis_out", target_bin="", api_key=None, detectors=None, force_recompile=False, enable_phase3_screening=True, phase3_focus_leak_types=None, flush_reload_mode="", emit_callback=default_emit):
    if not api_key:
        api_key = os.environ.get("DEEPSEEK_API_KEY", "sk-29887bdee44541e9a8ec03f2f2df5106")
        
    if not os.path.exists(project_dir):
        emit_callback("error", f"[-] 项目目录不存在")
        sys.exit(1)

    # 1. 自动化编译与提取
    expected_cpg = os.path.join(output_dir, "cpg.bin")
    existing_bcs = glob.glob(os.path.join(output_dir, "*.bc"))
    
    if not force_recompile and os.path.exists(expected_cpg) and existing_bcs:
        emit_callback("phase_0", "\n[>>> 阶段 0: 跳过编译 (检测到已存在 cpg.bin 与 .bc 文件)]")
    else:
        preprocess_project(project_dir, output_dir, target_bin, emit_callback)
    
    # 定位产物
    cpg_file = os.path.join(output_dir, "cpg.bin")
    bc_files = glob.glob(os.path.join(output_dir, "*.bc"))
    
    if not bc_files:
        emit_callback("error", "[-] 预处理后未找到任何 .bc 文件，流程终止。")
        sys.exit(1)
    
    bc_file = None
    # 若用户指定了 target_bin，优先匹配对应的 .bc（最符合直觉）
    if target_bin:
        target_bc_name = f"{os.path.basename(target_bin)}.bc"
        for cand in bc_files:
            if os.path.basename(cand) == target_bc_name:
                bc_file = cand
                break

    # 回退策略：取最近修改的 .bc，避免误选到历史遗留产物
    if bc_file is None:
        bc_file = max(bc_files, key=os.path.getmtime)

    if len(bc_files) > 1:
        emit_callback("warning", f"[*] 检测到多个 .bc 文件({len(bc_files)}个)，已选择: {os.path.basename(bc_file)}")

    emit_callback("phase_1", "\n[>>> 阶段 1: 启动组件]")
    # 隐藏前端的具体绝对路径以保证简洁
    emit_callback("info", f"[*] 解析到 Bitcode 文件: {os.path.basename(bc_file)}")

    agent = None
    if os.path.exists(cpg_file):
        try:
            from .joern_lookup_tool import JoernAgent
        except ImportError:
            from joern_lookup_tool import JoernAgent
        emit_callback("info", f"[*] 发现 CPG 文件: {os.path.basename(cpg_file)}，正在启动 Joern 后台 Agent...")
        try:
            # 引入了 src_dir 作为第二个参数
            agent = JoernAgent(cpg_file, project_dir, emit_callback=emit_callback)
        except Exception as e:
            emit_callback("error", f"[-] 启动 Joern 失败: {e}")
            agent = None
    else:
        emit_callback("warning", "[-] 警告：未找到 CPG 文件，Joern 增强检索将被禁用。")

    # 初始化 AI
    ai = SideChannelAI(api_key=api_key, joern_agent=agent, emit_callback=emit_callback)

    # 2. 静态检测粗筛
    emit_callback("phase_2", "\n[>>> 阶段 2: 静态初步分析]")
    detector_options = _build_detector_options(detectors, flush_reload_mode, emit_callback=emit_callback)
    candidates = run_detectors(
        bc_file,
        active_patterns=detectors,
        emit_callback=emit_callback,
        detector_options=detector_options
    )
    allowed_attack_types = resolve_allowed_attack_types(detectors)
    emit_callback("info", "[*] 正在通过源码快速恢复函数参数原名...")
    candidates = enrich_candidates_with_source_args(candidates, bc_file, project_dir, emit_callback)
    if allowed_attack_types:
        emit_callback("info", f"[*] 本次审计攻击类型白名单: {', '.join(allowed_attack_types)}")
    emit_callback("info", f"[+] 发现 {len(candidates)} 个具有侧信道漏洞特征的候选函数。")
    emit_static_candidate_debug(candidates, emit_callback=emit_callback)
    if not candidates:
        emit_callback("info", "[+] 目标项目中未发现明显失衡漏洞特征程序，安全。")
        return
    emit_callback("candidates", "初步候选函数", data=candidates)

    # 读取项目 README 用于上下文
    readme = ""
    for root, _, files in os.walk(project_dir):
        for file in files:
            if file.lower().startswith("readme"):
                try:
                    with open(os.path.join(root, file), 'r', errors='ignore') as f:
                        readme += f.read()[:2000] # 我们只取前面一部分避免太长
                        break
                except:
                    pass
        if readme:
            break

    # 3. AI 初筛（可选）
    if enable_phase3_screening:
        emit_callback("phase_3", "\n[>>> 阶段 3: AI 语义提取与初筛]")
        focus_leak_types = [str(x).strip() for x in (phase3_focus_leak_types or []) if str(x).strip()]
        if focus_leak_types:
            emit_callback("info", f"[*] 阶段3已加载用户补充关注泄密类型: {', '.join(focus_leak_types)}")
        shortlist = ai.phase1_screening(readme, candidates, focus_leak_types=focus_leak_types)
        emit_callback("info", f"[+] AI 根据业务上下文锁定 {len(shortlist)} 个高危密码学/敏感业务函数")
        emit_callback("shortlist", "高危业务函数", data=shortlist)

        if not shortlist:
            emit_callback("info", "[+] 经过 AI 筛选，所有候选函数均不涉及核心敏感资产。")
            return
    else:
        emit_callback("phase_3", "\n[>>> 阶段 3: 已跳过 AI 语义初筛（按配置禁用）]")
        shortlist = []
        seen_names = set()
        for cand in candidates:
            fn = cand.get("name")
            if fn and fn not in seen_names:
                seen_names.add(fn)
                shortlist.append(fn)
        emit_callback("info", f"[*] 已禁用阶段 3，直接进入深度审计（函数数: {len(shortlist)}）")
        emit_callback("shortlist", "高危业务函数", data=shortlist)

    # 4. AI 深度审计
    emit_callback("phase_4", "\n[>>> 阶段 4: 带有 Joern AST 工具链的深度推理审计]")
    func_hints = {}
    for cand in candidates:
        fn = cand.get("name")
        if not fn:
            continue
        if fn not in func_hints:
            func_hints[fn] = {"attack_types": [], "patterns": []}
        attack_type = str(cand.get("detector", "")).strip()
        if attack_type and attack_type not in func_hints[fn]["attack_types"]:
            func_hints[fn]["attack_types"].append(attack_type)
        pat = cand.get("pattern")
        if pat and pat not in func_hints[fn]["patterns"]:
            func_hints[fn]["patterns"].append(pat)

    report_path = os.path.join(output_dir, "ai_audit_report.txt")
    batch_size = 5
    with open(report_path, "w", encoding="utf-8") as f_out:
        for i in range(0, len(shortlist), batch_size):
            batch_funcs = shortlist[i:i+batch_size]
            emit_callback("info", f"\n[!] 正在批量发送并审计 ({i+1}~{min(i+batch_size, len(shortlist))}/{len(shortlist)}): {batch_funcs}")
            
            functions_data = []
            for func_name in batch_funcs:
                source, file_path = find_func_source(func_name, project_dir)
                functions_data.append({
                    "func_name": func_name,
                    "file_path": file_path,
                    "source_code": source[:8000] if source != "未找到源码" else source,
                    "detector_hints": func_hints.get(func_name, {})
                })
                
            reports = ai.phase2_batch_deep_audit(
                functions_data,
                project_dir,
                allowed_attack_types=allowed_attack_types
            )
            emit_callback("audit_reports", "审计结果", data=reports)
            
            for report in reports:
                func_name = report.get("func_name", "Unknown")
                attack_type = report.get("attack_type", "N/A")
                reason = report.get("reason", "N/A")
                leaked_info = report.get("leaked_info", "N/A")
                
                output = (
                    f"--- {func_name} 审计报告 ---\n"
                    f"可能受到的侧信道攻击类型: {attack_type}\n"
                    f"泄露的信息: {leaked_info}\n"
                    f"理由: {reason}\n"
                )
                emit_callback("report_entry", output)
                f_out.write(output + "\n")
    
    emit_callback("phase_complete", "\n[+] 🎉 所有审计完成！审计报告已生成。")
    
    if os.path.exists(report_path):
        with open(report_path, "r", encoding="utf-8") as f_rep:
            emit_callback("final_report", "最终审计报告", data={"content": f_rep.read()})
    
    if hasattr(ai, 'joern_agent') and ai.joern_agent:
        ai.joern_agent.close()

def main():
    parser = argparse.ArgumentParser(description="Side-Channel Vulnerability AI Audit Workflow")
    parser.add_argument("-p", "--project-dir", required=True, help="项目源码绝对路径")
    parser.add_argument("-o", "--output-dir", required=False, default="./analysis_out", help="中间文件（bc, cpg, 报告）输出目录")
    parser.add_argument("-b", "--target-bin", required=False, default="", help="目标二进制文件名 (如果不指定则自动寻找最大可执行文件)")
    parser.add_argument("-k", "--api-key", required=False, help="DeepSeek API Key (可覆盖内置Key或环境变量)")
    parser.add_argument("-d", "--detectors", nargs="+", default=None, help="指定要运行的检测器模块名列表 (如 spectre_v1 spectre_v2 spectre_v4 spectre_v5 flush_reload_branch prime_probe_array)，默认全部")
    parser.add_argument("-f", "--force-recompile", action="store_true", help="强制重新编译项目")
    parser.add_argument("--disable-phase3", action="store_true", help="禁用阶段3（AI语义初筛），直接对静态候选集合执行深度审计")
    parser.add_argument("--phase3-focus-leaks", default="", help="阶段3用户补充关注的泄密类型，使用英文逗号分隔（如 密钥泄漏,算法泄漏）")
    parser.add_argument("--flush-reload-mode", default="", choices=["", "strict", "relaxed", "strict_enhanced"], help="flush_reload_branch 模式：strict(默认严格)/relaxed/strict_enhanced")
    args = parser.parse_args()
    
    phase3_focus_leak_types = [x.strip() for x in str(args.phase3_focus_leaks).split(",") if x.strip()]

    run_analysis(
        project_dir=os.path.abspath(args.project_dir),
        output_dir=os.path.abspath(args.output_dir),
        target_bin=args.target_bin,
        api_key=args.api_key,
        detectors=args.detectors,
        force_recompile=args.force_recompile,
        enable_phase3_screening=not args.disable_phase3,
        phase3_focus_leak_types=phase3_focus_leak_types,
        flush_reload_mode=args.flush_reload_mode
    )

if __name__ == "__main__":
    main()

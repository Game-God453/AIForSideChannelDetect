import os
import re
import glob
import subprocess
import argparse
import sys
from collector import get_function_candidates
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

def preprocess_project(project_dir, output_dir, target_bin):
    """调用 shell 脚本对项目进行全量预处理（编译、提取bc、生成cpg）"""
    script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "project_preprocessor.sh"))
    if not os.path.exists(script_path):
        print(f"[-] 找不到预处理脚本: {script_path}")
        sys.exit(1)
        
    print(f"\n[>>> 阶段 0: 项目自动化预处理 (编译 & 提取)]")
    # 赋予执行权限
    subprocess.run(["chmod", "+x", script_path])
    
    cmd = [script_path, project_dir, output_dir]
    if target_bin:
        cmd.append(target_bin)
        
    try:
        # 直接让其在终端显示输出
        subprocess.check_call(cmd)
    except subprocess.CalledProcessError as e:
        print(f"[-] 预处理失败，退出状态码: {e.returncode}")
        sys.exit(1)

def main():
    parser = argparse.ArgumentParser(description="Side-Channel Vulnerability AI Audit Workflow")
    parser.add_argument("-p", "--project-dir", required=True, help="项目源码绝对路径")
    parser.add_argument("-o", "--output-dir", required=False, default="./analysis_out", help="中间文件（bc, cpg, 报告）输出目录")
    parser.add_argument("-b", "--target-bin", required=False, default="", help="目标二进制文件名 (如果不指定则自动寻找最大可执行文件)")
    parser.add_argument("-k", "--api-key", required=False, help="DeepSeek API Key (可覆盖内置Key或环境变量)")
    args = parser.parse_args()

    # == 配置解析 ==
    project_dir = os.path.abspath(args.project_dir)
    output_dir = os.path.abspath(args.output_dir)
    target_bin = args.target_bin
    
    # 默认 Key 与环境变量覆盖，或通过命令行参数覆盖
    api_key = args.api_key or os.environ.get("DEEPSEEK_API_KEY", "sk-29887bdee44541e9a8ec03f2f2df5106")
    
    if not os.path.exists(project_dir):
        print(f"[-] 项目目录不存在: {project_dir}")
        sys.exit(1)

    # 1. 自动化编译与提取
    preprocess_project(project_dir, output_dir, target_bin)
    
    # 定位产物
    cpg_file = os.path.join(output_dir, "cpg.bin")
    bc_files = glob.glob(os.path.join(output_dir, "*.bc"))
    
    if not bc_files:
        print(f"[-] 预处理后未在 {output_dir} 找到任何 .bc 文件，流程终止。")
        sys.exit(1)
    bc_file = bc_files[0]  # 如果有多个，取第一个
    print(f"\n[>>> 阶段 1: 启动组件]")
    print(f"[*] 解析到 Bitcode 文件: {bc_file}")

    agent = None
    if os.path.exists(cpg_file):
        from joern_lookup_tool import JoernAgent
        print(f"[*] 发现 CPG 文件: {cpg_file}，正在启动 Joern 后台 Agent...")
        try:
            # 引入了 src_dir 作为第二个参数
            agent = JoernAgent(cpg_file, project_dir)
        except Exception as e:
            print(f"[-] 启动 Joern 失败: {e}")
            agent = None
    else:
        print(f"[-] 警告：未找到 CPG 文件({cpg_file})，Joern 增强检索将被禁用。")

    # 初始化 AI
    ai = SideChannelAI(api_key=api_key, joern_agent=agent)

    # 2. 静态检测粗筛
    print(f"\n[>>> 阶段 2: 静态初步分析]")
    candidates = get_function_candidates(bc_file)
    print(f"[+] 发现 {len(candidates)} 个潜在执行时间失衡函数。")
    if not candidates:
        print("[+] 目标项目中未发现明显失衡漏洞特征程序，安全。")
        sys.exit(0)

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

    # 3. AI 初筛
    print(f"\n[>>> 阶段 3: AI 语义提取与初筛]")
    shortlist = ai.phase1_screening(readme, candidates)
    print(f"[+] AI 根据业务上下文锁定 {len(shortlist)} 个高危密码学/敏感业务函数: {shortlist}")

    if not shortlist:
        print("[+] 经过 AI 筛选，所有候选函数均不涉及核心敏感资产。")
        sys.exit(0)

    # 4. AI 深度审计
    print(f"\n[>>> 阶段 4: 带有 Joern AST 工具链的深度推理审计]")
    report_path = os.path.join(output_dir, "ai_audit_report.txt")
    batch_size = 5
    with open(report_path, "w", encoding="utf-8") as f_out:
        for i in range(0, len(shortlist), batch_size):
            batch_funcs = shortlist[i:i+batch_size]
            print(f"\n[!] 正在批量发送并审计 ({i+1}~{min(i+batch_size, len(shortlist))}/{len(shortlist)}): {batch_funcs}")
            
            functions_data = []
            for func_name in batch_funcs:
                source, file_path = find_func_source(func_name, project_dir)
                functions_data.append({
                    "func_name": func_name,
                    "file_path": file_path,
                    "source_code": source[:8000] if source != "未找到源码" else source
                })
                
            reports = ai.phase2_batch_deep_audit(functions_data, project_dir)
            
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
                print(output)
                f_out.write(output + "\n")
    
    print(f"\n[+] 🎉 所有审计完成！审计报告已输出至: {report_path}")
    
    if hasattr(ai, 'joern_agent') and ai.joern_agent:
        ai.joern_agent.close()

if __name__ == "__main__":
    main()

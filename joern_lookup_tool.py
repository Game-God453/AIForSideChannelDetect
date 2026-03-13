import subprocess
import os
import pexpect
import re
import time
import json

class JoernAgent:
    def __init__(self, cpg_path, src_dir, max_startup_time=60, emit_callback=None):
        self.cpg_path = cpg_path
        self.src_dir = src_dir
        self.emit_callback = emit_callback
        
        def log(msg):
            if self.emit_callback:
                self.emit_callback("info", msg)
            else:
                print(msg, flush=True)

        # 查找可用的 joern 命令
        joern_bin = "joern"
        if not subprocess.run(["which", joern_bin], capture_output=True).returncode == 0:
            joern_bin = os.path.expanduser("~/bin/joern/joern-cli/joern")
            if not os.path.exists(joern_bin):
                raise FileNotFoundError("joern executable not found")

        log(f"[*] 正在启动 Joern 交互并加载 CPG: {self.cpg_path} ...")
        # 启动 Joern 控制台
        # -nocolors 去除 ANSI 控制符，便于正则匹配
        # 设置较大的 dimensions 避免 pexpect 截断过长行的 echo
        self.child = pexpect.spawn(f"{joern_bin} --nocolors", encoding='utf-8', timeout=max_startup_time, dimensions=(200, 500))
        
        # 等待提示符（scala 提示符或 joern 提示符）
        self.child.expect([r'joern>', r'scala>'])
        
        # 加载 CPG 文件，等待完成
        # 注意: 指定 projectName 并使用新的名字可以避免 workspace 的 cached projects 干扰
        import time
        proj_name = f"myproj_{int(time.time())}"
        self.child.sendline(f'importCpg("{self.cpg_path}", projectName="{proj_name}")')
        self.child.expect([r'joern>', r'scala>'], timeout=120)
        log("[*] Joern 后台实例已就绪并且 CPG 加载完成!")

    def _send_command(self, cmd: str, timeout=30, target_name="") -> str:
        """
        发送 Scala 指令到 Joern 控制台并获取其输出结果。
        """
        # 发送命令
        self.child.sendline(cmd)
        
        # 等待提示符归位
        try:
            self.child.expect([r'joern>', r'scala>'], timeout=timeout)
        except pexpect.TIMEOUT:
            if self.emit_callback:
                self.emit_callback("error", "[-] Joern command timed out!")
            else:
                print("[-] Joern command timed out!")
            return ""
            
        output = self.child.before
        
        # 清除首行回显
        lines = output.split('\n')
        
        # 组装文本
        clean_output = "\n".join(lines).strip()
        
        # 为了应对 ANSI 转义字符残留，进一步清洗（即便使用了--nocolors也可能有部分残留）
        clean_output = re.sub(r'\x1b\[.*?m|\x1b\[.*?l|\x1b=\x1b|\x1b[>=]|\x1b\[\?.*?[hl]', '', clean_output)
        
        # 特别处理映射结构提取，不对 ||| 的结果执行截断匹配
        if "|||" in clean_output:
            return clean_output
        
        if "List(" in clean_output:
            # 匹配 List( """...""" ) 或者 List("...") 的内容
            # 注意: 如果中间换行或者有空白，由于使用了 re.DOTALL 能够匹配到多行
            matches = re.findall(r'"""(.*?)"""|"(.*?)"', clean_output, re.DOTALL)
            blocks = []
            for m in matches:
                # m 是一个元组，对应两组匹配
                content = m[0] if m[0] else m[1]
                if content and "cpg." not in content and ".*" not in content and target_name not in content:
                    # 避免在提取源码的时候把我们查询的语句本身也当作提取结果了
                    blocks.append(content)
                elif content and target_name in content and len(content) > len(target_name) + 10:
                    # 如果匹配里有目标名字，但它是大段代码而不是单独的 "*target_name*" 回显，也保留
                    blocks.append(content)
            
            if blocks:
                clean_output = "\n---\n".join(blocks)
            else:
                clean_output = ""
            
        else:
            # 退级方案：暴力清理 joern 返回的多余标识
            clean_output = re.sub(r'cpg.*', '', clean_output)
            clean_output = re.sub(r'^(joern>|scala>|\s)*', '', clean_output, flags=re.MULTILINE)
            clean_output = re.sub(r'^(val )?res\d+(: \w+)? = ', '', clean_output, flags=re.MULTILINE)
            if clean_output.strip() == '""':
                clean_output = ""
            
            clean_output = clean_output.strip()
            if clean_output.startswith('"') and clean_output.endswith('"'):
                try:
                    clean_output = clean_output[1:-1].encode('utf-8').decode('unicode_escape')
                except:
                    pass
           
        return clean_output.strip()

    def get_definition(self, target_name: str) -> str:
        """
        使用 Joern 获取函数、结构类型(typeDecl) 或普通定义的源码块。
        支持智能识别，找不到函数就找 TypeDecl（例如 struct/typedef）。
        为了解决 Joern 对于 node.code 长度在内部截断（显示为 "..."）的问题，
        我们改为查询出它的源文件路径和行号，然后利用 Python 本地直接从文件提取其对应的闭合代码块。
        """
        if not target_name or target_name.strip() == "":
            return "输入的符号名称无效或为空。"

        def extract_code_block_from_file(filepath, start_line):
            """从特定文件和特定行开始向上/向下提取完整的代码块"""
            if not os.path.exists(filepath):
                return ""
            try:
                with open(filepath, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
                    
                if start_line <= 0 or start_line > len(lines):
                    return ""
                    
                # 【新加过滤】：如果在匹配行看到了单纯的前向声明 "struct xxx;"，那么它不是实质性定义，跳过它。
                # 还有如果是简单的 typedef xxx; 也可能不是定义主体。
                first_line = lines[start_line - 1].strip()
                # 忽略注释
                first_line_no_comment = re.sub(r'/\*.*?\*/', '', first_line).strip()
                if first_line_no_comment.startswith('struct ') and first_line_no_comment.endswith(';'):
                    return ""
                if first_line_no_comment.startswith('typedef struct ') and first_line_no_comment.endswith(';'):
                    return ""
                # 如果第一行是像 typedef struct app_ctx_s *APP; 这样的指针类型定义，虽然合法，但对找核心结构体帮助不大且容易引发误提。
                if first_line_no_comment.startswith('typedef ') and '*' in first_line_no_comment and first_line_no_comment.endswith(';'):
                    return ""

                # 从指定的行开始扫描闭合括号
                buffer = []
                open_brackets = 0
                started = False
                
                # 由于宏定义可能由 \ 结尾跨行，针对宏增加跨行读取支持
                is_macro = first_line_no_comment.startswith('#define')
                
                # 开始搜索括号（考虑有些宏可能没括号，最多提取30行）
                for i in range(start_line - 1, len(lines)):
                    line = lines[i]
                    buffer.append(line)
                    
                    if '{' in line:
                        open_brackets += line.count('{')
                        started = True
                        
                    if '}' in line:
                        open_brackets -= line.count('}')
                        
                    if started and open_brackets <= 0:
                        break  # 全部闭合，跳出
                        
                    # 如果是没有大括号的宏且行尾不再有续行符 '\'
                    if is_macro and not started:
                        if not line.rstrip(' \t\r\n').endswith('\\'):
                            break
                        
                    # 如果没有括号的形式，仅仅是一个普通单行语句，防抖（截取最多50行）
                    if (not started) and (not is_macro) and (i - (start_line - 1) > 20):
                        break
                        
                return "".join(buffer).strip()
            except Exception as e:
                return f"读取源文件 {filepath} 失败: {str(e)}"

        # 封装基于文件位置和行号查询的逻辑
        def query_file_and_line(joern_query_str):
            # 将输出格式化为 filename|||lineNumber 形式
            mapped_query = f"{joern_query_str}.map(n => s\"${{n.filename}}|||${{n.lineNumber.getOrElse(-1)}}\").l"
            res = self._send_command(mapped_query, target_name=target_name)
            
            if not res or "empty" in res.lower() or 'Error' in res:
                return None
                
            # 解析所有的返回结果: 形式可能会乱码
            results = []
            parts = re.findall(r'([^"<>,\s]*?\|\|\|-?\d+)', res)
            
            # 由于 CPG 有时会针对同一个结构体前向声明和多次 typedef 映射到多个地方
            # 我们做一层基于 "文件+行号" 的缓存，避免重复提取相同的行。
            seen_lines = set()
                
            for p in parts:
                try:
                    filepath, lineno_str = p.split('|||')
                    lineno = int(lineno_str)
                    if lineno == -1:
                        continue
                        
                    filename_only = os.path.basename(filepath)
                    real_path = ""
                    search_dir = self.src_dir
                    for root, dirs, files in os.walk(search_dir):
                        if filename_only in files:
                            if filepath in os.path.join(root, filename_only).replace('\\','/'):
                                real_path = os.path.join(root, filename_only)
                                break
                            elif not real_path:  
                                real_path = os.path.join(root, filename_only)
                                
                    if not real_path:
                        real_path = filepath
                        
                    cache_key = f"{real_path}:{lineno}"
                    if cache_key in seen_lines:
                        continue
                    seen_lines.add(cache_key)
                    
                    block = extract_code_block_from_file(real_path, lineno)
                    if block:
                        results.append(f"Source file: {real_path} (Line: {lineno})\n{block}")
                except Exception as e:
                    pass
            
            # 如果存在多处提取结果，有可能是不同的 typedef 别名或冗余引用，去重提取出的 block
            unique_results = []
            seen_blocks = set()
            for r in results:
                # 提取除了头部 Source file 以外的具体代码作为 hash
                code_part = r.split('\n', 1)[1] if '\n' in r else r
                if code_part not in seen_blocks:
                    seen_blocks.add(code_part)
                    unique_results.append(r)
            
            return "\n---\n".join(unique_results) if unique_results else None


        # 第一步：尝试直接通过 node.code 获取原串。
        # 由于 Joern 的截断问题，如果提取到的结果带有 "..." 或者多行文本，则它可能被截断了，
        # 我们再诉诸于查询由源文件直接提取的方案。
        query_method_code = f'cpg.method.nameExact("{target_name}").code.l'
        res_method_code = self._send_command(query_method_code, target_name=target_name)
        if res_method_code and "List()" not in res_method_code and "empty" not in res_method_code.lower() and len(res_method_code) > 5 and 'res' not in res_method_code and "pty" not in res_method_code:
            # 只要没有被 Joern 用 "..." 截断，不论它有多少行，都说明从 Joern 已经拿到了完整片段。
            # 直接去掉之前 newlines 的判断防抖。
            if "..." not in res_method_code:
                # 为了防止重复返回多个一样的宏定义，去重一下
                unique_blocks = list(set(res_method_code.split('\n---\n')))
                return "\n---\n".join(unique_blocks)

        # 第一步回退：长代码或有截断的普通方法，走文件提取路线
        query_method = f'cpg.method.nameExact("{target_name}")'
        res_method = query_file_and_line(query_method)
        if res_method:
            return res_method
            
        # 第二步：尝试通过结构类型查找直接 code 查询
        query_type_code = f'cpg.typeDecl.nameExact("{target_name}").code.l'
        res_type_code = self._send_command(query_type_code, target_name=target_name)
        if res_type_code and "List()" not in res_type_code and "empty" not in res_type_code.lower() and len(res_type_code) > 0 and 'res' not in res_type_code and "pty" not in res_type_code:
            if "..." not in res_type_code:
                unique_blocks = list(set(res_type_code.split('\n---\n')))
                return "\n---\n".join(unique_blocks)

        # 第二步回退：如果可能截断或者是大结构体（一定多行），通过 TypeDecl（结构体/typedef）查文件和行号
        query_type = f'cpg.typeDecl.nameExact("{target_name}")'
        res_type = query_file_and_line(query_type)
        if res_type:
            return res_type
            
        # 第三步：硬核兜底方案 (Fallback)
        # Joern 有时在 CPG 生成阶段会直接忽略纯粹的对象宏 (object-like macro，如单行的常数 #define)、静态全局变量以及部分内联/静态函数。
        # 当 Joern 找不到时，直接调用本地的系统级文本搜索抓取定义。
        try:
            import subprocess
            search_dir = self.src_dir
            # 首先使用 grep 快速圈定所有出现的行
            cmd = f'grep -rnw "{target_name}" {search_dir}'
            try:
                output = subprocess.check_output(cmd, shell=True, text=True, stderr=subprocess.DEVNULL)
            except subprocess.CalledProcessError as e:
                output = e.output
            
            if output:
                results = []
                for line in output.split('\n'):
                    parts = line.split(':', 2)
                    if len(parts) >= 3:
                        filepath, lineno_str, content = parts[0], parts[1], parts[2]
                        if not lineno_str.isdigit():
                            continue
                        lineno = int(lineno_str)
                        
                        # 启发式判断：当前行是否像是一个定义？
                        # 1. 宏定义 #define
                        # 2. 带有标准 C 类型的定义 (如 static int xxx, void xxx)
                        # 3. 函数定义风格 (无前导类型的顶格函数名)
                        looks_like_def = (
                            re.search(rf'^\s*#define\s+{target_name}\b', content) or
                            re.search(rf'\b(int|char|void|unsigned|long|short|static|extern|const|volatile|struct|enum|size_t)\b[\w\s\*]*\b{target_name}\b', content) or
                            re.search(rf'^\s*{target_name}\s*\(', content)
                        )
                        
                        if looks_like_def:
                            real_path = os.path.abspath(filepath)
                            
                            # 提前检查以防止错误地吞噬代码：
                            # 如果它仅仅是个单行调用或声明（以分号结尾，或者是宏定义），直接返回单行即可
                            if (content.strip().endswith(';') or content.strip().startswith('#define')) and '{' not in content and '}' not in content:
                                results.append(f"Source file: {real_path} (Line: {lineno})\n{content.strip()}")
                            else:
                                block = extract_code_block_from_file(real_path, lineno)
                                if block:
                                    results.append(f"Source file: {real_path} (Line: {lineno})\n{block}")
                                else:
                                    results.append(f"Source file: {real_path} (Line: {lineno})\n{content.strip()}")
                
                # 去重并组装返回
                unique_results = []
                seen_blocks = set()
                for r in results:
                    code_part = r.split('\n', 1)[1] if '\n' in r else r
                    code_part_strip = code_part.strip()
                    if code_part_strip not in seen_blocks:
                        seen_blocks.add(code_part_strip)
                        unique_results.append(r)
                
                if unique_results:
                    return "\n---\n".join(unique_results)
        except Exception:
            pass
            
        return f"未能找到 {target_name} 的完整定义或对应的源文件。"

    def close(self):
        """关闭进程"""
        try:
            self.child.sendline("exit")
            self.child.close()
        except:
            pass

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 2:
        cpg_file = sys.argv[1]
        target = sys.argv[2]
        agent = JoernAgent(cpg_file)
        print(agent.get_definition(target))
        agent.close()

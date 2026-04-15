import llvmlite.binding as llvm
import re
import subprocess

# ==============================================================================
# 辅助工具模块
# ==============================================================================
def demangle_name(mangled_name):
    """
    还原 C++ 编译后的函数名 (Demangling)
    """
    if not mangled_name.startswith('_Z'):
        return mangled_name
    try:
        # 调用 Linux 系统的 c++filt 工具进行反粉碎解析
        demangled = subprocess.check_output(['c++filt', '-p', mangled_name], text=True).strip()
        # 字符串清洗：去掉参数列表 "(...)"
        base_func_sig = demangled.split('(')[0]
        # 取最后一个空格后的单词（砍掉最前面的返回类型）
        clean_name = base_func_sig.split()[-1]
        # 去掉可能存在的 C++ 模板符号 "<...>"
        clean_name = clean_name.split('<')[0]
        return clean_name
    except Exception:
        return mangled_name


# ==============================================================================
# 核心检测器模块
# ==============================================================================
def get_function_candidates(bc_file):
    """
    读取 .bc 文件，寻找包含“间接分支/间接调用/内联汇编跳转”的危险函数。
    """
    try:
        # 读取并解析 LLVM Bitcode (.bc) 二进制文件
        with open(bc_file, 'rb') as f:
            mod = llvm.parse_bitcode(f.read())
    except Exception as e:
        print(f"[-] Spectre v2 Detector 读取 Bitcode 失败: {e}")
        return []

    candidates = []

    # 遍历二进制文件中的所有函数
    for func in mod.functions:
        if func.is_declaration:
            continue

        # 提取函数的参数列表和返回类型
        args_info = [{"type": str(arg.type), "name": arg.name if arg.name else f"arg_{i}"} for i, arg in
                     enumerate(func.arguments)]
        return_type_info = str(func.global_value_type.get_function_return())

        # 获取清洗后的干净函数名
        clean_func_name = demangle_name(func.name)

        # 初始化当前函数的漏洞标记状态
        is_v2_gadget = False
        reason = ""
        trigger_inst = ""

        # 遍历函数内的基本块 (Basic Block)
        for block in func.blocks:
            # 遍历基本块内的每一条底层 IR 指令
            for inst in block.instructions:
                inst_str = str(inst).strip()

                # ---------------------------------------------------------
                # 特征 1：寻找原生计算型间接分支 (Indirect Branch)
                # ---------------------------------------------------------
                if inst.opcode == 'indirectbr':
                    is_v2_gadget = True
                    reason = "Indirect Branch (原生计算型分支跳转)"
                    trigger_inst = inst_str
                    break

                elif inst.opcode in ('call', 'invoke'):
                    # ---------------------------------------------------------
                    # 特征 2：内联汇编黑盒中的间接调用 (JIT / 硬核 PoC 常用)
                    # 拦截 LLVM IR 中的 call void asm sideeffect "... call *%rax ..."
                    # ---------------------------------------------------------
                    if 'asm ' in inst_str or 'asm sideeffect ' in inst_str:
                        if re.search(r'(call|jmp)\s+\*%', inst_str):
                            is_v2_gadget = True
                            reason = "Inline Assembly Indirect Branch (内联汇编间接劫持)"
                            trigger_inst = inst_str
                            break

                    # ---------------------------------------------------------
                    # 特征 3：标准的 C/C++ 间接调用 (函数指针、C++虚函数分发)
                    # 正则 [^@]+ 确保在到达目标 %寄存器 之前，没有出现 @ (过滤掉安全的直接全局调用)
                    # ---------------------------------------------------------
                    elif re.search(r'(call|invoke)\s+[^@]+%[a-zA-Z0-9_.]+\s*\(', inst_str):
                        is_v2_gadget = True
                        reason = "Indirect Call (函数指针/C++虚函数动态分发)"
                        trigger_inst = inst_str
                        break

            # 单个基本块如果已经找到了间接跳转，直接跳出指令循环
            if is_v2_gadget:
                break

        # 只要当前函数包含至少一个间接跳转/调用，即被判定为 Spectre V2 潜在受害点
        if is_v2_gadget:
            func_info = {
                "name": clean_func_name,
                "args": args_info,
                "return_type": return_type_info,
                "pattern": "spectre_v2_indirect_call",
                "description": f"Potential Spectre v2 victim branch: {reason}",
                "code_snippet": trigger_inst  
            }
            candidates.append(func_info)

    return candidates

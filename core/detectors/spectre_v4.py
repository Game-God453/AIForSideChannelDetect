import llvmlite.binding as llvm
import re
import subprocess


def demangle_name(mangled_name):

    if not mangled_name.startswith('_Z'):
        return mangled_name
    try:
        # 调用 Linux 系统自带的 c++filt 工具进行反粉碎解析
        demangled = subprocess.check_output(['c++filt', '-p', mangled_name], text=True).strip()
        # 切割字符串：去掉参数列表 "(...)"
        base_func_sig = demangled.split('(')[0]
        # 取最后一个空格后的单词（去掉返回类型）
        clean_name = base_func_sig.split()[-1]
        # 去掉 C++ 模板符号 "<...>"
        clean_name = clean_name.split('<')[0]
        return clean_name
    except Exception:
        return mangled_name


def get_function_candidates(bc_file):
    """
    Spectre v4 (STL - 预测性存储绕过) 核心检测器。
    基于 LLVM IR (底层机器码) 分析，寻找 "Store -> 紧凑的 Load -> 依赖访存" 漏洞链。
    """
    try:
        # 读取并解析 LLVM Bitcode (.bc) 文件
        with open(bc_file, 'rb') as f:
            mod = llvm.parse_bitcode(f.read())
    except Exception as e:
        print(f"[-] Spectre v4 Detector 读取 Bitcode 失败: {e}")
        return []

    candidates = []

    SPECULATIVE_WINDOW = 20

    for func in mod.functions:

        if func.is_declaration:
            continue


        args_info = [{"type": str(arg.type), "name": arg.name if arg.name else f"arg_{i}"} for i, arg in
                     enumerate(func.arguments)]
        return_type_info = str(func.global_value_type.get_function_return())
        clean_func_name = demangle_name(func.name)


        is_v4_gadget = False
        reason = ""
        trigger_inst = ""


        for block in func.blocks:
            last_store_index = -1  # 记录最近一次发生写入操作（Store）的绝对行号
            stale_loads = {}  # 记录可能读到旧数据的污染寄存器: {寄存器名: 发生load时的行号}

            # 逐行遍历基本块内的指令
            for i, inst in enumerate(block.instructions):
                inst_str = str(inst).strip()


                # 步骤 1：监控慢速写入 (The "Store" Step)

                if inst.opcode == 'store':
                    last_store_index = i
                    continue


                # 步骤 2：监控预测性读取 (The "Stale Load" Step)

                if inst.opcode == 'load' and last_store_index != -1:
                    distance = i - last_store_index

                    # 只有在乱序物理窗口内（<=20步），漏洞在硬件上才真正成立
                    if distance <= SPECULATIVE_WINDOW:
                        # 利用正则提取被污染的寄存器名
                        match = re.match(r'^(%[a-zA-Z0-9_\.]+)\s*=\s*load', inst_str)
                        if match:
                            reg_name = match.group(1)
                            stale_loads[reg_name] = i  # 记录有毒的寄存器及其产生的行号
                    continue


                # 步骤 3：寻找侧信道泄露点/汇聚点 (The "Sink / Dependent Access" Step)

                if inst.opcode in ('getelementptr', 'load') and stale_loads:
                    for reg, load_index in stale_loads.items():

                        if (i - load_index) <= SPECULATIVE_WINDOW:


                            if re.search(r'(?<=\s)' + re.escape(reg) + r'(?=[,\s\)]|$)', inst_str):
                                is_v4_gadget = True
                                # 记录下完整的证据链：Store行号 -> Load行号 -> Sink行号
                                reason = f"Speculative Store Bypass (Store at index {last_store_index} -> Load at {load_index} -> Sink at {i})"
                                trigger_inst = inst_str
                                break

                if is_v4_gadget:
                    break  # 指令级命中，跳出指令循环

            if is_v4_gadget:
                break  # 基本块级命中，跳出基本块循环

        # 组装返回结果
        if is_v4_gadget:

            func_info = {
                "name": clean_func_name,
                "args": args_info,
                "return_type": return_type_info,
                "pattern": "spectre_v4_stl",
                "description": f"Potential Spectre v4 victim branch: {reason}",
                "code_snippet": trigger_inst
            }
            candidates.append(func_info)

    return candidates
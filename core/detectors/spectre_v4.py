import llvmlite.binding as llvm
import re
import subprocess

def demangle_name(mangled_name):
    if not mangled_name.startswith('_Z'):
        return mangled_name
    try:
        demangled = subprocess.check_output(['c++filt', '-p', mangled_name], text=True).strip()
        base_func_sig = demangled.split('(')[0]
        clean_name = base_func_sig.split()[-1]
        clean_name = clean_name.split('<')[0]
        return clean_name
    except Exception:
        return mangled_name

def get_function_candidates(bc_file, window_size=30):
    try:
        with open(bc_file, 'rb') as f:
            mod = llvm.parse_bitcode(f.read())
    except Exception as e:
        print(f"[-] Spectre v4 Detector 读取 Bitcode 失败: {e}")
        return []
    
    candidates = []
    SPECULATIVE_WINDOW = window_size
    
    for func in mod.functions:
        if func.is_declaration: 
            continue
            
        args_info = [{"type": str(arg.type), "name": arg.name if arg.name else f"arg_{i}"} for i, arg in enumerate(func.arguments)]
        return_type_info = str(func.global_value_type.get_function_return())
        clean_func_name = demangle_name(func.name)
        
        is_v4_gadget = False
        reason = ""
        trigger_inst = ""
        
        for block in func.blocks:
            last_store_index = -1
            # 污点追踪字典: { 寄存器名: 最初发生污染 load 时的绝对行号 }
            stale_loads = {} 
            
            for i, inst in enumerate(block.instructions):
                inst_str = str(inst).strip()
                
                # 1. 监控慢速写入 (Store)
                if inst.opcode == 'store':
                    last_store_index = i
                    continue
                
                # 2. 监控越界读取 (Load) 作为【污点源】
                if inst.opcode == 'load' and last_store_index != -1:
                    if (i - last_store_index) <= SPECULATIVE_WINDOW:
                        match = re.match(r'^(%[a-zA-Z0-9_\.]+)\s*=\s*load', inst_str)
                        if match:
                            reg_name = match.group(1)
                            stale_loads[reg_name] = i # 零号病人：标记该寄存器被污染
                
                # =========================================================
                # 3. 污点传播引擎 (Taint Propagation Engine)
                # 无论你做掩码(&)、加减乘除、还是类型强转，污点都会随着数据流传染
                # =========================================================
                match_assign = re.match(r'^(%[a-zA-Z0-9_\.]+)\s*=', inst_str)
                if match_assign:
                    dest_reg = match_assign.group(1) # 获取等号左边的新寄存器
                    # 遍历当前所有带污点的寄存器，看是否出现在等号右边的操作数中
                    for tainted_reg, origin_load_idx in list(stale_loads.items()):
                        # 污点存活时间不能超过 CPU 的乱序预测窗口
                        if (i - origin_load_idx) <= SPECULATIVE_WINDOW:
                            # 全字匹配，确保被污染的寄存器被当前指令使用
                            if re.search(r'(?<=\s)' + re.escape(tainted_reg) + r'(?=[,\s\)]|$)', inst_str):
                                # 发生传染：新寄存器也被污染，并继承“零号病人”的行号
                                stale_loads[dest_reg] = origin_load_idx
                
                # 4. 寻找泄露点 (Tainted Sink)
                if inst.opcode in ('getelementptr', 'load') and stale_loads:
                    for reg, load_index in stale_loads.items():
                        if (i - load_index) <= SPECULATIVE_WINDOW:
                            # 只要传递给地址计算 (gep) 或访存 (load) 的任何一个参数带污点，即刻引爆
                            if re.search(r'(?<=\s)' + re.escape(reg) + r'(?=[,\s\)]|$)', inst_str):
                                is_v4_gadget = True
                                reason = f"Speculative Store Bypass (Store at {last_store_index} -> Tainted Sink at {i})"
                                trigger_inst = inst_str
                                break
                                
                if is_v4_gadget:
                    break
            
            if is_v4_gadget:
                break 
                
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

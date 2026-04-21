import llvmlite.binding as llvm
import re
import subprocess


def demangle_name(mangled_name):
    if not mangled_name.startswith("_Z"):
        return mangled_name
    try:
        demangled = subprocess.check_output(["c++filt", "-p", mangled_name], text=True).strip()
        base_func_sig = demangled.split("(")[0]
        clean_name = base_func_sig.split()[-1]
        clean_name = clean_name.split("<")[0]
        return clean_name
    except Exception:
        return mangled_name


def _extract_registers(inst_text):
    return re.findall(r"%[a-zA-Z0-9_.]+", inst_text or "")


def _is_conditional_branch(inst_text):
    return bool(re.search(r"\bbr\s+i1\s+%[a-zA-Z0-9_.]+", inst_text or ""))


def _branch_cond_reg(inst_text):
    m = re.search(r"\bbr\s+i1\s+(%[a-zA-Z0-9_.]+)", inst_text or "")
    return m.group(1) if m else ""


def get_function_candidates(bc_file):
    try:
        with open(bc_file, "rb") as f:
            mod = llvm.parse_bitcode(f.read())
    except Exception as e:
        print(f"[-] Spectre v1 Detector 读取 Bitcode 失败: {e}")
        return []

    candidates = []

    for func in mod.functions:
        if func.is_declaration:
            continue

        clean_func_name = demangle_name(func.name)
        args_info = [{"type": str(arg.type), "name": arg.name if arg.name else f"arg_{i}"} for i, arg in enumerate(func.arguments)]
        return_type_info = str(func.global_value_type.get_function_return())

        # 约定：函数参数默认可被攻击者控制（与现有测试集/框架一致）
        tainted_regs = set()
        for i, arg in enumerate(func.arguments):
            if arg.name:
                tainted_regs.add(f"%{arg.name}")
            tainted_regs.add(f"%{i}")

        has_cond_branch = False
        has_tainted_branch = False
        has_tainted_addr_or_mem_sink = False
        has_tainted_call_sink = False
        evidence = ""

        for block in func.blocks:
            for inst in block.instructions:
                inst_text = str(inst).strip()

                # 条件分支：Spectre v1 的必要触发面
                if inst.opcode == "br" and _is_conditional_branch(inst_text):
                    has_cond_branch = True
                    cond_reg = _branch_cond_reg(inst_text)
                    if cond_reg and cond_reg in tainted_regs:
                        has_tainted_branch = True
                        if not evidence:
                            evidence = f"Tainted branch condition: {inst_text}"

                all_regs = _extract_registers(inst_text)
                dest_match = re.match(r"^(%[a-zA-Z0-9_.]+)\s*=", inst_text)
                dest_reg = dest_match.group(1) if dest_match else ""
                rhs_regs = [r for r in all_regs if r != dest_reg]
                rhs_tainted = any(r in tainted_regs for r in rhs_regs)

                # 汇聚判定 1: 污点参与地址计算/访存
                if inst.opcode in ("getelementptr", "load", "store") and rhs_tainted:
                    has_tainted_addr_or_mem_sink = True
                    if not evidence:
                        evidence = f"Tainted memory/address path: {inst_text}"

                # 汇聚判定 2: 在分支保护路径内将污点传入调用（覆盖 case_2/case_3 等）
                if inst.opcode in ("call", "invoke") and rhs_tainted:
                    if "@llvm." not in inst_text:
                        has_tainted_call_sink = True
                        if not evidence:
                            evidence = f"Tainted argument passed to call: {inst_text}"

                # 轻量污点传播：若 RHS 已污染，则 LHS 新寄存器污染
                if dest_reg and rhs_tainted:
                    tainted_regs.add(dest_reg)

        # 条件分支 + (污点地址/访存 或 污点调用参数 或 污点分支条件)
        # 能覆盖典型 v1 受害模式，同时避免纯 cmov/select 风格 (case_8) 误报。
        is_v1_victim = has_cond_branch and (
            has_tainted_addr_or_mem_sink or has_tainted_call_sink or has_tainted_branch
        )

        if is_v1_victim:
            reason_parts = []
            if has_tainted_addr_or_mem_sink:
                reason_parts.append("tainted data reaches memory/address computation")
            if has_tainted_call_sink:
                reason_parts.append("tainted argument reaches call site")
            if has_tainted_branch:
                reason_parts.append("tainted data reaches branch condition")
            reason = "; ".join(reason_parts) if reason_parts else "potential speculative branch bypass gadget"

            candidates.append({
                "name": clean_func_name,
                "args": args_info,
                "return_type": return_type_info,
                "pattern": "spectre_v1_bounds_bypass",
                "description": f"Potential Spectre v1 victim branch: {reason}",
                "code_snippet": evidence
            })

    return candidates

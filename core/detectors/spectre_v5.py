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


def _looks_like_rsb_helper(func_name):
    return bool(re.search(r"(?:rsb|ret2spec|stack[_]?filler|train|gadget|dummy)", func_name.lower()))


def get_function_candidates(bc_file):
    try:
        with open(bc_file, "rb") as f:
            mod = llvm.parse_bitcode(f.read())
    except Exception as e:
        print(f"[-] Spectre v5 Detector 读取 Bitcode 失败: {e}")
        return []

    func_meta = []
    for func in mod.functions:
        if func.is_declaration:
            continue
        clean_func_name = demangle_name(func.name)
        call_count = 0
        for block in func.blocks:
            for inst in block.instructions:
                if inst.opcode in ("call", "invoke"):
                    call_count += 1
        func_meta.append({
            "func": func,
            "clean_name": clean_func_name,
            "call_count": call_count,
            "is_rsb_helper": _looks_like_rsb_helper(clean_func_name),
        })

    # 模块级 RSB 语境：存在明显训练/填充函数，或存在高 call 密度函数
    module_has_rsb_context = any(m["is_rsb_helper"] for m in func_meta) or any(m["call_count"] >= 3 for m in func_meta)

    candidates = []

    for meta in func_meta:
        func = meta["func"]
        clean_func_name = meta["clean_name"]
        args_info = [{"type": str(arg.type), "name": arg.name if arg.name else f"arg_{i}"} for i, arg in enumerate(func.arguments)]
        return_type_info = str(func.global_value_type.get_function_return())

        tainted_regs = set()
        for i, arg in enumerate(func.arguments):
            if arg.name:
                tainted_regs.add(f"%{arg.name}")
            tainted_regs.add(f"%{i}")

        has_cond_branch = False
        has_tainted_addr_or_mem_sink = False
        has_tainted_branch = False
        local_call_count = 0
        evidence = ""

        for block in func.blocks:
            for inst in block.instructions:
                inst_text = str(inst).strip()

                if inst.opcode == "br" and _is_conditional_branch(inst_text):
                    has_cond_branch = True
                    cond_reg = _branch_cond_reg(inst_text)
                    if cond_reg and cond_reg in tainted_regs:
                        has_tainted_branch = True
                        if not evidence:
                            evidence = f"Tainted branch condition: {inst_text}"

                if inst.opcode in ("call", "invoke"):
                    local_call_count += 1

                all_regs = _extract_registers(inst_text)
                dest_match = re.match(r"^(%[a-zA-Z0-9_.]+)\s*=", inst_text)
                dest_reg = dest_match.group(1) if dest_match else ""
                rhs_regs = [r for r in all_regs if r != dest_reg]
                rhs_tainted = any(r in tainted_regs for r in rhs_regs)

                if inst.opcode in ("getelementptr", "load", "store") and rhs_tainted:
                    has_tainted_addr_or_mem_sink = True
                    if not evidence:
                        evidence = f"Tainted memory/address path: {inst_text}"

                if dest_reg and rhs_tainted:
                    tainted_regs.add(dest_reg)

        # v5 侧重：RSB/ret2spec 语境 + v1 核心受害访问模式
        has_v1_core = has_cond_branch and (has_tainted_addr_or_mem_sink or has_tainted_branch)
        has_v5_context = module_has_rsb_context or meta["is_rsb_helper"] or local_call_count >= 1

        if has_v1_core and has_v5_context:
            reason_parts = []
            if has_tainted_addr_or_mem_sink:
                reason_parts.append("tainted data reaches memory/address computation")
            if has_tainted_branch:
                reason_parts.append("tainted data reaches branch condition")
            if module_has_rsb_context:
                reason_parts.append("module contains RSB training/filler context (call/ret dense helpers)")
            reason = "; ".join(reason_parts) if reason_parts else "potential Spectre v5 (RSB/ret2spec) victim pattern"

            candidates.append({
                "name": clean_func_name,
                "args": args_info,
                "return_type": return_type_info,
                "pattern": "spectre_v5_rsb_ret2spec",
                "description": f"Potential Spectre v5 victim branch: {reason}",
                "code_snippet": evidence
            })

    return candidates


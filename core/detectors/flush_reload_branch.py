import llvmlite.binding as llvm
import re
import os

MIN_BLOCKS = 10
PRIMARY_IMBALANCE_THRESHOLD = 40
SHORT_FUNC_BLOCK_LIMIT = 12
SHORT_FUNC_IMBALANCE_THRESHOLD = 8

def _env_enabled(name, default="0"):
    return os.environ.get(name, default) == "1"

def _resolve_mode(mode=None):
    """
    支持三种模式：
    - relaxed
    - strict_enhanced
    - strict (默认)

    mode 参数优先于环境变量；未传 mode 时回退到环境变量。
    """
    if mode is not None:
        mode_norm = str(mode).strip().lower()
        if mode_norm in ("relaxed", "strict_enhanced", "strict"):
            return mode_norm

    relaxed_mode = _env_enabled("SC_FLUSH_RELAXED", "0")
    enhanced_dep_mode = _env_enabled(
        "SC_FLUSH_STRICT_ENHANCED",
        os.environ.get("SC_FLUSH_ENHANCED_DEP", "0")
    )
    if relaxed_mode:
        return "relaxed"
    if enhanced_dep_mode:
        return "strict_enhanced"
    return "strict"

def _extract_registers(inst_text):
    return re.findall(r'%[a-zA-Z0-9_\.]+', inst_text or "")

def _extract_call_target(inst_text):
    m = re.search(r'\b(?:call|invoke)\b[^(]*@([a-zA-Z0-9_\.]+)\s*\(', inst_text or "")
    return m.group(1) if m else ""

def _call_may_be_data_sensitive(inst_text):
    s = (inst_text or "").strip()
    low = s.lower()
    if " call " not in f" {low} " and not low.startswith("call ") and " invoke " not in f" {low} ":
        return False
    target = _extract_call_target(s)
    if not target or target.startswith("llvm."):
        return False
    return bool(_extract_registers(s))

def _build_inst_map(func):
    inst_map = {}
    for block in func.blocks:
        for inst in block.instructions:
            inst_str = str(inst).strip()
            if "=" in inst_str:
                reg = inst_str.split("=", 1)[0].strip()
                inst_map[reg] = inst
    return inst_map

def _is_data_dependent_strict(val, visited=None):
    if visited is None:
        visited = set()
    val_id = str(val)
    if val_id in visited:
        return False
    visited.add(val_id)

    if "load" in val_id.lower() or "phi" in val_id.lower():
        return True

    try:
        if hasattr(val, 'operands'):
            for op in val.operands:
                if _is_data_dependent_strict(op, visited):
                    return True
    except:
        pass
    return False

def _is_data_dependent_strict_enhanced(val, inst_map=None, visited=None):
    if visited is None:
        visited = set()
    val_id = str(val)
    if val_id in visited:
        return False
    visited.add(val_id)

    if "load" in val_id.lower() or "phi" in val_id.lower():
        return True

    regs = _extract_registers(val_id)
    if inst_map:
        for reg in regs:
            def_inst = inst_map.get(reg)
            if not def_inst:
                continue
            def_text = str(def_inst).strip()
            def_low = def_text.lower()
            if " load " in f" {def_low} " or " phi " in f" {def_low} ":
                return True
            if _call_may_be_data_sensitive(def_text):
                return True
            if _is_data_dependent_strict_enhanced(def_inst, inst_map=inst_map, visited=visited):
                return True

    try:
        if hasattr(val, 'operands'):
            for op in val.operands:
                if _is_data_dependent_strict_enhanced(op, inst_map=inst_map, visited=visited):
                    return True
    except:
        pass
    return False

def _is_data_dependent_relaxed(val, inst_map=None, visited=None):
    if visited is None:
        visited = set()

    val_id = str(val).strip()
    if val_id in visited:
        return False
    visited.add(val_id)

    low = val_id.lower()
    if "load " in low or "phi " in low:
        return True

    regs = _extract_registers(val_id)

    # 优先递归 ValueRef 的操作数
    try:
        if hasattr(val, 'operands'):
            for op in val.operands:
                if _is_data_dependent_relaxed(op, inst_map, visited):
                    return True
    except:
        pass

    # 轻量 SSA 定义追踪：沿着 %reg -> 定义指令 继续回溯
    if inst_map:
        for reg in regs:
            if reg in inst_map:
                if _is_data_dependent_relaxed(inst_map[reg], inst_map, visited):
                    return True
    return False

def get_block_cost(block):
    s = str(block).lower()
    cost = s.count('\n') + s.count('call ') * 50 + s.count('mul ') * 10 + s.count('shl ') * 5
    return cost

def _is_direct_return(block):
    try:
        instructions = list(block.instructions)
        return bool(instructions and instructions[-1].opcode == "ret")
    except Exception:
        return False

def get_function_candidates(bc_file, mode=None):
    mode = _resolve_mode(mode)
    relaxed_mode = (mode == "relaxed")
    enhanced_dep_mode = (mode == "strict_enhanced")

    with open(bc_file, 'rb') as f:
        mod = llvm.parse_bitcode(f.read())
    
    candidates = []
    for func in mod.functions:
        block_count = len(list(func.blocks))
        min_blocks = 3 if relaxed_mode else MIN_BLOCKS
        if func.is_declaration or block_count < min_blocks:
            continue

        inst_map = _build_inst_map(func)
        
        for block in func.blocks:
            instructions = list(block.instructions)
            if not instructions:
                continue
            last_inst = instructions[-1]
            if last_inst.opcode == 'br':
                ops = list(last_inst.operands)
                if len(ops) == 3:
                    imbalance = abs(get_block_cost(ops[1]) - get_block_cost(ops[2]))
                    if relaxed_mode:
                        is_dep = _is_data_dependent_relaxed(ops[0], inst_map=inst_map)
                    else:
                        if enhanced_dep_mode:
                            is_dep = _is_data_dependent_strict_enhanced(ops[0], inst_map=inst_map)
                        else:
                            is_dep = _is_data_dependent_strict(ops[0])
                    # 兼容“提前返回”型分支泄露：一侧直接 return，另一侧继续执行。
                    early_exit = _is_direct_return(ops[1]) ^ _is_direct_return(ops[2])
                    short_func_hit = (
                        relaxed_mode and
                        block_count <= SHORT_FUNC_BLOCK_LIMIT and
                        imbalance >= SHORT_FUNC_IMBALANCE_THRESHOLD
                    )
                    strict_hit = (not relaxed_mode) and imbalance > PRIMARY_IMBALANCE_THRESHOLD
                    relaxed_hit = relaxed_mode and (imbalance > PRIMARY_IMBALANCE_THRESHOLD or short_func_hit or early_exit)
                    if is_dep and (strict_hit or relaxed_hit):
                        func_info = {
                            "name": func.name,
                            "args": [{"type": str(arg.type), "name": arg.name if arg.name else f"arg_{i}"} for i, arg in enumerate(func.arguments)],
                            "return_type": str(func.global_value_type.get_function_return()),
                            "imbalance": imbalance,
                            "pattern": "flush+reload",
                            "description": "Control-flow imbalance based on data-dependent branch"
                        }
                        candidates.append(func_info)
                        break 
    return candidates

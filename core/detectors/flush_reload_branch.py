import llvmlite.binding as llvm

def is_data_dependent(val, visited=None):
    if visited is None: visited = set()
    val_id = str(val)
    if val_id in visited: return False
    visited.add(val_id)
    if "load" in val_id.lower() or "phi" in val_id.lower(): return True
    try:
        if hasattr(val, 'operands'):
            for op in val.operands:
                if is_data_dependent(op, visited): return True
    except: pass
    return False

def get_block_cost(block):
    s = str(block).lower()
    cost = s.count('\n') + s.count('call ') * 50 + s.count('mul ') * 10 + s.count('shl ') * 5
    return cost

def get_function_candidates(bc_file):
    with open(bc_file, 'rb') as f:
        mod = llvm.parse_bitcode(f.read())
    
    candidates = []
    for func in mod.functions:
        if func.is_declaration or len(list(func.blocks)) < 10: continue
        
        for block in func.blocks:
            instructions = list(block.instructions)
            if not instructions: continue
            last_inst = instructions[-1]
            if last_inst.opcode == 'br':
                ops = list(last_inst.operands)
                if len(ops) == 3:
                    imbalance = abs(get_block_cost(ops[1]) - get_block_cost(ops[2]))
                    if imbalance > 40 and is_data_dependent(ops[0]):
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

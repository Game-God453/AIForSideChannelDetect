import llvmlite.binding as llvm
import re

def is_data_dependent(val, visited=None, inst_map=None):
    if visited is None: visited = set()
    val_id = str(val)
    if val_id in visited: return False
    visited.add(val_id)
    
    if "load" in val_id.lower() or "phi" in val_id.lower(): return True
    
    try:
        if hasattr(val, 'operands'):
            for op in val.operands:
                if is_data_dependent(op, visited, inst_map): return True
    except:
        pass
        
    if inst_map:
        if "=" in val_id:
            left = val_id.split("=")[0].strip()
            if left in inst_map:
                line = inst_map[left]
            else:
                line = val_id
        else:
            if val_id in inst_map:
                line = inst_map[val_id]
            else:
                line = val_id
            
        ops = re.findall(r'%[a-zA-Z0-9_\.]+', line)
        for op in ops:
            if '=' in line and op == line.split('=')[0].strip():
                continue
            if op in inst_map:
                mapped_inst = inst_map[op]
                if "load " in mapped_inst.lower() or "phi " in mapped_inst.lower() or "load\t" in mapped_inst.lower():
                    return True
                if is_data_dependent(op, visited, inst_map):
                    return True
    return False

def get_function_candidates(bc_file):
    with open(bc_file, 'rb') as f:
        mod = llvm.parse_bitcode(f.read())
    
    candidates = []
    for func in mod.functions:
        if func.is_declaration or len(list(func.blocks)) < 1: continue
        
        inst_map = {}
        for block in func.blocks:
            for inst in block.instructions:
                s_inst = str(inst).strip()
                if "=" in s_inst:
                    left = s_inst.split("=")[0].strip()
                    inst_map[left] = str(inst)

        found_target = False
        for block in func.blocks:
            if found_target: break
            instructions = list(block.instructions)
            for inst in instructions:
                if inst.opcode == 'getelementptr':
                    ops = list(inst.operands)
                    if len(ops) > 1:
                        for idx_op in ops[1:]:
                            if is_data_dependent(idx_op, None, inst_map):
                                inst_str = str(inst)
                                is_large = True
                                array_sizes = re.findall(r'\[(\d+)\s*x\s*([a-zA-Z0-9_\*]+)\]', inst_str)
                                if array_sizes:
                                    max_bytes = 0
                                    for size_str, type_str in array_sizes:
                                        length = int(size_str)
                                        if 'ptr' in type_str or '*' in type_str or 'i64' in type_str or 'double' in type_str:
                                            b_size = length * 8
                                        elif 'i32' in type_str or 'float' in type_str:
                                            b_size = length * 4
                                        elif 'i16' in type_str:
                                            b_size = length * 2
                                        else:
                                            b_size = length * 1
                                            
                                        if b_size > max_bytes:
                                            max_bytes = b_size
                                            
                                    if max_bytes < 64:  
                                        is_large = False
                                else:
                                    is_large = False
                                        
                                if is_large:
                                    func_info = {
                                        "name": func.name,
                                        "args": [{"type": str(arg.type), "name": arg.name if arg.name else f"arg_{i}"} for i, arg in enumerate(func.arguments)],
                                        "return_type": str(func.global_value_type.get_function_return()),
                                        "pattern": "prime+probe",
                                        "description": "Data-dependent array access (secret-dependent getelementptr index)"
                                    }
                                    if func_info not in candidates:
                                        candidates.append(func_info)
                                    found_target = True
                                    break
                if found_target: break
    return candidates

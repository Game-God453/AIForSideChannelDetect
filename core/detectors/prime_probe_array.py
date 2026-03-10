import llvmlite.binding as llvm
import re

def is_data_dependent(val, visited=None):
    if visited is None: visited = set()
    val_id = str(val)
    if val_id in visited: return False
    visited.add(val_id)
    
    # 恢复 phi 检查，因为 LLVM 后端提取中 phi 截断了跨基本块的 load 追溯，
    # 若无 phi 放行，很多滑动窗口/多分支密钥访问 (如 mpi_powm) 会被错误漏报。
    # 过滤重担转交给大家所说的 “非小数组” 的精准大小估算。
    if "load" in val_id.lower() or "phi" in val_id.lower(): return True
    try:
        if hasattr(val, 'operands'):
            for op in val.operands:
                if is_data_dependent(op, visited): return True
    except: pass
    return False

def get_function_candidates(bc_file):
    with open(bc_file, 'rb') as f:
        mod = llvm.parse_bitcode(f.read())
    
    candidates = []
    for func in mod.functions:
        if func.is_declaration or len(list(func.blocks)) < 10: continue
        
        found_target = False
        for block in func.blocks:
            if found_target: break
            instructions = list(block.instructions)
            for inst in instructions:
                # 寻找 getelementptr 指令，代表数组或指针的偏移访问
                if inst.opcode == 'getelementptr':
                    ops = list(inst.operands)
                    # getelementptr 首个操作数为基址，后续为索引
                    if len(ops) > 1:
                        # 检查索引是否数据依赖于 load (如秘密数据或其它动态变量)
                        # 为了减少误报，通常 prime+probe 漏洞访问较大内存空间
                        # 此处我们将其作为基础检测模型：含数据依赖的 gep 索引即标志疑似漏洞
                        for idx_op in ops[1:]:
                            if is_data_dependent(idx_op):
                                # 启发式过滤：如果有明确的结构能静态推断大小 [N x type]，确保数组占据一定缓存空间
                                inst_str = str(inst)
                                is_large = True
                                array_sizes = re.findall(r'\[(\d+)\s*x\s*([a-zA-Z0-9_\*]+)\]', inst_str)
                                
                                if array_sizes:
                                    max_bytes = 0
                                    for size_str, type_str in array_sizes:
                                        length = int(size_str)
                                        # 启发式估算类型所占字节
                                        if 'ptr' in type_str or '*' in type_str or 'i64' in type_str or 'double' in type_str:
                                            b_size = length * 8
                                        elif 'i32' in type_str or 'float' in type_str:
                                            b_size = length * 4
                                        elif 'i16' in type_str:
                                            b_size = length * 2
                                        else:
                                            b_size = length * 1 # 如 i8
                                            
                                        if b_size > max_bytes:
                                            max_bytes = b_size
                                            
                                    # 如果最大数组所占内存仍极小 (< 64 字节，即不满一个标准缓存行)
                                    if max_bytes < 64:  
                                        is_large = False
                                else:
                                    # 极度严格过滤：对于没有暴露局部大小的 Opaque 指针 (如 ptr %buf) 进行遍历的，
                                    # 绝大概率是普通的字符串/缓冲区循环，难以形成确定的缓存逐出集攻击面。
                                    # 此处直接将其过滤，大幅压降到只有本地申请的 Table 查表或已知大小数组。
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

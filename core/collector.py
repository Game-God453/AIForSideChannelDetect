import os
import glob
import importlib
import sys

def get_available_detectors():
    """扫描 core/detectors 目录以获取所有可用的侧信道检测模式"""
    detectors_dir = os.path.join(os.path.dirname(__file__), "detectors")
    if not os.path.exists(detectors_dir):
        return []
    
    detectors = []
    for file in os.listdir(detectors_dir):
        if file.endswith(".py") and not file.startswith("__") and file != "base.py":
            name = file[:-3]
            detectors.append(name)
    return detectors

def run_detectors(bc_file, active_patterns=None, emit_callback=None, detector_options=None):
    """
    运行在 active_patterns 中的所有检测脚本。
    如果 active_patterns 为空或 None，代表执行所有可用的检测器。
    返回的合并结果是一个包含所有找到的候选函数的列表。
    """
    def log(msg):
        if emit_callback:
            emit_callback("info", msg)
        else:
            print(msg)

    all_detectors = get_available_detectors()
    detector_options = detector_options or {}
    if active_patterns:
        detectors_to_run = [d for d in all_detectors if d in active_patterns]
    else:
        detectors_to_run = all_detectors

    if not detectors_to_run:
        log("[-] 未找到有效的检测模板，或指定的模板不存在。")
        return []

    log(f"[*] 启用的检测模板: {', '.join(detectors_to_run)}")
    
    all_candidates = []
    seen_funcs = set() # 用来给相同函数去重，或者按类型区分
    
    for d_name in detectors_to_run:
        try:
            package_name = __package__
            if package_name:
                module_name = f"{package_name}.detectors.{d_name}"
            else:
                module_name = f"detectors.{d_name}"
            detector_mod = importlib.import_module(module_name)
            if hasattr(detector_mod, "get_function_candidates"):
                log(f"[*] 正在运行检测器: {d_name} ...")
                options = detector_options.get(d_name, {})
                candidates = detector_mod.get_function_candidates(bc_file, **options)
                # 收集 candidates 
                for cand in candidates:
                    # 在结果中标注检测来源 (尽管在 detector 里也写了)
                    cand['detector'] = d_name
                    # 按照 "函数名-漏洞类型" 来进行简单的去重复
                    sig = f"{cand['name']}-{cand.get('pattern', d_name)}"
                    if sig not in seen_funcs:
                        seen_funcs.add(sig)
                        all_candidates.append(cand)
        except Exception as e:
            if emit_callback:
                emit_callback("error", f"[-] 运行检测器 {d_name} 时发生错误: {e}")
            else:
                print(f"[-] 运行检测器 {d_name} 时发生错误: {e}")
            
    return all_candidates

# 这是一个向后兼容的方法，提供给 orchestrator.py
def get_function_candidates(bc_file, emit_callback=None, detector_options=None):
    # 如果通过老的方法调用，默认运行全部
    return run_detectors(bc_file, active_patterns=None, emit_callback=emit_callback, detector_options=detector_options)

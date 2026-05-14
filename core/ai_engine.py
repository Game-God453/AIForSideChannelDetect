import openai
import json
import os
import re


class SideChannelAI:
    def __init__(self, api_key, base_url="https://api.deepseek.com", joern_agent=None, emit_callback=None):
        self.client = openai.OpenAI(api_key=api_key, base_url=base_url)
        self.joern_agent = joern_agent
        self.emit_callback = emit_callback

    def _emit(self, stage, message, data=None):
        if self.emit_callback:
            self.emit_callback(stage, message, data)
        else:
            print(message)

    def _parse_json_array(self, content):
        if not content:
            return []
        # 1) 优先解析 markdown 代码块中的 JSON 数组
        fence_matches = re.findall(r"```(?:json)?\s*(\[[\s\S]*?\])\s*```", content, flags=re.IGNORECASE)
        for block in fence_matches:
            try:
                parsed = json.loads(block)
                if isinstance(parsed, list):
                    return parsed
            except Exception:
                pass

        # 2) 尝试在全文中定位任意可解析的 JSON 数组起点（避免被 publicarray[idx] 干扰）
        decoder = json.JSONDecoder()
        for i, ch in enumerate(content):
            if ch != "[":
                continue
            try:
                parsed, _ = decoder.raw_decode(content[i:])
                if isinstance(parsed, list):
                    return parsed
            except Exception:
                continue

        # 3) 兜底：兼容旧行为
        start = content.find("[")
        end = content.rfind("]")
        if start == -1 or end == -1 or end < start:
            return []
        try:
            parsed = json.loads(content[start:end + 1])
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    def _normalize_attack_label(self, label):
        text = (label or "").strip().lower()
        text = re.sub(r"[^\w\u4e00-\u9fff]+", "", text)
        return text

    def _canonicalize_attack_type(self, raw_attack_type, allowed_attack_types):
        text = (raw_attack_type or "").strip()
        if not text:
            return "无"

        none_tokens = {"无", "none", "no", "n/a", "na"}
        if text.lower() in none_tokens:
            return "无"

        normalized = self._normalize_attack_label(text)
        for allowed in (allowed_attack_types or []):
            if normalized == self._normalize_attack_label(allowed):
                return allowed

        # 兼容 AI 输出的泛化名词：当函数仅允许一个模板时，可映射到唯一模板。
        # 典型场景：模型输出 "Timing Attack/时序攻击"，而函数只命中 flush_reload_branch。
        timing_alias = {
            "timingattack",
            "timingsidechannel",
            "timesidechannel",
            "定时攻击",
            "时序攻击",
            "时间侧信道攻击",
            "时序侧信道攻击"
        }
        if (
            (normalized in timing_alias or "timingattack" in normalized or "定时攻击" in normalized or "时序攻击" in normalized)
            and len(allowed_attack_types or []) == 1
        ):
            return (allowed_attack_types or [])[0]

        return "无"

    def _build_function_allowed_attack_map(self, functions_data, allowed_attack_types):
        func_allowed_map = {}
        for item in functions_data or []:
            if not isinstance(item, dict):
                continue
            func_name = item.get("func_name")
            if not func_name:
                continue
            hints = item.get("detector_hints", {}) or {}
            attack_types = hints.get("attack_types", []) or []
            scoped = []
            for attack in attack_types:
                canonical = self._canonicalize_attack_type(attack, allowed_attack_types)
                if canonical != "无" and canonical not in scoped:
                    scoped.append(canonical)
            func_allowed_map[func_name] = scoped
        return func_allowed_map

    def _sanitize_audit_results(self, reports, allowed_attack_types, function_allowed_map=None):
        function_allowed_map = function_allowed_map or {}
        sanitized = []
        for item in reports or []:
            if not isinstance(item, dict):
                continue
            func_name = item.get("func_name", "Unknown")
            func_allowed = function_allowed_map.get(func_name)
            if func_allowed is None:
                # 未匹配到函数名时保持全局白名单兜底，但后续 reason 会提示。
                func_allowed = allowed_attack_types or []
            raw_attack = item.get("attack_type", "")
            normalized_attack = self._canonicalize_attack_type(raw_attack, func_allowed)
            reason = item.get("reason", "无") or "无"
            leaked_info = item.get("leaked_info", "无") or "无"
            if normalized_attack == "无":
                leaked_info = "无"
                raw_lower = str(raw_attack).strip().lower()
                if raw_lower and raw_lower not in {"无", "none", "no", "n/a", "na"}:
                    if reason == "无":
                        reason = "模型输出的漏洞类型不在该函数命中的静态模板范围内，按“无”处理。"
                    else:
                        reason += "（漏洞类型不在该函数命中的静态模板范围内，已按“无”处理）"
            else:
                # 若模型输出与最终规范化结果不一致，追加解释，便于前端与答辩排查。
                raw_norm = self._normalize_attack_label(str(raw_attack))
                norm_norm = self._normalize_attack_label(str(normalized_attack))
                if raw_norm and raw_norm != norm_norm:
                    reason += f"（模型输出类型已规范化映射为 {normalized_attack}）"

            if normalized_attack != "无" and func_name not in function_allowed_map:
                reason += "（未命中函数级模板映射，按全局白名单校验）"

            sanitized.append({
                "func_name": func_name,
                "attack_type": normalized_attack,
                "reason": reason,
                "leaked_info": leaked_info
            })
        return sanitized

    def phase1_screening(self, readme_text, candidates, focus_leak_types=None):
        """阶段 2：结合项目背景初筛函数"""
        focus_leak_types = [str(x).strip() for x in (focus_leak_types or []) if str(x).strip()]
        if focus_leak_types:
            focus_hint = "、".join(focus_leak_types)
            user_focus_block = f"""
        # 用户补充关注的泄密类型:
        {focus_hint}
        说明：
        - 这是对默认敏感资产范围（密钥、Token、隐私、核心算法等）的补充关注，不是替代。
        - 在默认规则基础上，请优先保留与这些类型相关的函数。
            """
        else:
            user_focus_block = """
        # 用户补充关注的泄密类型:
        未提供（按默认敏感资产规则执行）
            """

        prompt = f"""
        # 项目背景 (README):
        {readme_text[:2000]}

        # 待审计函数列表 (由静态扫描发现存在执行流失衡):
        {json.dumps(candidates, indent=2)}

        {user_focus_block}

        # 任务:
        请基于项目背景，筛选出最可能处理敏感数据（如密钥、Token、隐私、核心算法）的函数。
        仅输出一个包含函数名的 JSON 数组，例如: ["func_a", "func_b"]
        """
        response = self.client.chat.completions.create(
            model="deepseek-chat",
            messages=[{"role": "system", "content": "你是一个安全审计助手。"},
                      {"role": "user", "content": prompt}]
        )
        # 简单提取 JSON 部分
        content = response.choices[0].message.content
        return json.loads(content[content.find("["):content.rfind("]")+1])

    def lookup_symbol(self, symbol_name, functions_data):
        """利用 Joern 协助查找宏、结构体或类型的定义"""
        if not symbol_name or str(symbol_name).strip() == "" or str(symbol_name).strip() in ["\"\"", "''"]:
            return "输入的符号名称无效或为空。"
            
        self._emit("info", f"      [AI Agent] 正在调用 Joern 查询符号定义: {symbol_name} ...")
        if not self.joern_agent:
            return "未启用 Joern Agent"

        try:
            definition_text = self.joern_agent.get_definition(symbol_name)
            if definition_text and "未能找到" not in definition_text:
                return f"找到符号 {symbol_name} 的定义:\n{definition_text}"
        except Exception as e:
            self._emit("error", f"Joern 查询异常: {e}")
            pass

        return f"未找到符号 {symbol_name} 的合适调用位置或定义。"

    def phase2_batch_deep_audit(self, functions_data, src_dir, allowed_attack_types=None):
        """阶段 3：带有符号追踪工具的 AI Agent 深度分析侧信道漏洞"""
        allowed_attack_types = allowed_attack_types or []
        allowed_text = "、".join(allowed_attack_types) if allowed_attack_types else "未指定"
        allowed_with_none = allowed_attack_types + ["无"] if allowed_attack_types else ["无"]
        function_allowed_map = self._build_function_allowed_attack_map(functions_data, allowed_attack_types)
        prompt = f"""
        请深度分析以下函数的源码。这些函数已被证实底层存在逻辑分支执行时间/计算量不平衡。

        # 本次全局攻击类型白名单:
        {allowed_text}
        你必须严格在白名单中选择攻击类型；若无法确认或不匹配，必须输出 "无"。
        禁止输出白名单之外的类型（例如未在白名单中的 Timing Attack、Cache-based 等）。
        
        # 待审计函数列表:
        {json.dumps(functions_data, indent=2)}

        # 函数级模板约束（最重要，必须遵守）:
        - 每个函数都带有 detector_hints.attack_types，它表示静态检测已命中的漏洞模板。
        - 你只能在该函数命中的模板里给出 attack_type；如果你推理出其他类型，也必须输出 "无"。
        - 如果 detector_hints.attack_types 为空，也必须输出 "无"。
        - 绝不允许“函数命中模板=A，但输出类型=B”的前后不一致结论。

        # 模板判定规则（兼容静态模板设计）:
        1) spectre_v1:
           - 重点看条件分支（边界检查/条件检查）后的投机执行窗口。
           - 若出现“参数可控数据进入地址计算/访存”或“秘密相关数据进入分支条件”的组合，应优先判为 spectre_v1。
           - 仅有 select/cmov 风格且无条件分支时，不应轻易判为 spectre_v1。
        2) spectre_v2:
           - 重点看间接调用/间接分支（函数指针、虚函数分发、indirectbr、内联汇编间接跳转）造成的可投机执行路径。
           - 若没有该类触发链，不应判为 spectre_v2。
        3) spectre_v4:
           - 重点看 Store Buffer 导致的旧值读取：Store -> 紧邻的 Load -> 依赖该值的地址计算/访存。
           - 必须考虑寄存器免疫（register asm 强制寄存器不走内存）与时间窗口（间隔过长则旧值消散）。
           - 对索引掩码不能直接当作安全结论，需按旧值路径推演是否仍可形成泄露闭环。
        4) spectre_v5:
           - 重点看 RSB/ret2spec 语境：大量 call/ret 的训练或栈填充路径 + 受害函数中的条件检查与秘密索引访存。
           - 若仅有普通边界检查访存而无任何 RSB 上下文线索，不应轻易判为 spectre_v5。

        # 审计要求:
        1. 对于每个函数，请判断其是否受秘密数据控制，以及可能受到的侧信道攻击。
        2. 【重点】遇到不清楚的结构体或宏,如果会影响判断，可以调用工具 `lookup_symbol` 去查询它在项目中的源代码定义，不要自己猜测！
        3. 请最终严格以 JSON 数组格式返回结果，每个元素包含以下字段：
        - "func_name": 函数名
        - "attack_type": 只能从该函数的 detector_hints.attack_types 或 "无" 中选择（全局上界为 {allowed_with_none}）
        - "reason": 理由（请结合你查询到的符号定义，给出确切因为什么字段或宏导致的物理泄露）
        - "leaked_info": 泄露的信息是什么（如 密钥、签名状态、私钥成员等，如果没有则填 "无"）
        
        当你通过多次调用工具获得充分证据后，再输出最终的 JSON 数组结论。不要包含其他多余的文本。
        """
        
        messages = [{"role": "system", "content": "你是一个处理器安全与密码学审计专家。"},
                    {"role": "user", "content": prompt}]
        
        tools = [
            {
                "type": "function",
                "function": {
                    "name": "lookup_symbol",
                    "description": "这是你在当前项目中搜索符号定义的工具。如果有多个未知类型，可并发调用本工具多次，提高搜索效率",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "symbol_name": {
                                "type": "string",
                                "description": "要查询的符号名称，例如 'IS_SIG'"
                            }
                        },
                        "required": ["symbol_name"]
                    }
                }
            }
        ]

        # Agent 核心循环：支持多轮思考和工具调用
        max_turns = 5
        self._emit("info", "      [AI Agent] 开始多轮思考循环")
        for i in range(max_turns):
            self._emit("agent_step", f"第 {i+1} 轮思考开始")
            response = self.client.chat.completions.create(
                model="deepseek-chat",
                messages=messages,
                tools=tools
            )
            msg = response.choices[0].message
            
            # 如果 AI 决定不调用工具，直接给出结果
            if not msg.tool_calls:
                content = msg.content
                self._emit("agent_finish", "由于没有工具调用，得出结论:\n" + content[:500] + ("..." if len(content)>500 else ""))
                try:
                    reports = self._parse_json_array(content)
                    if not reports:
                        raise ValueError("模型未返回可解析的 JSON 数组")
                    return self._sanitize_audit_results(reports, allowed_attack_types, function_allowed_map)
                except Exception as e:
                    self._emit("warning", f"JSON 解析失败，尝试进行一次强制 JSON 纠偏: {e}")
                    messages.append({"role": "assistant", "content": content or ""})
                    messages.append({
                        "role": "user",
                        "content": (
                            "请仅输出严格合法的 JSON 数组，不要任何解释文字、不要 markdown 代码块。"
                            "数组元素字段必须为 func_name/attack_type/reason/leaked_info。"
                        ),
                    })
                    retry = self.client.chat.completions.create(
                        model="deepseek-chat",
                        messages=messages
                    )
                    retry_content = retry.choices[0].message.content
                    try:
                        retry_reports = self._parse_json_array(retry_content)
                        return self._sanitize_audit_results(retry_reports, allowed_attack_types, function_allowed_map)
                    except Exception as e2:
                        self._emit("error", f"JSON 二次纠偏仍失败: {e2}\n原始内容: {retry_content}")
                        return []
            
            # 如果 AI 调用了工具，执行工具并将结果返回给 AI
            messages.append(msg) # 记录 AI 的请求
            for tool_call in msg.tool_calls:
                self._emit("tool_call", f"AI 决定调用工具: {tool_call.function.name} (参数: {tool_call.function.arguments})")
                if tool_call.function.name == "lookup_symbol":
                    try:
                        args = json.loads(tool_call.function.arguments)
                        symbol_name = args.get("symbol_name", "")
                        tool_result = self.lookup_symbol(symbol_name, functions_data)
                        
                    except Exception as e:
                        tool_result = f"工具调用失败: {str(e)}"
                        self._emit("error", tool_result)
                    
                    messages.append({
                        "role": "tool",
                        "tool_call_id": tool_call.id,
                        "content": str(tool_result)[:3000] # 适度截断
                    })
        
        # 超过最大轮次，强制要求出结果
        messages.append({
            "role": "user",
            "content": "已达到最大思考深度，请立即根据已知信息输出最终的 JSON 数组结论。"
        })
        response = self.client.chat.completions.create(
            model="deepseek-chat",
            messages=messages
        )
        content = response.choices[0].message.content
        try:
            reports = self._parse_json_array(content)
            return self._sanitize_audit_results(reports, allowed_attack_types, function_allowed_map)
        except Exception as e:
            print(f"JSON 解析失败: {e}\n原始内容: {content}")
            return []

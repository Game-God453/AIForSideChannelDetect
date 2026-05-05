# 侧信道漏洞审计平台 (Backend-to-Frontend) 接口集成文档

本文档描述了如何与后端的漏洞分析引起后端进行对接。后端使用基于文件上传的异步队列体系与 Server-Sent Events (SSE) 维持数据状态的实时更新，能够为前端提供沉浸式的数据展示支持。

---

## 1. 提交审计任务 API

上传 C/C++ 待测项目压缩包并触发后端引擎分配任务。

*   **URL**: `/upload`
*   **Method**: `POST`
*   **Content-Type**: `multipart/form-data`

### 请求参数 (Form-Data)

| 参数名 | 类型 | 是否必填 | 描述 |
| :--- | :--- | :--- | :--- |
| `file` | File | **是** | 待测项目的 ZIP 压缩包 (标准 `.zip` 格式)。后端将自动在一级目录检索可配置及重编译的构建文件。 |
| `target_bin` | String | 否 | 指定用于提取位代码的目标二进制文件名 (如 `gpg`)。如果不传或为空，后端会自动寻找编译产物中体积最大的二进制文件进行分析。 |
| `detectors` | String | 否 | 指定运行的检测器。可选值有 `"spectre_v1"`, `"spectre_v2"`, `"spectre_v4"`, `"spectre_v5"`, `"flush_reload_branch"`, `"prime_probe_array"`。如需同时使用多个，请用**英文逗号**隔开。若**不传此参数或传入空字符串**，则后端默认开启全部检测。 |
| `enable_phase3_screening` | String/Boolean | 否 | 是否启用阶段 3（AI 语义初筛）。默认 `true`。传 `false`（或 `0/no/off`）时跳过阶段 3，直接将阶段 2 的候选函数送入阶段 4 深度审计。建议前端用开关按钮控制此参数。 |
| `phase3_focus_leak_types` | String | 否 | 阶段 3 的用户补充关注泄密类型，使用**英文逗号**分隔（如 `密钥泄漏,算法泄漏,身份令牌泄漏`）。该字段仅在 `enable_phase3_screening=true` 时生效；若不传或为空，则沿用阶段 3 默认关注范围。 |
| `flush_reload_mode` | String | 否 | `flush_reload_branch` 检测器模式单选。可选值：`"strict"`（默认严格，等价于 `SC_FLUSH_RELAXED=0` 且 `SC_FLUSH_STRICT_ENHANCED=0`）、`"relaxed"`、`"strict_enhanced"`。建议前端提供三选一单选框，仅在包含 `flush_reload_branch` 时启用。 |

### 返回响应

**Status Code**: `200 OK`
**Content-Type**: `application/json`

```json
{
  "task_id": "8aebc61f-9965-44a2-b1fc-fc168de27dee",
  "message": "Project uploaded and analysis started."
}
```

> ⚠️ **提示**：拿到此 `task_id` 后，立即开启 SSE 长连接订阅数据，否则可能会漏掉部分前期的准备日志。

---

## 2. 分析状态与大屏数据实时订阅 API (SSE)

连接后端的实时消息总线。这是一个持久的单工（服务器到客户端）长连接，允许前端在不同的分析生命周期中获取非常详尽的可视化数据，展示 AI 的工作思考流以及静态分析报表。

*   **URL**: `/stream/<task_id>`
*   **Method**: `GET`
*   **Content-Type**: `text/event-stream; charset=utf-8`

### 如何在前端接收数据？

本接口采用了**标准命名空间划分（Named Events）**。前端只需要通过原生的 `EventSource` 按频道挂载监听方法即可，无需手动分发大段的 `switch` 逻辑。

```javascript
// 假设已拿到 task_id
const sse = new EventSource(`http://后端IP地址:5000/stream/${task_id}`);

// 示例：只监听特定业务事件的数据更新
sse.addEventListener("candidates", (event) => {
    // e.data 结构一定为一个符合契约的 JSON 字符串
    const payload = JSON.parse(event.data);
    console.log("需要填入表格的数据池：", payload.data);
});
```

### 全局载荷结构标准

无论订阅哪种特定的频道事件，得到的 `event.data` 都会遵循统一的 JSON 包装外壳：
```json
{
    "stage": "频道事件的名称",
    "message": "一条人类可读的当前状态总结文字（可用来在终端模拟器里刷新）",
    "data": "具体的结构化业务数据 (当频道不需要数据时此字段可能为 null)"
}
```

---

### 事件频道字典 (Event Channel Types)

前端可以根据自身的 UI 模块需要，监听以下特定的频道字符串：

#### 🔧 系统与控制台组件
用于驱动你在前台展示类似“命令行终端”跑代码的黑客效果。
*   `start`: 刚触发时的欢迎指令。
*   `info`: 后端发生某些信息推进时（如在找某个文件、抽取行号映射等），普通颜色日志。
*   `warning`: 黄色的警告信息（如某个工具未能启动导致回退）。
*   `error`: 红色的阻断/致命错误，表示流程挂了。
*   `phase_0` 到 `phase_4`: 当系统完成大生命周期的切换时跳变。`message` 里会带上大标题，如 `"[>>> 阶段 2: 静态初步分析]"`。

#### 📊 报表与图表组件
用于在前端渲染多维数据表格及可视化风险图表。
*   `candidates`: **静态发现的高危函数原始池**
    *   **何时触发**: 阶段 2 触发。
    *   **payload.data 结构**: 数组 `[{ "name": "rsa_sign", "args": [...], "pattern": "flush+reload", "detector": "flush_reload_branch", "imbalance": 480 }, ...]`
*   `shortlist`: **经大模型二次过滤核心后剩下的真实名单**
    *   **何时触发**: 阶段 3 触发。
    *   **payload.data 结构**: 纯字符串数组 `["rsa_sign", "decrypt_key"]`
*   `audit_reports`: **深层审查模块初步吐出的局部 JSON**
    *   **何时触发**: 阶段 4 单批次完成后触发。包含受害者资产字段，结构类似 `[{"func_name": "x", "attack_type": "x", "leaked_info": "私钥", "reason": "xx"}]`

#### 🧠 AI 思维活动组件（✨ 高光展示点）
用于大屏的侧边栏、让观众直接看到后端 AI 是如何模拟研究员查代码上下文做推导的。
*   `agent_step`: AI 声明刚进入第 N 轮的底层思考分析循环。
*   `tool_call`: AI 发现光看函数不明白，决定停靠思考并调用“外部静态查找工具”。`message` 会带有它请求的目标：如 _"AI 决定调用工具 (参数: {"symbol_name": "MPI"})"_。
*   `tool_result`: 外部代码解析器返回长段代码交还给 AI。`message` 内容较长，包裹了目标查询结构的源码声明。

#### 🏁 完结信号组件
*   `final_report`: **终定汇总**
    *   **何时触发**: 最后所有工作完毕后输出总结。
    *   **payload.data 结构**: `{ "content": "这里是一大段纯文本格式的总报告..." }`
*   `finished`: **生命周期彻底切断**
    *   **含义**: 收到此信号后建议调用 `sse.close()` 销毁长连接并提示用户“全部检查正常结束”。

import os
import zipfile
import uuid
import threading
import queue
import time
import json
from flask import Flask, request, jsonify, Response
from flask_cors import CORS
from core import orchestrator

app = Flask(__name__)
CORS(app)

UPLOAD_DIR = "/tmp/side_channel_uploads"
OUTPUT_DIR = "/tmp/side_channel_outputs"
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Store queues for SSE
task_queues = {}

def notification_callback(task_id, stage, message, data=None):
    if task_id in task_queues:
        task_queues[task_id].put({
            "stage": stage,
            "message": message,
            "data": data
        })

def _normalize_flush_reload_mode(mode_raw):
    mode = str(mode_raw or "").strip().lower()
    if mode in ("relaxed", "strict_enhanced", "strict"):
        return mode
    return ""

def run_analysis_task(task_id, project_dir, target_bin="", detectors=None, enable_phase3_screening=True, phase3_focus_leak_types=None, flush_reload_mode=""):
    output_dir = os.path.join(OUTPUT_DIR, task_id)
    os.makedirs(output_dir, exist_ok=True)
    
    def emit(stage, message, data=None):
        notification_callback(task_id, stage, message, data)

    try:
        emit("start", "开始分析任务", {"project_name": os.path.basename(project_dir)})
        orchestrator.run_analysis(
            project_dir=project_dir,
            output_dir=output_dir,
            target_bin=target_bin,
            api_key=os.environ.get("DEEPSEEK_API_KEY", "sk-29887bdee44541e9a8ec03f2f2df5106"),
            detectors=detectors,
            force_recompile=True,
            enable_phase3_screening=enable_phase3_screening,
            phase3_focus_leak_types=phase3_focus_leak_types,
            flush_reload_mode=flush_reload_mode,
            emit_callback=emit
        )
        emit("complete", "分析任务完成")
    except Exception as e:
        emit("error", f"分析失败: {str(e)}")
    finally:
        # Send a sentinel value to indicate completion
        import shutil
        task_upload_dir = os.path.join(UPLOAD_DIR, task_id)
        if os.path.exists(task_upload_dir):
            shutil.rmtree(task_upload_dir, ignore_errors=True)
            
        if task_id in task_queues:
            task_queues[task_id].put("DONE")

@app.route("/", methods=["GET"])
def index():
    return "<h1>Hello! Side-Channel Analysis Backend is running!</h1><p>The connection is successful from your device.</p>"

@app.route('/upload', methods=['POST'])
def upload_project():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    target_bin = request.form.get("target_bin", "")
    detectors_str = request.form.get("detectors", "")
    detectors = [d.strip() for d in detectors_str.split(',')] if detectors_str else None
    enable_phase3_raw = str(request.form.get("enable_phase3_screening", "true")).strip().lower()
    enable_phase3_screening = enable_phase3_raw not in ("0", "false", "no", "off")
    phase3_focus_raw = str(request.form.get("phase3_focus_leak_types", "")).strip()
    phase3_focus_leak_types = [x.strip() for x in phase3_focus_raw.split(",") if x.strip()]
    flush_reload_mode = _normalize_flush_reload_mode(request.form.get("flush_reload_mode", ""))

    task_id = str(uuid.uuid4())
    task_dir = os.path.join(UPLOAD_DIR, task_id)
    os.makedirs(task_dir, exist_ok=True)
    
    zip_path = os.path.join(task_dir, file.filename)
    file.save(zip_path)

    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(task_dir)
            
        # 如果解压出来只有单独一个文件夹，将项目目录指向那个文件夹
        extracted_items = os.listdir(task_dir)
        project_dir = task_dir
        if len(extracted_items) == 2 and file.filename in extracted_items:
            for item in extracted_items:
                if item != file.filename and os.path.isdir(os.path.join(task_dir, item)):
                    project_dir = os.path.join(task_dir, item)
                    break
    except Exception as e:
        return jsonify({"error": f"Failed to extract zip: {str(e)}"}), 400

    # Start task
    task_queues[task_id] = queue.Queue()
    thread = threading.Thread(
        target=run_analysis_task,
        args=(task_id, project_dir, target_bin, detectors, enable_phase3_screening, phase3_focus_leak_types, flush_reload_mode)
    )
    thread.daemon = True
    thread.start()

    return jsonify({"task_id": task_id, "message": "Project uploaded and analysis started."})

@app.route('/stream/<task_id>')
def stream_status(task_id):
    if task_id not in task_queues:
        return jsonify({"error": "Task ID not found"}), 404

    def event_stream():
        q = task_queues[task_id]
        while True:
            msg = q.get()
            if msg == "DONE":
                yield f"event: finished\ndata: {json.dumps({'message': 'Process closed'})}\n\n"
                break
            
            # 使用 SSE 原生的 event 字段做命名空间
            stage_name = msg.get("stage", "message")
            yield f"event: {stage_name}\ndata: {json.dumps(msg, ensure_ascii=False)}\n\n"

    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

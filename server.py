import os
import zipfile
import uuid
import threading
import queue
import time
import json
from flask import Flask, request, jsonify, Response
from flask_cors import CORS
import orchestrator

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

def run_analysis_task(task_id, project_dir):
    output_dir = os.path.join(OUTPUT_DIR, task_id)
    os.makedirs(output_dir, exist_ok=True)
    
    def emit(stage, message, data=None):
        notification_callback(task_id, stage, message, data)

    try:
        emit("start", "开始分析任务", {"project_dir": project_dir})
        # Note: We need to modify orchestrator to accept the emit callback
        orchestrator.run_analysis(
            project_dir=project_dir,
            output_dir=output_dir,
            target_bin="",
            api_key=os.environ.get("DEEPSEEK_API_KEY", "sk-29887bdee44541e9a8ec03f2f2df5106"),
            detectors=None,
            force_recompile=True,
            emit_callback=emit
        )
        emit("complete", "分析任务完成")
    except Exception as e:
        emit("error", f"分析失败: {str(e)}")
    finally:
        # Send a sentinel value to indicate completion
        if task_id in task_queues:
            task_queues[task_id].put("DONE")

@app.route('/upload', methods=['POST'])
def upload_project():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    task_id = str(uuid.uuid4())
    task_dir = os.path.join(UPLOAD_DIR, task_id)
    os.makedirs(task_dir, exist_ok=True)
    
    zip_path = os.path.join(task_dir, file.filename)
    file.save(zip_path)

    try:
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            zip_ref.extractall(task_dir)
    except Exception as e:
        return jsonify({"error": f"Failed to extract zip: {str(e)}"}), 400

    # Start task
    task_queues[task_id] = queue.Queue()
    thread = threading.Thread(target=run_analysis_task, args=(task_id, task_dir))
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
                yield f"data: {json.dumps({'stage': 'finished', 'message': 'Process closed'})}\n\n"
                break
            # SSE format
            yield f"data: {json.dumps(msg, ensure_ascii=False)}\n\n"

    return Response(event_stream(), mimetype="text/event-stream")

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)

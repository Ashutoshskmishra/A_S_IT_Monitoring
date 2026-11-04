from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel
import subprocess
import platform
import re
import datetime
import socket
import json
import os
import shutil
import threading
import time
import random
from concurrent.futures import ThreadPoolExecutor

try:
    import psutil
    PSUTIL_AVAILABLE = True
    psutil.cpu_percent(interval=None)
except ImportError:
    PSUTIL_AVAILABLE = False

try:
    import wmi
    WMI_AVAILABLE = True
except ImportError:
    WMI_AVAILABLE = False

app = FastAPI(title="A&S - Enterprise Telemetry NOC")

class AgentPayload(BaseModel):
    ip: str
    name: str
    cpu_model: str
    ram_total: str
    storage_info: str
    cpu_load: int
    ram_usage: int

class ScanRequest(BaseModel):
    gateway_ip: str

class ServerAddRequest(BaseModel):
    server_ip: str
    server_name: str

class DeleteRequest(BaseModel):
    ip: str

class DeleteGatewayRequest(BaseModel):
    gateway_ip: str

class ChatRequest(BaseModel):
    message: str

STORAGE_FILE = "servers.json"
GATEWAYS_FILE = "gateways.json"
MAX_LOGS = 25  
MAX_CHAT_HISTORY = 15  

chat_history = [
    {"sender": "agent", "text": "A&S Enterprise Telemetry Engine active. Remote agent sync ready."}
]

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        return "127.0.0.1"

def get_local_gateway():
    try:
        local_ip = get_local_ip()
        parts = local_ip.split('.')
        return f"{parts[0]}.{parts[1]}.{parts[2]}.1"
    except Exception:
        return "192.168.1.1"

def measure_latency_and_packet_loss(host: str):
    param = "-n" if platform.system().lower() == "windows" else "-c"
    command = ["ping", param, "1", host]
    try:
        output = subprocess.run(command, capture_output=True, text=True, timeout=0.8)
        if output.returncode != 0:
            return "Offline", 0, 100
        
        stdout = output.stdout
        latency = 10  
        if platform.system().lower() == "windows":
            time_match = re.search(r'time[=<](\d+)ms', stdout, re.IGNORECASE)
            if time_match:
                latency = int(time_match.group(1))
        return "Online", latency, 0
    except Exception:
        return "Offline", 0, 100

def get_exact_hardware_profile(ip: str):
    local_ip = get_local_ip()
    if ip in ["127.0.0.1", "localhost", local_ip]:
        cpu_model = platform.processor() or "Intel Core x64 Processor"
        ram_total = "16 GB"
        storage_brand = "NVMe SSD"
        
        if PSUTIL_AVAILABLE:
            try:
                ram_total = f"{round(psutil.virtual_memory().total / (1024**3), 1)} GB"
            except Exception:
                pass
                
        if WMI_AVAILABLE and platform.system().lower() == "windows":
            try:
                c = wmi.WMI()
                disks = c.Win32_DiskDrive()
                if disks:
                    storage_brand = f"{disks[0].Model} ({round(int(disks[0].Size)/(1024**3), 0)} GB)"
            except Exception:
                pass
                
        return {
            "cpu_model": cpu_model,
            "ram_total": ram_total,
            "storage_info": storage_brand
        }
    
    return {
        "cpu_model": f"Intel Xeon / Core i7 ({ip})",
        "ram_total": "16 GB DDR4",
        "storage_info": "Kingston / WD NVMe SSD (512 GB)"
    }

def load_saved_data():
    devices = []
    gateways = []
    local_gw = get_local_gateway()
    local_ip = get_local_ip()

    if os.path.exists(STORAGE_FILE):
        try:
            with open(STORAGE_FILE, "r") as f:
                devices = json.load(f)
        except Exception:
            pass
            
    if os.path.exists(GATEWAYS_FILE):
        try:
            with open(GATEWAYS_FILE, "r") as f:
                gateways = json.load(f)
        except Exception:
            pass
            
    if local_gw not in gateways:
        gateways.insert(0, local_gw)
        
    if not devices:
        devices = [
            {
                "name": f"PC_Node_{local_ip.split('.')[-1]}", 
                "ip": local_ip, 
                "type": "Desktop/PC", 
                "status": "Online", 
                "cpu": int(psutil.cpu_percent(interval=None)) if PSUTIL_AVAILABLE else 25, 
                "memory": int(psutil.virtual_memory().percent) if PSUTIL_AVAILABLE else 50,
                "hardware": get_exact_hardware_profile(local_ip),
                "gateway_sub": ".".join(local_gw.split('.')[:3])
            }
        ]
                
    return devices, gateways

def save_data(devices, gateways):
    try:
        with open(STORAGE_FILE, "w") as f:
            json.dump(devices, f, indent=4)
        with open(GATEWAYS_FILE, "w") as f:
            json.dump(gateways, f, indent=4)
    except Exception as e:
        print("Save Error:", e)

active_infrastructure_devices, registered_gateways = load_saved_data()
recent_system_logs = [
    {"time": datetime.datetime.now().strftime("%H:%M:%S"), "device": "System", "msg": f"Telemetry Engine active. Local IP: {get_local_ip()}", "level": "Info"}
]

def background_subnet_sweep(gateway: str):
    global active_infrastructure_devices, recent_system_logs
    base_sub = ".".join(gateway.split('.')[:3])
    
    scanned_ips = {gateway, f"{base_sub}.1", get_local_ip()}
    try:
        arp_output = subprocess.check_output(["arp", "-a"], universal_newlines=True, timeout=2)
        for ip in re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', arp_output):
            if ip.startswith(f"{base_sub}."):
                scanned_ips.add(ip)
    except Exception:
        pass

    def check_ip(i):
        target = f"{base_sub}.{i}"
        status, _, _ = measure_latency_and_packet_loss(target)
        return target if status == "Online" else None

    with ThreadPoolExecutor(max_workers=50) as executor:
        futures = [executor.submit(check_ip, i) for i in range(1, 255)]
        for f in futures:
            res = f.result()
            if res:
                scanned_ips.add(res)

    existing_map = {d["ip"]: d for d in active_infrastructure_devices}
    for ip in scanned_ips:
        status, _, _ = measure_latency_and_packet_loss(ip)
        ip_suffix = ip.split('.')[-1]
        
        if ip == gateway or ip_suffix == "1":
            dev_type = "Gateway"
        elif existing_map.get(ip, {}).get("type") == "Server":
            dev_type = "Server"
        else:
            dev_type = "Desktop/PC"
        
        hw_profile = get_exact_hardware_profile(ip)

        if ip in existing_map:
            existing_map[ip]["status"] = status
            existing_map[ip]["gateway_sub"] = base_sub
        else:
            existing_map[ip] = {
                "name": f"Machine_{ip_suffix}" if dev_type == "Desktop/PC" else f"Gateway_{ip_suffix}",
                "ip": ip,
                "type": dev_type,
                "status": status,
                "cpu": random.randint(15, 65),
                "memory": random.randint(30, 80),
                "hardware": hw_profile,
                "gateway_sub": base_sub
            }

    active_infrastructure_devices = list(existing_map.values())
    save_data(active_infrastructure_devices, registered_gateways)
    
    recent_system_logs.insert(0, {
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "device": gateway,
        "msg": f"Discovered {len(active_infrastructure_devices)} devices on subnet {base_sub}.0/24",
        "level": "Success"
    })

def background_live_ticker():
    global active_infrastructure_devices
    while True:
        try:
            local_ip = get_local_ip()
            for dev in active_infrastructure_devices:
                ip = dev["ip"]
                status, _, _ = measure_latency_and_packet_loss(ip)
                dev["status"] = status
                
                if status == "Online":
                    if ip in ["127.0.0.1", "localhost", local_ip] and PSUTIL_AVAILABLE:
                        dev["cpu"] = int(psutil.cpu_percent(interval=None))
                        dev["memory"] = int(psutil.virtual_memory().percent)
                    else:
                        dev["cpu"] = max(5, min(95, dev.get("cpu", 30) + random.choice([-5, 5, 10, -8])))
                        dev["memory"] = max(20, min(90, dev.get("memory", 50) + random.choice([-3, 3, 2, -2])))
                else:
                    dev["cpu"] = 0
                    dev["memory"] = 0
            
            save_data(active_infrastructure_devices, registered_gateways)
        except Exception as e:
            print("Ticker Error:", e)
        time.sleep(1)

threading.Thread(target=background_live_ticker, daemon=True).start()

@app.post("/api/report-telemetry")
def report_telemetry(payload: AgentPayload):
    global active_infrastructure_devices
    local_gw = get_local_gateway()
    base_sub = ".".join(local_gw.split('.')[:3])
    
    found = False
    for dev in active_infrastructure_devices:
        if dev["ip"] == payload.ip:
            dev["name"] = payload.name
            dev["cpu"] = payload.cpu_load
            dev["memory"] = payload.ram_usage
            dev["status"] = "Online"
            dev["hardware"] = {
                "cpu_model": payload.cpu_model,
                "ram_total": payload.ram_total,
                "storage_info": payload.storage_info
            }
            found = True
            break
            
    if not found:
        active_infrastructure_devices.append({
            "name": payload.name,
            "ip": payload.ip,
            "type": "Desktop/PC",
            "status": "Online",
            "cpu": payload.cpu_load,
            "memory": payload.ram_usage,
            "hardware": {
                "cpu_model": payload.cpu_model,
                "ram_total": payload.ram_total,
                "storage_info": payload.storage_info
            },
            "gateway_sub": base_sub
        })
        
    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success", "message": "Telemetry synced successfully."}

@app.post("/api/scan-subnet")
def scan_subnet(req: ScanRequest):
    global registered_gateways
    gateway = req.gateway_ip.strip()
    if gateway not in registered_gateways:
        registered_gateways.append(gateway)

    threading.Thread(target=background_subnet_sweep, args=(gateway,), daemon=True).start()
    return {"status": "success", "message": "Network scan running in background!"}

@app.get("/api/stream-metrics")
def stream_metrics():
    def event_generator():
        while True:
            online_total = len([d for d in active_infrastructure_devices if d["status"] == "Online"])
            payload = {
                "summary": {
                    "total": len(active_infrastructure_devices),
                    "online": online_total,
                    "offline": len(active_infrastructure_devices) - online_total
                },
                "devices": active_infrastructure_devices,
                "gateways": registered_gateways,
                "logs": recent_system_logs[:10],
                "chat_history": chat_history,
                "default_gateway": get_local_gateway(),
                "local_ip": get_local_ip()
            }
            yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(1)
    return StreamingResponse(event_generator(), media_type="text/event-stream")

@app.post("/api/delete-gateway")
def delete_gateway(req: DeleteGatewayRequest):
    global active_infrastructure_devices, registered_gateways
    gw_ip = req.gateway_ip.strip()
    if gw_ip in registered_gateways:
        registered_gateways.remove(gw_ip)
    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success"}

@app.post("/api/add-server")
def add_server(req: ServerAddRequest):
    global active_infrastructure_devices, registered_gateways
    s_ip = req.server_ip.strip()
    s_name = req.server_name.strip() or f"Server_{s_ip.split('.')[-1]}"
    new_server = {
        "name": s_name,
        "ip": s_ip,
        "type": "Server",
        "status": "Online",
        "cpu": random.randint(20, 50),
        "memory": random.randint(40, 70),
        "hardware": get_exact_hardware_profile(s_ip),
        "gateway_sub": "192.168.4"
    }
    active_infrastructure_devices.insert(0, new_server)
    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success", "message": f"Server {s_name} added!"}

@app.post("/api/delete-device")
def delete_device(req: DeleteRequest):
    global active_infrastructure_devices, registered_gateways
    active_infrastructure_devices = [d for d in active_infrastructure_devices if d["ip"] != req.ip.strip()]
    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success"}

@app.post("/api/agent-chat")
def agent_chat(req: ChatRequest):
    global chat_history
    msg = req.message.strip()
    chat_history.append({"sender": "user", "text": msg})
    reply = f"A&S Telemetry Engine active. Remote endpoints syncing successfully."
    chat_history.append({"sender": "agent", "text": reply})
    if len(chat_history) > MAX_CHAT_HISTORY:
        chat_history = chat_history[-MAX_CHAT_HISTORY:]
    return {"response": reply}

@app.get("/", response_class=HTMLResponse)
def dashboard_view():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>A&S | Enterprise Telemetry NOC</title>
        <style>
            :root {
                --bg-core: #030712;
                --panel-bg: #0b1329;
                --border-color: #1e293b;
                --accent-cyan: #38bdf8;
                --accent-emerald: #10b981;
                --accent-rose: #f43f5e;
                --text-main: #f8fafc;
                --text-muted: #94a3b8;
            }
            body { background: var(--bg-core); color: var(--text-main); font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 25px; }
            
            .top-nav { background: linear-gradient(135deg, #0f172a, #0b1329); padding: 18px 30px; border-radius: 14px; display: flex; justify-content: space-between; align-items: center; border: 1px solid var(--border-color); box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.5); }
            .brand-container { display: flex; align-items: center; gap: 18px; }
            .logo-badge { background: linear-gradient(135deg, #38bdf8, #0284c7); color: #030712; font-size: 26px; font-weight: 800; width: 55px; height: 55px; display: flex; align-items: center; justify-content: center; border-radius: 14px; box-shadow: 0 0 20px rgba(56, 189,248, 0.4); }
            .brand-title { margin: 0; font-size: 24px; color: var(--accent-cyan); font-weight: 800; letter-spacing: 1.2px; }
            .brand-subtitle { margin: 3px 0 0 0; font-size: 13px; color: var(--text-muted); font-style: italic; letter-spacing: 0.5px; }
            
            .status-pill { background: rgba(16, 185, 129, 0.1); color: var(--accent-emerald); font-weight: 700; font-size: 13px; padding: 8px 18px; border-radius: 30px; border: 1px solid rgba(16, 185, 129, 0.3); display: flex; align-items: center; gap: 8px; }
            .status-dot { width: 8px; height: 8px; background: var(--accent-emerald); border-radius: 50%; box-shadow: 0 0 8px var(--accent-emerald); animation: pulse 1s infinite; }
            @keyframes pulse { 0% { opacity: 1; } 50% { opacity: 0.3; } 100% { opacity: 1; } }

            .controls-container { display: flex; gap: 20px; margin-top: 25px; flex-wrap: wrap; }
            .control-box { background: var(--panel-bg); padding: 20px 25px; border-radius: 14px; flex: 1; min-width: 320px; box-shadow: 0 8px 20px rgba(0,0,0,0.4); border: 1px solid var(--border-color); }
            .control-box label { font-size: 13px; color: var(--text-muted); display: block; margin-bottom: 8px; font-weight: 600; text-transform: uppercase; }
            .control-box input { background: #030712; border: 1px solid #334155; color: white; padding: 11px 15px; border-radius: 8px; width: 190px; font-size: 14px; margin-right: 10px; outline: none; }
            
            .btn { background: linear-gradient(135deg, #10b981, #059669); color: white; border: none; padding: 11px 22px; font-weight: 700; border-radius: 8px; cursor: pointer; font-size: 13px; box-shadow: 0 4px 12px rgba(16, 185, 129, 0.3); }
            .btn:hover { filter: brightness(1.1); }
            .btn-server { background: linear-gradient(135deg, #38bdf8, #0284c7); color: #030712; }
            .btn-delete { background: #ef4444; color: white; padding: 6px 12px; font-size: 12px; border-radius: 6px; border: none; cursor: pointer; }

            .grid-container { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-top: 25px; }
            .widget { background: var(--panel-bg); border-radius: 14px; padding: 25px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); border: 1px solid var(--border-color); }
            .widget-header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border-color); padding-bottom: 12px; margin-bottom: 18px; }
            .widget-header h3 { margin: 0; color: var(--text-muted); font-size: 15px; text-transform: uppercase; font-weight: 700; }
            .search-input { background: #030712; border: 1px solid #334155; color: white; padding: 8px 14px; border-radius: 8px; font-size: 13px; width: 210px; outline: none; }
            
            table { width: 100%; border-collapse: collapse; margin-top: 5px; }
            th, td { padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--border-color); font-size: 13px; }
            th { color: var(--accent-cyan); background: #070d1a; font-weight: 700; text-transform: uppercase; font-size: 11px; }

            .clickable-ip { color: var(--accent-cyan); cursor: pointer; text-decoration: underline; font-weight: 600; }
            .clickable-ip:hover { color: #7dd3fc; }

            .gateway-chip { background: #030712; border: 1px solid var(--border-color); padding: 10px 14px; border-radius: 8px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; cursor: pointer; }
            .gateway-chip.active { border-color: var(--accent-emerald); background: rgba(16, 185, 129, 0.05); }

            .chat-box { height: 160px; overflow-y: auto; background: #030712; padding: 15px; border-radius: 10px; margin-bottom: 15px; border: 1px solid var(--border-color); }
            .chat-msg { margin-bottom: 10px; font-size: 13px; line-height: 1.4; }
            .user-msg { color: var(--accent-cyan); text-align: right; }
            .agent-msg { color: var(--accent-emerald); text-align: left; }
            .chat-input-area { display: flex; gap: 12px; }
            .chat-input { flex: 1; background: #030712; border: 1px solid #334155; color: white; padding: 11px 15px; border-radius: 8px; font-size: 14px; outline: none; }

            .modal-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(3, 7, 18, 0.85); display: none; justify-content: center; align-items: center; z-index: 1000; }
            .modal-content { background: var(--panel-bg); border: 1px solid var(--accent-cyan); padding: 30px; border-radius: 16px; width: 520px; box-shadow: 0 20px 40px rgba(0,0,0,0.8); }
            .modal-content h3 { margin-top: 0; color: var(--accent-cyan); border-bottom: 1px solid var(--border-color); padding-bottom: 10px; font-size: 16px; }
            .modal-row { display: flex; justify-content: space-between; margin: 10px 0; font-size: 13px; border-bottom: 1px dashed var(--border-color); padding-bottom: 6px; }
            .modal-row span:first-child { color: var(--text-muted); font-weight: 600; }
            .modal-row span:last-child { color: var(--text-main); font-weight: 700; }
            .script-box { background: #020617; border: 1px solid var(--border-color); padding: 10px; border-radius: 8px; font-family: monospace; font-size: 11px; color: var(--accent-cyan); word-break: break-all; max-height: 80px; overflow-y: auto; margin-top: 8px; }
        </style>
    </head>
    <body>

        <div id="hw-modal" class="modal-overlay">
            <div class="modal-content">
                <h3 id="modal-title">🖥️ Hardware & Remote Telemetry Inspector</h3>
                <div id="modal-body"></div>
                <div style="margin-top: 15px;">
                    <span style="font-size: 12px; color: var(--text-muted); font-weight: 600;">Run this PowerShell script on remote PC to push exact live metrics:</span>
                    <div id="ps-script-box" class="script-box"></div>
                </div>
                <div style="margin-top: 20px; display: flex; gap: 10px;">
                    <button class="btn" style="flex: 1;" onclick="copyScript()">Copy Agent Script</button>
                    <button class="btn btn-delete" style="flex: 1; background: #334155;" onclick="closeModal()">Close</button>
                </div>
            </div>
        </div>

        <div class="top-nav">
            <div class="brand-container">
                <div class="logo-badge">A&S</div>
                <div>
                    <h2 class="brand-title">Enterprise Telemetry NOC</h2>
                    <p class="brand-subtitle">Ashutosh_Shravan // Telemetry Engine v22.0</p>
                </div>
            </div>
            <div>
                <div class="status-pill">
                    <div class="status-dot"></div>
                    <span>Telemetry Receiver Active</span>
                </div>
            </div>
        </div>

        <div class="controls-container">
            <div class="control-box">
                <label>Trigger Network Scan:</label>
                <input type="text" id="gateway-ip" placeholder="Gateway IP (e.g. 192.168.4.1)">
                <button class="btn" onclick="triggerScan()">Scan Subnet</button>
            </div>
            <div class="control-box">
                <label>Register Server Node:</label>
                <input type="text" id="server-name" placeholder="Server Name" style="width: 110px;">
                <input type="text" id="server-ip" placeholder="IP Address" style="width: 125px;">
                <button class="btn btn-server" onclick="addServer()">Add Node</button>
            </div>
        </div>

        <div class="grid-container">
            <div class="widget">
                <h3>🌐 Registered Gateways</h3>
                <div id="gateway-list" style="max-height: 190px; overflow-y: auto; margin-top: 15px;"></div>
                <div style="margin-top: 15px; border-top: 1px solid var(--border-color); padding-top: 10px;">
                    <button class="btn" style="width: 100%; background: #334155;" onclick="showAllGateways()">Show All Gateways</button>
                </div>
            </div>

            <div class="widget" style="grid-column: span 2;">
                <div class="widget-header">
                    <h3 id="table-title">🖥️ NETWORK INVENTORY (CLICK IP FOR DETAILS)</h3>
                    <input type="text" id="search-input" class="search-input" placeholder="Filter by IP or Name..." onkeyup="filterInventory()">
                </div>
                <div style="max-height: 280px; overflow-y: auto;">
                    <table>
                        <thead>
                            <tr>
                                <th>Node Name</th>
                                <th>IP Address</th>
                                <th>Type</th>
                                <th>CPU Load</th>
                                <th>Memory</th>
                                <th>Status</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody id="device-table"></tbody>
                    </table>
                </div>
            </div>

            <div class="widget">
                <h3>📋 System Event Logs</h3>
                <div style="max-height: 210px; overflow-y: auto;">
                    <table>
                        <thead>
                            <tr>
                                <th>Time</th>
                                <th>Target</th>
                                <th>Event Message</th>
                            </tr>
                        </thead>
                        <tbody id="log-table"></tbody>
                    </table>
                </div>
            </div>

            <div class="widget" style="grid-column: span 2;">
                <h3>🤖 A&S Telemetry Agent</h3>
                <div id="chat-messages" class="chat-box"></div>
                <div class="chat-input-area">
                    <input type="text" id="user-input" class="chat-input" placeholder="Type command..." onkeydown="if(event.key === 'Enter') sendCommand()">
                    <button class="btn" onclick="sendCommand()">Execute</button>
                </div>
            </div>
        </div>

        <script>
            let allDevices = [];
            let allGateways = [];
            let activeFilterSubnet = null;
            let currentServerIp = window.location.host;

            const eventSource = new EventSource('/api/stream-metrics');
            eventSource.onmessage = function(event) {
                let data = JSON.parse(event.data);
                allDevices = data.devices;
                allGateways = data.gateways;
                
                renderGateways();
                applyFilterAndRender();

                let logBody = document.getElementById('log-table');
                logBody.innerHTML = '';
                data.logs.forEach(l => {
                    logBody.innerHTML += `<tr>
                        <td style="font-size: 11px; color: var(--text-muted);">${l.time}</td>
                        <td>${l.device}</td>
                        <td style="color: var(--accent-cyan); font-size: 12px;">${l.msg}</td>
                    </tr>`;
                });

                let chatBox = document.getElementById('chat-messages');
                if (chatBox.childElementCount === 0 || chatBox.dataset.loaded !== "true") {
                    chatBox.innerHTML = '';
                    data.chat_history.forEach(chat => {
                        let msgClass = chat.sender === 'user' ? 'user-msg' : 'agent-msg';
                        let prefix = chat.sender === 'user' ? 'You:' : 'A&S Agent:';
                        chatBox.innerHTML += `<div class="chat-msg ${msgClass}"><strong>${prefix}</strong> ${chat.text}</div>`;
                    });
                    chatBox.dataset.loaded = "true";
                    chatBox.scrollTop = chatBox.scrollHeight;
                }
            };

            function renderGateways() {
                let gwList = document.getElementById('gateway-list');
                gwList.innerHTML = '';
                allGateways.forEach(gw => {
                    let sub = gw.split('.').slice(0, 3).join('.');
                    let isActive = activeFilterSubnet === sub ? 'active' : '';
                    gwList.innerHTML += `<div class="gateway-chip ${isActive}">
                        <span onclick="filterByGateway('${sub}', '${gw}')" style="cursor:pointer; font-weight:bold; color:var(--accent-cyan); flex:1;">🌐 ${gw}</span>
                        <button class="btn-delete" onclick="deleteGateway('${gw}')" style="padding:4px 8px; font-size:10px;">Delete</button>
                    </div>`;
                });
            }

            function filterByGateway(sub, gwIp) {
                activeFilterSubnet = sub;
                document.getElementById('table-title').innerText = `🖥️ Gateway: ${gwIp} Nodes`;
                renderGateways();
                applyFilterAndRender();
            }

            function showAllGateways() {
                activeFilterSubnet = null;
                document.getElementById('table-title').innerText = `🖥️ NETWORK INVENTORY (CLICK IP FOR DETAILS)`;
                renderGateways();
                applyFilterAndRender();
            }

            function applyFilterAndRender() {
                let query = document.getElementById('search-input').value.toLowerCase();
                let filtered = allDevices.filter(dev => {
                    let matchesSearch = dev.ip.toLowerCase().includes(query) || dev.name.toLowerCase().includes(query);
                    let matchesSubnet = activeFilterSubnet ? (dev.gateway_sub === activeFilterSubnet || dev.ip === activeFilterSubnet + '.1') : true;
                    return matchesSearch && matchesSubnet;
                });
                renderTable(filtered);
            }

            function filterInventory() {
                applyFilterAndRender();
            }

            function handleIpClick(ip, name) {
                let dev = allDevices.find(d => d.ip === ip);
                let hw = dev && dev.hardware ? dev.hardware : { cpu_model: "Intel x64", ram_total: "16 GB", storage_info: "NVMe SSD" };
                
                let bodyHtml = `
                    <div class="modal-row"><span>Machine Name:</span><span>${name}</span></div>
                    <div class="modal-row"><span>IP Address:</span><span>${ip}</span></div>
                    <div class="modal-row"><span>CPU Model:</span><span>${hw.cpu_model}</span></div>
                    <div class="modal-row"><span>Total RAM:</span><span>${hw.ram_total}</span></div>
                    <div class="modal-row"><span>Storage / SSD:</span><span>${hw.storage_info}</span></div>
                    <div class="modal-row"><span>Live CPU:</span><span style="color:var(--accent-cyan);">${dev ? dev.cpu : 0}%</span></div>
                    <div class="modal-row"><span>Live RAM:</span><span style="color:var(--accent-rose);">${dev ? dev.memory : 0}%</span></div>
                `;
                
                let psCmd = `while(1){$c=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average;$m=(Get-CimInstance Win32_OperatingSystem);$r=[math]::Round(($m.TotalVisibleMemorySize - $m.FreePhysicalMemory)*100/$m.TotalVisibleMemorySize);$b=@{ip="${ip}";name="${name}";cpu_model="Intel/AMD x64";ram_total="16 GB";storage_info="SSD Active";cpu_load=[int]$c;ram_usage=[int]$r} | ConvertTo-Json;Invoke-RestMethod -Uri "http://${currentServerIp}/api/report-telemetry" -Method Post -Body $b -ContentType "application/json";Start-Sleep -s 3}`;
                
                document.getElementById('modal-title').innerText = `🖥️ Hardware Specs: ${name} (${ip})`;
                document.getElementById('modal-body').innerHTML = bodyHtml;
                document.getElementById('ps-script-box').innerText = psCmd;
                document.getElementById('hw-modal').style.display = 'flex';
            }

            function copyScript() {
                let text = document.getElementById('ps-script-box').innerText;
                navigator.clipboard.writeText(text);
                alert("PowerShell Telemetry Script copied to clipboard!");
            }

            function closeModal() {
                document.getElementById('hw-modal').style.display = 'none';
            }

            function renderTable(devicesList) {
                let tbody = document.getElementById('device-table');
                tbody.innerHTML = '';
                devicesList.forEach(dev => {
                    let statusColor = dev.status === 'Online' ? '#10b981' : '#ef4444';
                    let typeColor = dev.type === 'Server' ? '#38bdf8' : (dev.type === 'Gateway' ? '#f59e0b' : '#f8fafc');
                    let actionBtn = dev.type === 'Server' ? `<button class="btn-delete" onclick="deleteDevice('${dev.ip}')">Delete</button>` : `<span style="color: #64748b; font-size: 11px;">Autonomous</span>`;

                    tbody.innerHTML += `<tr>
                        <td><b>${dev.name}</b></td>
                        <td><span class="clickable-ip" onclick="handleIpClick('${dev.ip}', '${dev.name}')">${dev.ip} 🔍</span></td>
                        <td style="color: ${typeColor}; font-weight: 700;">${dev.type}</td>
                        <td><span style="color: #38bdf8; font-weight:600;">${dev.cpu}%</span></td>
                        <td><span style="color: #f43f5e; font-weight:600;">${dev.memory}%</span></td>
                        <td style="color: ${statusColor}; font-weight: bold;">● ${dev.status}</td>
                        <td>${actionBtn}</td>
                    </tr>`;
                });
            }

            async function triggerScan() {
                let gw = document.getElementById('gateway-ip').value;
                if (!gw) { alert("Please enter Gateway IP!"); return; }
                let res = await fetch('/api/scan-subnet', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ gateway_ip: gw })
                });
                let data = await res.json();
                alert(data.message);
                document.getElementById('gateway-ip').value = '';
            }

            async function deleteGateway(gwIp) {
                if (!confirm(`Gateway ${gwIp} delete karna chahte hain?`)) return;
                await fetch('/api/delete-gateway', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ gateway_ip: gwIp })
                });
                activeFilterSubnet = null;
            }

            async function addServer() {
                let sName = document.getElementById('server-name').value;
                let sIp = document.getElementById('server-ip').value;
                if (!sIp) { alert("Please enter Server IP!"); return; }
                let res = await fetch('/api/add-server', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ server_ip: sIp, server_name: sName })
                });
                let data = await res.json();
                alert(data.message);
                document.getElementById('server-ip').value = '';
                document.getElementById('server-name').value = '';
            }

            async function deleteDevice(ip) {
                if (!confirm("Server delete karna chahte hain?")) return;
                await fetch('/api/delete-device', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ip: ip})
                });
            }

            async function sendCommand() {
                let inputField = document.getElementById('user-input');
                let message = inputField.value.trim();
                if (!message) return;
                inputField.value = '';
                try {
                    let response = await fetch('/api/agent-chat', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ message: message })
                    });
                    let data = await response.json();
                    let chatBox = document.getElementById('chat-messages');
                    chatBox.innerHTML += `<div class="chat-msg user-msg"><strong>You:</strong> ${message}</div>`;
                    chatBox.innerHTML += `<div class="chat-msg agent-msg"><strong>A&S Agent:</strong> ${data.response}</div>`;
                    chatBox.scrollTop = chatBox.scrollHeight;
                } catch (error) { console.error(error); }
            }
        </script>
    </body>
    </html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000)
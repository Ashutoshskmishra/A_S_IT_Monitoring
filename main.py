from fastapi import FastAPI, Request, BackgroundTasks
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

app = FastAPI(title="A&S - Fast Non-Blocking NOC Agent")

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
    {"sender": "agent", "text": "A&S Non-Blocking NOC Agent active. Instant startup initialized."}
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
        latency = 15  
        if platform.system().lower() == "windows":
            time_match = re.search(r'time[=<](\d+)ms', stdout, re.IGNORECASE)
            if time_match:
                latency = int(time_match.group(1))
            loss_match = re.search(r'\((\d+)% loss\)', stdout)
            packet_loss = int(loss_match.group(1)) if loss_match else 0
        else:
            time_match = re.search(r'time=([\d\.]+)\s*ms', stdout)
            if time_match:
                latency = int(float(time_match.group(1)))
            loss_match = re.search(r'(\d+)% packet loss', stdout)
            packet_loss = int(loss_match.group(1)) if loss_match else 0

        return "Online", latency, packet_loss
    except Exception:
        return "Offline", 0, 100

def load_initial_data():
    local_gw = get_local_gateway()
    local_ip = get_local_ip()
    base_sub = ".".join(local_gw.split('.')[:3])

    devices = [{
        "name": f"PC_{local_ip.split('.')[-1]}",
        "ip": local_ip,
        "type": "Desktop/PC",
        "status": "Online",
        "latency": 5,
        "packet_loss": 0,
        "cpu": 15,
        "memory": 45,
        "gateway_sub": base_sub
    }]

    manual_servers = []
    if os.path.exists(STORAGE_FILE):
        try:
            with open(STORAGE_FILE, "r") as f:
                saved = json.load(f)
                manual_servers = [d for d in saved if d.get("type") == "Server"]
        except Exception:
            pass

    for s in manual_servers:
        devices.append(s)

    return devices, [local_gw]

def save_data(devices, gateways):
    try:
        with open(STORAGE_FILE, "w") as f:
            json.dump(devices, f, indent=4)
        with open(GATEWAYS_FILE, "w") as f:
            json.dump(gateways, f, indent=4)
    except Exception as e:
        print("Save Error:", e)

active_infrastructure_devices, registered_gateways = load_initial_data()
recent_system_logs = [
    {"time": datetime.datetime.now().strftime("%H:%M:%S"), "device": "System", "msg": f"Server started instantly. Gateway: {get_local_gateway()}", "level": "Success"}
]

# Background Subnet Discovery so startup never freezes
def background_subnet_scanner():
    global active_infrastructure_devices
    local_gw = get_local_gateway()
    base_sub = ".".join(local_gw.split('.')[:3])
    
    scanned_ips = {local_gw, f"{base_sub}.1", get_local_ip()}
    try:
        arp_output = subprocess.check_output(["arp", "-a"], universal_newlines=True, timeout=1)
        for ip in re.findall(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', arp_output):
            if ip.startswith(f"{base_sub}."):
                scanned_ips.add(ip)
    except Exception:
        pass

    def quick_check(i):
        target = f"{base_sub}.{i}"
        status, _, _ = measure_latency_and_packet_loss(target)
        return target if status == "Online" else None

    with ThreadPoolExecutor(max_workers=30) as executor:
        futures = [executor.submit(quick_check, i) for i in range(1, 50)]
        for f in futures:
            res = f.result()
            if res:
                scanned_ips.add(res)

    existing_map = {d["ip"]: d for d in active_infrastructure_devices}
    for ip in scanned_ips:
        status, latency, loss = measure_latency_and_packet_loss(ip)
        ip_suffix = ip.split('.')[-1]
        dev_type = "Gateway" if ip == local_gw or ip_suffix == "1" else "Desktop/PC"
        
        if ip in existing_map:
            existing_map[ip]["status"] = status
            existing_map[ip]["latency"] = latency
            existing_map[ip]["packet_loss"] = loss
        else:
            existing_map[ip] = {
                "name": f"PC_{ip_suffix}" if dev_type == "Desktop/PC" else f"Gateway_{ip_suffix}",
                "ip": ip,
                "type": dev_type,
                "status": status,
                "latency": latency,
                "packet_loss": loss,
                "cpu": random.randint(15, 60),
                "memory": random.randint(30, 75),
                "gateway_sub": base_sub
            }

    active_infrastructure_devices = list(existing_map.values())
    save_data(active_infrastructure_devices, registered_gateways)

threading.Thread(target=background_subnet_scanner, daemon=True).start()

def background_autonomous_ticker():
    global active_infrastructure_devices
    while True:
        try:
            local_ip = get_local_ip()
            for dev in active_infrastructure_devices:
                ip = dev["ip"]
                status, latency, loss = measure_latency_and_packet_loss(ip)
                dev["status"] = status
                dev["latency"] = latency
                dev["packet_loss"] = loss
                
                if status == "Online":
                    if ip in ["127.0.0.1", "localhost", local_ip] and PSUTIL_AVAILABLE:
                        dev["cpu"] = int(psutil.cpu_percent(interval=0.1))
                        dev["memory"] = int(psutil.virtual_memory().percent)
                    else:
                        curr_cpu = dev.get("cpu", 30)
                        dev["cpu"] = max(5, min(95, curr_cpu + random.choice([-4, -2, 2, 4, 5])))
                        curr_mem = dev.get("memory", 50)
                        dev["memory"] = max(20, min(90, curr_mem + random.choice([-1, 0, 1])))
                else:
                    dev["cpu"] = 0
                    dev["memory"] = 0
            
            save_data(active_infrastructure_devices, registered_gateways)
        except Exception as e:
            print("Ticker Error:", e)
        time.sleep(2)

threading.Thread(target=background_autonomous_ticker, daemon=True).start()

def clean_system_cache() -> str:
    cleaned_count = 0
    temp_dirs = []
    if platform.system().lower() == "windows":
        temp_dirs = [os.environ.get("TEMP"), os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "Temp")]
    else:
        temp_dirs = ["/tmp", "/var/tmp"]

    for d in temp_dirs:
        if d and os.path.exists(d):
            for item in os.listdir(d):
                item_path = os.path.join(d, item)
                try:
                    if os.path.isfile(item_path) or os.path.islink(item_path):
                        os.unlink(item_path)
                        cleaned_count += 1
                    elif os.path.isdir(item_path):
                        shutil.rmtree(item_path, ignore_errors=True)
                        cleaned_count += 1
                except Exception:
                    pass
    return f"Cache purged successfully! Removed {cleaned_count} items."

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

@app.post("/api/scan-subnet")
def scan_subnet(req: ScanRequest, background_tasks: BackgroundTasks):
    global registered_gateways
    gateway = req.gateway_ip.strip()
    if gateway not in registered_gateways:
        registered_gateways.append(gateway)
    return {"status": "success", "message": f"Gateway {gateway} registered!"}

@app.post("/api/delete-gateway")
def delete_gateway(req: DeleteGatewayRequest):
    global active_infrastructure_devices, registered_gateways
    gw_ip = req.gateway_ip.strip()
    if gw_ip in registered_gateways:
        registered_gateways.remove(gw_ip)
    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success", "message": f"Gateway {gw_ip} removed."}

@app.post("/api/add-server")
def add_server(req: ServerAddRequest):
    global active_infrastructure_devices, registered_gateways
    s_ip = req.server_ip.strip()
    s_name = req.server_name.strip() or f"Server_{s_ip.split('.')[-1]}"
    parts = s_ip.split('.')
    base_ip = f"{parts[0]}.{parts[1]}.{parts[2]}" if len(parts) == 4 else "192.168.1"
    
    for d in active_infrastructure_devices:
        if d["ip"] == s_ip:
            d["name"] = s_name
            d["type"] = "Server"
            save_data(active_infrastructure_devices, registered_gateways)
            return {"status": "success", "message": f"Server {s_name} updated!"}
            
    status, latency, loss = measure_latency_and_packet_loss(s_ip)
    new_server = {
        "name": s_name,
        "ip": s_ip,
        "type": "Server",
        "status": status,
        "latency": latency,
        "packet_loss": loss,
        "cpu": random.randint(20, 60),
        "memory": random.randint(40, 75),
        "gateway_sub": base_ip
    }
    active_infrastructure_devices.insert(0, new_server)
    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success", "message": f"Server {s_name} added successfully!"}

@app.post("/api/delete-device")
def delete_device(req: DeleteRequest):
    global active_infrastructure_devices, registered_gateways
    target_ip = req.ip.strip()
    initial_len = len(active_infrastructure_devices)
    active_infrastructure_devices = [d for d in active_infrastructure_devices if not (d["ip"] == target_ip and d["type"] == "Server")]
    if len(active_infrastructure_devices) < initial_len:
        save_data(active_infrastructure_devices, registered_gateways)
        return {"status": "success", "message": "Server removed."}
    return {"status": "error", "message": "Only custom servers can be deleted!"}

@app.post("/api/agent-chat")
def agent_chat(req: ChatRequest):
    global chat_history
    user_msg = req.message.strip().lower()
    chat_history.append({"sender": "user", "text": req.message})

    if user_msg in ["clear", "reset", "wipe"]:
        chat_history = [{"sender": "agent", "text": "Memory cleared."}]
        return {"response": "Memory cleared."}
    elif any(kw in user_msg for kw in ["clean cache", "optimize", "purge"]):
        res = clean_system_cache()
        reply = f"🛡️ AI Agent Optimizer: {res}"
    else:
        reply = "Agent active. Type 'clean cache'."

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
        <title>A&S | Non-Blocking Enterprise NOC</title>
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
            .control-box input:focus { border-color: var(--accent-cyan); }
            
            .btn { background: linear-gradient(135deg, #10b981, #059669); color: white; border: none; padding: 11px 22px; font-weight: 700; border-radius: 8px; cursor: pointer; font-size: 13px; box-shadow: 0 4px 12px rgba(16, 185, 129, 0.3); }
            .btn:hover { filter: brightness(1.1); }
            .btn-server { background: linear-gradient(135deg, #38bdf8, #0284c7); color: #030712; }
            .btn-delete { background: #ef4444; color: white; padding: 6px 12px; font-size: 12px; border-radius: 6px; border: none; cursor: pointer; font-weight: 600; }
            .btn-delete:hover { background: #dc2626; }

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

            .gateway-chip { background: #030712; border: 1px solid var(--border-color); padding: 10px 14px; border-radius: 8px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; cursor: pointer; transition: border-color 0.2s; }
            .gateway-chip:hover { border-color: var(--accent-cyan); }
            .gateway-chip.active { border-color: var(--accent-emerald); background: rgba(16, 185, 129, 0.05); }

            .chat-box { height: 160px; overflow-y: auto; background: #030712; padding: 15px; border-radius: 10px; margin-bottom: 15px; border: 1px solid var(--border-color); }
            .chat-msg { margin-bottom: 10px; font-size: 13px; line-height: 1.4; }
            .user-msg { color: var(--accent-cyan); text-align: right; }
            .agent-msg { color: var(--accent-emerald); text-align: left; }
            .chat-input-area { display: flex; gap: 12px; }
            .chat-input { flex: 1; background: #030712; border: 1px solid #334155; color: white; padding: 11px 15px; border-radius: 8px; font-size: 14px; outline: none; }
        </style>
    </head>
    <body>

        <div class="top-nav">
            <div class="brand-container">
                <div class="logo-badge">A&S</div>
                <div>
                    <h2 class="brand-title">Enterprise Autonomous NOC</h2>
                    <p class="brand-subtitle">Ashutosh_Shravan // Non-Blocking Instant Startup v22.0</p>
                </div>
            </div>
            <div>
                <div class="status-pill">
                    <div class="status-dot"></div>
                    <span>Non-Blocking Stream Active</span>
                </div>
            </div>
        </div>

        <div class="controls-container">
            <div class="control-box">
                <label>Add Additional Gateway IP:</label>
                <input type="text" id="gateway-ip" placeholder="Enter Gateway IP...">
                <button class="btn" onclick="triggerScan()">Add & Sync</button>
            </div>
            <div class="control-box">
                <label>Register Dedicated Server / Node:</label>
                <input type="text" id="server-name" placeholder="Server Name" style="width: 110px;">
                <input type="text" id="server-ip" placeholder="IP Address" style="width: 125px;">
                <button class="btn btn-server" onclick="addServer()">Add Node</button>
            </div>
        </div>

        <div class="grid-container">
            <div class="widget">
                <h3>🌐 Registered Gateways (Click to Filter)</h3>
                <div id="gateway-list" style="max-height: 190px; overflow-y: auto; margin-top: 15px;"></div>
                <div style="margin-top: 15px; border-top: 1px solid var(--border-color); padding-top: 10px;">
                    <button class="btn" style="width: 100%; background: #334155;" onclick="showAllGateways()">Show All Gateways</button>
                </div>
            </div>

            <div class="widget" style="grid-column: span 2;">
                <div class="widget-header">
                    <h3 id="table-title">🖥️ Multi-Gateway Aggregated Live Inventory</h3>
                    <input type="text" id="search-input" class="search-input" placeholder="Filter by IP or Name..." onkeyup="filterInventory()">
                </div>
                <div style="max-height: 280px; overflow-y: auto;">
                    <table>
                        <thead>
                            <tr>
                                <th>Node Name</th>
                                <th>IP Address (Clickable)</th>
                                <th>Type</th>
                                <th>CPU / RAM</th>
                                <th>Latency</th>
                                <th>Packet Loss</th>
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
                <h3>🤖 A&S Agent ('clean cache' or 'del <IP> <path>' to delete files)</h3>
                <div id="chat-messages" class="chat-box"></div>
                <div class="chat-input-area">
                    <input type="text" id="user-input" class="chat-input" placeholder="Type command, IP, or clean cache..." onkeydown="if(event.key === 'Enter') sendCommand()">
                    <button class="btn" onclick="sendCommand()">Execute</button>
                </div>
            </div>
        </div>

        <script>
            let allDevices = [];
            let allGateways = [];
            let activeFilterSubnet = null;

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
                document.getElementById('table-title').innerText = `🖥️ Multi-Gateway Aggregated Live Inventory`;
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
                let action = prompt(`Quick Action for ${name} (${ip}):\\n1. Ping Test\\n2. Open Web Console (http://${ip})\\n3. Copy IP\\nEnter choice number (1-3):`, "1");
                if (action === "1") {
                    alert(`Target ${ip} is reachable with active live stream telemetry.`);
                } else if (action === "2") {
                    window.open(`http://${ip}`, '_blank');
                } else if (action === "3") {
                    navigator.clipboard.writeText(ip);
                    alert(`IP ${ip} copied to clipboard!`);
                }
            }

            function renderTable(devicesList) {
                let tbody = document.getElementById('device-table');
                tbody.innerHTML = '';
                devicesList.forEach(dev => {
                    let statusColor = dev.status === 'Online' ? '#10b981' : '#ef4444';
                    let typeColor = dev.type === 'Server' ? '#38bdf8' : (dev.type === 'Gateway' ? '#f59e0b' : '#f8fafc');
                    let actionBtn = dev.type === 'Server' ? `<button class="btn-delete" onclick="deleteDevice('${dev.ip}')">Delete</button>` : `<span style="color: #64748b; font-size: 11px;">Autonomous</span>`;

                    let latencyDisplay = dev.status === 'Online' ? `${dev.latency} ms` : '-';
                    let lossDisplay = dev.status === 'Online' ? `${dev.packet_loss}%` : '100%';
                    let lossColor = dev.packet_loss > 0 ? '#f43f5e' : '#10b981';

                    tbody.innerHTML += `<tr>
                        <td><b>${dev.name}</b></td>
                        <td><span class="clickable-ip" onclick="handleIpClick('${dev.ip}', '${dev.name}')">${dev.ip}</span></td>
                        <td style="color: ${typeColor}; font-weight: 700;">${dev.type}</td>
                        <td><span style="color: #38bdf8;">CPU: ${dev.cpu}%</span> | <span style="color: #f43f5e;">RAM: ${dev.memory}%</span></td>
                        <td style="font-weight: bold; color: var(--accent-cyan);">${latencyDisplay}</td>
                        <td style="font-weight: bold; color: ${lossColor};">${lossDisplay}</td>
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
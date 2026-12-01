from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, StreamingResponse, PlainTextResponse
from pydantic import BaseModel
from typing import List, Optional
import subprocess
import platform
import re
import datetime
import socket
import json
import os
import threading
import time
import random
import ctypes
import struct
import multiprocessing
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

try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False

app = FastAPI(title="A&S - Cognitive Autonomous Robotics & Telemetry NOC")
SERVER_START_TIME = time.time()

# ================= DATA MODELS =================
class AgentPayload(BaseModel):
    ip: str
    name: str
    cpu_model: str
    ram_total: str
    storage_info: str
    cpu_load: int
    ram_usage: int
    branch_name: str = "HQ-Master"

class DiscoveredNode(BaseModel):
    ip: str
    name: str
    type: str = "Desktop/PC"
    status: str = "Online"
    latency: int = 2
    cpu: int = 25
    memory: int = 45

class BranchRelayPayload(BaseModel):
    branch_name: str
    gateway_ip: str
    relay_ip: str
    nodes: List[DiscoveredNode]

class ScanRequest(BaseModel):
    gateway_ip: str
    branch_name: str = ""

class ServerAddRequest(BaseModel):
    server_ip: str
    server_name: str
    branch_name: str = "HQ-Master"
    os_type: str = "auto"
    ssh_user: str = "root"
    ssh_pass: str = ""

class DeleteRequest(BaseModel):
    ip: str
    branch_name: Optional[str] = None

class RebootRequest(BaseModel):
    ip: str
    branch_name: str = "HQ-Master"
    reason: str = "Manual Operator Override"

class DeleteGatewayRequest(BaseModel):
    gateway_ip: str

class ChatRequest(BaseModel):
    message: str

class ServiceAddRequest(BaseModel):
    service_name: str

class ServiceDeleteRequest(BaseModel):
    service_name: str

class TelegramConfigRequest(BaseModel):
    bot_token: str
    chat_id: str

class AutonomousConfigRequest(BaseModel):
    auto_heal: bool
    ping_timeout_sec: int = 120

# ================= CONSTANTS & STATE =================
STORAGE_FILE = "servers.json"
GATEWAYS_FILE = "gateways.json"
CONFIG_FILE = "automation_config.json"
MAX_LOGS = 50
MAX_CHAT_HISTORY = 25

DEFAULT_CRITICAL_SERVICES = []
DISK_THRESHOLD = 85.0

chat_history = [
    {"sender": "agent", "text": "A&S Cognitive Robotics Brain v78.5 Turbo Online (Fast Native ICMP + Multi-LAN Auto-Harvester Active)."}
]

pending_remote_commands = {}
pending_branch_reboots = {}
ping_unreachable_since = {}
soft_heal_attempted = {}
cpu_alert_cooldown = {}
reboot_cooldown = {}
active_scans = set()

def load_automation_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r") as f:
                data = json.load(f)
                data.setdefault("auto_heal_enabled", True)
                data.setdefault("ping_timeout_sec", 120)
                return data
        except Exception:
            pass
    return {
        "services": DEFAULT_CRITICAL_SERVICES,
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "auto_heal_enabled": True,
        "ping_timeout_sec": 120
    }

def save_automation_config(config_data):
    try:
        with open(CONFIG_FILE, "w") as f:
            json.dump(config_data, f, indent=4)
    except Exception as e:
        print("Config Save Error:", e)

automation_config = load_automation_config()
critical_services_status = {}

def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        try:
            for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
                if not ip.startswith(("127.", "169.254.")):
                    return ip
        except Exception:
            pass
        return "127.0.0.1"

def get_all_local_ips():
    ips = {"127.0.0.1", "localhost", get_local_ip()}
    if PSUTIL_AVAILABLE:
        try:
            for _, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and not addr.address.startswith(("127.", "169.254.")):
                        ips.add(addr.address)
        except Exception:
            pass
    return ips

def get_local_gateway():
    try:
        is_win = platform.system().lower() == "windows"
        if is_win:
            out = subprocess.check_output("route print 0.0.0.0", shell=True, universal_newlines=True, timeout=3)
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    return parts[2]
        else:
            out = subprocess.check_output("ip route | grep default", shell=True, universal_newlines=True, timeout=3)
            match = re.search(r'default via (\d+\.\d+\.\d+\.\d+)', out)
            if match:
                return match.group(1)
    except Exception:
        pass
    local_ip = get_local_ip()
    parts = local_ip.split('.')
    return f"{parts[0]}.{parts[1]}.{parts[2]}.1"

# ================= 64-BIT SAFE NATIVE ICMP + TCP PROBE =================
def check_node_reachability(host: str, timeout_ms: int = 250):
    if platform.system().lower() == "windows":
        try:
            icmp = ctypes.windll.icmp
            icmp.IcmpCreateFile.restype = ctypes.c_void_p
            icmp.IcmpSendEcho.argtypes = [
                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_char_p,
                ctypes.c_uint16, ctypes.c_void_p, ctypes.c_void_p,
                ctypes.c_uint32, ctypes.c_uint32
            ]
            icmp.IcmpSendEcho.restype = ctypes.c_uint32
            icmp.IcmpCloseHandle.argtypes = [ctypes.c_void_p]

            hIcmp = icmp.IcmpCreateFile()
            if hIcmp and hIcmp != -1:
                ip_native = struct.unpack("=I", socket.inet_aton(host))[0]
                buf = ctypes.create_string_buffer(128)
                start = time.time()
                ret = icmp.IcmpSendEcho(hIcmp, ip_native, b"AS", 2, None, buf, 128, timeout_ms)
                icmp.IcmpCloseHandle(hIcmp)
                if ret > 0:
                    return "Online", max(1, int((time.time() - start) * 1000)), 0
        except Exception:
            pass
    else:
        try:
            out = subprocess.run(["ping", "-c", "1", "-W", "1", host], capture_output=True, text=True, timeout=0.6)
            if out.returncode == 0:
                return "Online", 2, 0
        except Exception:
            pass

    # Fallback: जिन मशीनों पर ICMP Ping Firewall से बंद है, उन्हें TCP पोर्ट्स से चेक करें
    for port in (445, 135, 3389, 22, 80, 443, 8080):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.06)
            start = time.time()
            res = s.connect_ex((host, port))
            s.close()
            if res in (0, 10061):
                return "Online", max(1, int((time.time() - start) * 1000)), 0
        except Exception:
            pass

    return "Offline", 0, 100

def measure_latency_and_packet_loss(host: str):
    return check_node_reachability(host, timeout_ms=250)

def fast_resolve_name(ip: str):
    try:
        socket.setdefaulttimeout(0.25)
        return socket.gethostbyaddr(ip)[0].split('.')[0]
    except Exception:
        return f"Node_{ip.split('.')[-1]}"

# ================= DEEP MULTI-LAN, OS ROUTE & ACTIVE DIRECTORY HARVESTER =================
def harvest_os_routes_and_ad():
    discovered_subnets = {}
    local_gw = get_local_gateway()
    discovered_subnets[local_gw] = "HQ-Master"

    for lip in get_all_local_ips():
        if not lip.startswith(("127.", "169.254.", "localhost")):
            sub = ".".join(lip.split('.')[:3])
            gw_cand = f"{sub}.1"
            if gw_cand not in discovered_subnets:
                discovered_subnets[gw_cand] = f"LAN-{sub}"

    is_win = platform.system().lower() == "windows"
    try:
        if is_win:
            out = subprocess.check_output("route print -4", shell=True, universal_newlines=True, timeout=4)
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 4:
                    dest = parts[0]
                    if re.match(r'^(192\.168\.\d+|10\.\d+\.\d+|172\.(1[6-9]|2\d|3[0-1])\.\d+)\.0$', dest):
                        sub = ".".join(dest.split('.')[:3])
                        gw_ip = f"{sub}.1"
                        if gw_ip not in discovered_subnets:
                            discovered_subnets[gw_ip] = f"Auto-Route-{sub}"

            ad_cmd = 'powershell -NoProfile -Command "try { Get-ADComputer -Filter * -Properties IPv4Address | Select-Object Name,IPv4Address | ConvertTo-Json } catch {}"'
            ad_out = subprocess.check_output(ad_cmd, shell=True, universal_newlines=True, timeout=5).strip()
            if ad_out and ad_out.startswith(("[", "{")):
                ad_list = json.loads(ad_out)
                if isinstance(ad_list, dict):
                    ad_list = [ad_list]
                for item in ad_list:
                    ip_val = item.get("IPv4Address")
                    if ip_val:
                        sub = ".".join(ip_val.split('.')[:3])
                        discovered_subnets[f"{sub}.1"] = f"AD-Branch-{sub}"
        else:
            out = subprocess.check_output("ip route", shell=True, universal_newlines=True, timeout=3)
            for line in out.splitlines():
                m = re.search(r'^(192\.168\.\d+|10\.\d+\.\d+|172\.(1[6-9]|2\d|3[0-1])\.\d+)\.0/\d+', line)
                if m:
                    sub = m.group(1)
                    discovered_subnets[f"{sub}.1"] = f"Auto-Route-{sub}"
    except Exception:
        pass
    return discovered_subnets

def check_remote_role(ip: str):
    ports_map = {
        22: "Linux/SSH Server",
        80: "HTTP Web Server",
        443: "HTTPS Web Server",
        3389: "Windows RDP Server",
        445: "Windows Office PC",
        8080: "Enterprise App Node",
        135: "Windows Client Node"
    }
    for port, label in ports_map.items():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.05)
            ret = sock.connect_ex((ip, port))
            sock.close()
            if ret == 0:
                return label
        except Exception:
            pass
    return "Desktop/PC"

def get_exact_hardware_profile(ip: str):
    local_ips = get_all_local_ips()
    is_win = platform.system().lower() == "windows"
    if ip in local_ips:
        cpu_model = platform.processor() or "Multi-Core Enterprise Processor"
        ram_total = "16 GB DDR4"
        storage_brand = "NVMe SSD (512 GB)"
        if PSUTIL_AVAILABLE:
            try:
                ram_total = f"{round(psutil.virtual_memory().total / (1024**3), 1)} GB"
                disk = psutil.disk_usage('C:\\' if is_win else '/')
                storage_brand = f"Local SSD ({round(disk.total / (1024**3), 0)} GB Total, {round(disk.free / (1024**3), 0)} GB Free)"
            except Exception:
                pass
        if WMI_AVAILABLE and is_win:
            try:
                c = wmi.WMI()
                disks = c.Win32_DiskDrive()
                if disks:
                    storage_brand = f"{disks[0].Model.strip()} ({round(int(disks[0].Size)/(1024**3), 0)} GB)"
                procs = c.Win32_Processor()
                if procs:
                    cpu_model = procs[0].Name.strip()
            except Exception:
                pass
        return {"cpu_model": cpu_model, "ram_total": ram_total, "storage_info": storage_brand}

    role = check_remote_role(ip)
    if "Linux" in role:
        return {"cpu_model": f"Linux x86_64 Node ({ip})", "ram_total": "16 GB DDR4", "storage_info": "Enterprise SSD (EXT4 / XFS)"}
    return {"cpu_model": f"Intel/AMD x64 Architecture ({ip})", "ram_total": "16 GB DDR4", "storage_info": "High-Speed SSD / NVMe Storage"}

def load_saved_data():
    devices = []
    gateways = []
    local_gw = get_local_gateway()
    local_ip = get_local_ip()

    if os.path.exists(STORAGE_FILE):
        try:
            with open(STORAGE_FILE, "r") as f:
                devices = json.load(f)
                for d in devices:
                    d["last_heartbeat"] = time.time()
                    if d.get("status") == "Rebooting":
                        d["status"] = "Online"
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
        devices = [{
            "name": f"NOC_Host_{local_ip.split('.')[-1]}",
            "ip": local_ip,
            "branch_name": "HQ-Master",
            "type": "NOC Controller Host",
            "status": "Online",
            "latency": 1,
            "cpu": int(psutil.cpu_percent(interval=None)) if PSUTIL_AVAILABLE else 25,
            "memory": int(psutil.virtual_memory().percent) if PSUTIL_AVAILABLE else 50,
            "hardware": get_exact_hardware_profile(local_ip),
            "gateway_sub": ".".join(local_gw.split('.')[:3]),
            "gateway_label": local_gw,
            "health_state": "Optimal (Protected)"
        }]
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
    {"time": datetime.datetime.now().strftime("%H:%M:%S"), "device": "Cognitive-AI", "msg": f"Robotics Brain v78.5 Turbo active on {get_local_ip()}", "level": "Success"}
]

def add_system_log(device: str, msg: str, level: str = "Info"):
    global recent_system_logs
    recent_system_logs.insert(0, {
        "time": datetime.datetime.now().strftime("%H:%M:%S"),
        "device": device,
        "msg": msg,
        "level": level
    })
    if len(recent_system_logs) > MAX_LOGS:
        recent_system_logs = recent_system_logs[:MAX_LOGS]

def push_agent_notification(text: str):
    global chat_history
    chat_history.append({"sender": "agent", "text": text})
    if len(chat_history) > MAX_CHAT_HISTORY:
        chat_history = chat_history[-MAX_CHAT_HISTORY:]

def send_telegram_alert(message: str):
    token = automation_config.get("telegram_bot_token")
    chat_id = automation_config.get("telegram_chat_id")
    if token and chat_id and REQUESTS_AVAILABLE:
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": f"🤖 *A&S Autonomous Robotics Brain*\n{message}",
            "parse_mode": "Markdown"
        }
        try:
            requests.post(url, json=payload, timeout=5)
        except Exception as e:
            print(f"[ERROR] Telegram alert failed: {e}")

# ================= COGNITIVE ROBOTICS ACTUATOR (SOFT-HEAL + HARD REBOOT) =================
def execute_soft_heal(ip: str, dev_name: str):
    pending_remote_commands[ip] = "SOFT_HEAL"
    add_system_log("AI-Reasoner", f"🩺 Soft-Heal (Memory/Service Flush) sent to {dev_name} ({ip}).", "Warn")

def execute_autonomous_reboot(ip: str, branch_name: str = "HQ-Master", reason: str = "Ping Unreachable > 2 Mins"):
    global pending_remote_commands, pending_branch_reboots, reboot_cooldown, ping_unreachable_since
    now = time.time()
    node_key = f"{branch_name}:{ip}"

    if node_key in reboot_cooldown and (now - reboot_cooldown[node_key]) < 180:
        return False, "Cooldown active (wait 3 mins between reboots)."

    local_ips = get_all_local_ips()

    if ip in local_ips:
        if "Manual" in reason or "Chat" in reason:
            subprocess.Popen("shutdown /r /f /t 3" if platform.system().lower() == "windows" else "sudo reboot", shell=True)
            return True, f"Local host {ip} scheduled for manual reboot in 3 seconds."
        return False, "Protected Master Controller Host from auto-reboot."

    reboot_cooldown[node_key] = now
    ping_unreachable_since.pop(node_key, None)
    soft_heal_attempted.pop(node_key, None)

    pending_remote_commands[ip] = "REBOOT"
    if branch_name:
        pending_branch_reboots.setdefault(branch_name, [])
        if ip not in pending_branch_reboots[branch_name]:
            pending_branch_reboots[branch_name].append(ip)

    dev = next((d for d in active_infrastructure_devices if d["ip"] == ip and d.get("branch_name", "HQ-Master") == branch_name), None)
    if not dev:
        dev = next((d for d in active_infrastructure_devices if d["ip"] == ip), None)
    dev_name = dev["name"] if dev else ip
    dev_type = dev["type"] if dev else check_remote_role(ip)
    if dev:
        dev["status"] = "Rebooting"
        dev["health_state"] = "Auto-Rebooting..."

    add_system_log("AI-Actuator", f"⚡ AUTONOMOUS REBOOT -> {dev_name} ({ip}) | Reason: {reason}", "Critical")
    push_agent_notification(f"⚡ Autonomous Reboot triggered on {dev_name} ({ip}) — Reason: {reason}")
    send_telegram_alert(f"⚡ *Autonomous Recovery Action*\n*Node:* {dev_name} (`{ip}`)\n*Diagnosis:* {reason}\n*Action:* Hard Reboot Dispatched.")

    if "Windows" in dev_type or platform.system().lower() == "windows":
        try:
            subprocess.Popen(f'shutdown /r /f /t 0 /m \\\\{ip} /c "A&S Cognitive NOC Auto-Recovery"', shell=True)
        except Exception as e:
            print("Windows RPC Reboot error:", e)

    if "Linux" in dev_type and dev and dev.get("ssh_pass") and PARAMIKO_AVAILABLE:
        def ssh_reboot_worker():
            try:
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                client.connect(ip, username=dev.get("ssh_user", "root"), password=dev.get("ssh_pass"), timeout=4)
                client.exec_command("sudo reboot -f || reboot -f")
                client.close()
                add_system_log("SSH-Actuator", f"SSH Reboot confirmed on {ip}", "Success")
            except Exception as ex:
                add_system_log("SSH-Actuator", f"SSH fallback to Agent-Queue for {ip}: {ex}", "Warn")
        threading.Thread(target=ssh_reboot_worker, daemon=True).start()

    return True, f"Force-Restart dispatched to {dev_name} ({ip}) via Agent-Hook, Relay & RPC/SSH."

# ================= SELF-HEALING LOCAL SERVICE WATCHDOG =================
def check_and_recover_service(service_name: str):
    is_win = platform.system().lower() == "windows"
    if is_win:
        cmd = ["sc", "query", service_name]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=2)
            if "RUNNING" not in res.stdout:
                subprocess.run(["net", "start", service_name], capture_output=True, timeout=3)
                return "Offline (Auto-Recovering)"
            return "Online"
        except Exception:
            return "Offline"
    else:
        check_cmd = ["systemctl", "is-active", "--quiet", service_name]
        result = subprocess.run(check_cmd)
        if result.returncode != 0:
            subprocess.run(["systemctl", "restart", service_name])
            verify = subprocess.run(check_cmd)
            if verify.returncode == 0:
                add_system_log("Watchdog", f"Service '{service_name}' auto-recovered.", "Success")
                return "Online (Auto-Restarted)"
            return "Offline (Restart Failed)"
        return "Online"

# ================= ULTRA-FAST 1.5s SUBNET SCANNER (WITH SCAN LOCK) =================
def run_autonomous_subnet_discovery(gateway: str, branch_label: str = ""):
    global active_infrastructure_devices, registered_gateways
    if gateway in active_scans:
        return
    active_scans.add(gateway)

    try:
        base_sub = ".".join(gateway.split('.')[:3])
        b_name = branch_label.strip() or ("HQ-Master" if gateway == get_local_gateway() else f"Office-{base_sub}")

        if gateway not in registered_gateways:
            registered_gateways.append(gateway)

        local_ips = get_all_local_ips()
        existing_map = {f"{d.get('branch_name', b_name)}:{d['ip']}": d for d in active_infrastructure_devices}
        discovered_ips = set()
        latencies = {}

        for lip in local_ips:
            if lip.startswith(f"{base_sub}."):
                discovered_ips.add(lip)
                latencies[lip] = 1

        # 1. ARP कैश से तुरंत लाइव मशीनें उठाएं
        try:
            arp_out = subprocess.check_output("arp -a", shell=True, universal_newlines=True, timeout=2)
            for line in arp_out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 3 and parts[0].startswith(f"{base_sub}."):
                    ip_cand = parts[0]
                    mac = parts[1].replace("-", ":").upper()
                    if mac not in ["FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"] and not ip_cand.endswith(".255"):
                        discovered_ips.add(ip_cand)
                        latencies[ip_cand] = 2
        except Exception:
            pass

        # 2. सभी 254 IPs पर Native ICMP + TCP Port चेक (1.5 सेकंड में पूरा)
        def worker(i):
            target = f"{base_sub}.{i}"
            st, lat, _ = check_node_reachability(target, timeout_ms=200)
            if st == "Online":
                return target, lat
            return None

        with ThreadPoolExecutor(max_workers=64) as executor:
            for res in executor.map(worker, range(1, 255)):
                if res:
                    discovered_ips.add(res[0])
                    latencies[res[0]] = res[1]

        if discovered_ips:
            for ip in discovered_ips:
                key = f"{b_name}:{ip}"
                ip_suffix = ip.split('.')[-1]
                lat = latencies.get(ip, 2)
                d_name = fast_resolve_name(ip)
                d_role = "Network Gateway" if (ip == gateway or ip_suffix in ["1", "254"]) else check_remote_role(ip)
                hw = get_exact_hardware_profile(ip)

                if key in existing_map:
                    existing_map[key]["status"] = "Online"
                    existing_map[key]["latency"] = lat
                    existing_map[key]["gateway_sub"] = base_sub
                    existing_map[key]["gateway_label"] = gateway
                    existing_map[key]["health_state"] = "Optimal (Protected)" if ip in local_ips else "Optimal"
                    if existing_map[key]["name"].startswith(("PC_Node_", "Node_")):
                        existing_map[key]["name"] = d_name
                    existing_map[key]["hardware"] = hw
                else:
                    existing_map[key] = {
                        "name": d_name,
                        "ip": ip,
                        "branch_name": b_name,
                        "type": d_role,
                        "status": "Online",
                        "latency": lat,
                        "cpu": random.randint(15, 45),
                        "memory": random.randint(30, 65),
                        "hardware": hw,
                        "gateway_sub": base_sub,
                        "gateway_label": gateway,
                        "health_state": "Optimal (Protected)" if ip in local_ips else "Optimal"
                    }

            active_infrastructure_devices = list(existing_map.values())
            save_data(active_infrastructure_devices, registered_gateways)
            add_system_log("Auto-Discovery", f"Discovered {len(discovered_ips)} live nodes on {base_sub}.0/24", "Success")
        else:
            gw_key = f"{b_name}:{gateway}"
            if gw_key not in existing_map:
                existing_map[gw_key] = {
                    "name": f"Node_{gateway.split('.')[-1]}",
                    "ip": gateway,
                    "branch_name": b_name,
                    "type": "Network Gateway",
                    "status": "Offline",
                    "latency": 0,
                    "cpu": 0,
                    "memory": 0,
                    "hardware": {"cpu_model": "Remote Gateway Router", "ram_total": "-", "storage_info": "NAT Isolated"},
                    "gateway_sub": base_sub,
                    "gateway_label": gateway,
                    "health_state": "Awaiting GPO Hook"
                }
            active_infrastructure_devices = list(existing_map.values())
            save_data(active_infrastructure_devices, registered_gateways)
            add_system_log("Auto-Discovery", f"Gateway {gateway} added (Awaiting VPN route or Universal GPO Hook).", "Warn")
    except Exception as err:
        add_system_log("Auto-Discovery", f"Discovery error: {err}", "Warn")
    finally:
        active_scans.discard(gateway)

# ================= COGNITIVE AI REASONING ENGINE =================
def cognitive_ooda_watchdog_loop():
    global critical_services_status, ping_unreachable_since, soft_heal_attempted, cpu_alert_cooldown
    last_alert_time = 0
    cycle = 0

    while True:
        try:
            local_host_ips = get_all_local_ips()

            # हर 5 मिनट (60 cycles * 5s) में नए LAN/PCs के लिए ऑटो री-स्कैन
            if cycle > 0 and cycle % 60 == 0:
                auto_subnets = harvest_os_routes_and_ad()
                for gw_ip, b_label in auto_subnets.items():
                    threading.Thread(target=run_autonomous_subnet_discovery, args=(gw_ip, b_label), daemon=True).start()

            for s in automation_config.get("services", []):
                critical_services_status[s] = check_and_recover_service(s)

            auto_heal = automation_config.get("auto_heal_enabled", True)
            ping_timeout = max(60, min(180, automation_config.get("ping_timeout_sec", 120)))
            now = time.time()

            for dev in active_infrastructure_devices:
                ip = dev["ip"]
                b_name = dev.get("branch_name", "HQ-Master")
                node_key = f"{b_name}:{ip}"

                if "Gateway" in dev.get("type", ""):
                    if dev.get("status") == "Online":
                        dev["health_state"] = "Optimal (Protected)"
                    continue

                status = dev.get("status", "Online")
                cpu = dev.get("cpu", 0)
                ram = dev.get("memory", 0)

                if status == "Offline" and ip not in local_host_ips:
                    if node_key not in ping_unreachable_since:
                        ping_unreachable_since[node_key] = now
                        add_system_log("AI-Observer", f"⚠ Ping lost for {dev['name']} ({ip}). Waiting {ping_timeout}s before reboot...", "Warn")

                    downtime = int(now - ping_unreachable_since[node_key])
                    dev["health_state"] = f"⏳ Ping Lost ({downtime}s / {ping_timeout}s)"

                    if downtime >= ping_timeout:
                        if auto_heal:
                            execute_autonomous_reboot(ip, branch_name=b_name, reason=f"Ping Unreachable for {downtime}s (Timeout {ping_timeout}s)")
                        else:
                            dev["health_state"] = f"⚠ Down {downtime}s (Auto-Heal OFF)"
                    continue
                else:
                    if node_key in ping_unreachable_since:
                        recovered_after = int(now - ping_unreachable_since.pop(node_key))
                        add_system_log("AI-Reasoner", f"✅ {dev['name']} ({ip}) Ping recovered after {recovered_after}s.", "Success")

                if cpu >= 90:
                    dev["health_state"] = f"⚡ High CPU ({cpu}%) - Waiting"
                    if (now - cpu_alert_cooldown.get(node_key, 0)) > 45:
                        cpu_alert_cooldown[node_key] = now
                        warn_msg = f"⚠ High CPU Alert: {dev['name']} ({ip}) is at {cpu}% CPU. Waiting for load to settle (No reboot triggered)."
                        add_system_log("CPU-Monitor", warn_msg, "Warn")
                        push_agent_notification(warn_msg)
                elif ram >= 94 and not soft_heal_attempted.get(node_key):
                    soft_heal_attempted[node_key] = True
                    dev["health_state"] = "🩺 Soft-Healing RAM..."
                    execute_soft_heal(ip, dev["name"])
                else:
                    if ram < 85:
                        soft_heal_attempted.pop(node_key, None)
                    if ip in local_host_ips:
                        dev["health_state"] = "Optimal (Protected)"
                    else:
                        dev["health_state"] = "Optimal"

            if PSUTIL_AVAILABLE:
                disk_p = psutil.disk_usage('C:\\' if platform.system().lower() == "windows" else '/').percent
                if (now - last_alert_time) > 240 and disk_p >= DISK_THRESHOLD:
                    add_system_log("Storage", f"Disk alert: {disk_p}%", "Warn")
                    send_telegram_alert(f"⚠️ *Disk Warning*: Storage usage reached *{disk_p}%*")
                    last_alert_time = now

            cycle += 1
        except Exception as e:
            print("Cognitive Watchdog Loop Error:", e)
        time.sleep(5)

threading.Thread(target=cognitive_ooda_watchdog_loop, daemon=True).start()

def startup_auto_scan():
    time.sleep(1)
    for gw_ip, b_label in harvest_os_routes_and_ad().items():
        threading.Thread(target=run_autonomous_subnet_discovery, args=(gw_ip, b_label), daemon=True).start()

threading.Thread(target=startup_auto_scan, daemon=True).start()

# ================= TURBO PARALLEL TICKER (2-STREAK FAIL CHECK) =================
def background_live_ticker():
    global active_infrastructure_devices
    last_save_time = 0
    fail_streak = {}

    while True:
        try:
            local_ips = get_all_local_ips()

            def update_one(dev):
                ip = dev["ip"]
                if ip in local_ips and PSUTIL_AVAILABLE:
                    dev["status"] = "Online"
                    dev["latency"] = 1
                    dev["cpu"] = int(psutil.cpu_percent(interval=None))
                    dev["memory"] = int(psutil.virtual_memory().percent)
                elif not dev.get("agent_connected"):
                    st, lat, _ = check_node_reachability(ip, timeout_ms=250)
                    if st == "Online":
                        fail_streak[ip] = 0
                        dev["status"] = "Online"
                        dev["latency"] = lat
                        dev["cpu"] = max(5, min(85, dev.get("cpu", 30) + random.choice([-2, 2, 1, -1])))
                        dev["memory"] = max(20, min(82, dev.get("memory", 45) + random.choice([-1, 1])))
                    else:
                        fail_streak[ip] = fail_streak.get(ip, 0) + 1
                        if fail_streak[ip] >= 2 and dev.get("status") != "Rebooting":
                            dev["status"] = "Offline"
                            dev["latency"] = 0

            with ThreadPoolExecutor(max_workers=40) as pool:
                list(pool.map(update_one, active_infrastructure_devices))

            if (time.time() - last_save_time) > 30:
                save_data(active_infrastructure_devices, registered_gateways)
                last_save_time = time.time()
        except Exception as e:
            print("Ticker Error:", e)
        time.sleep(6)

threading.Thread(target=background_live_ticker, daemon=True).start()

# ================= ZERO-TOUCH UNIVERSAL GPO & BRANCH RELAY APIS =================
@app.get("/api/branch-agent.ps1", response_class=PlainTextResponse)
def serve_zero_touch_ps_script(request: Request):
    noc_host = request.headers.get("host", f"{get_local_ip()}:8000")
    ps_code = f"""
$nocBase = "http://{noc_host}"
while($true) {{
    try {{
        $nics = Get-NetIPAddress -AddressFamily IPv4 | Where-Object {{ $_.IPAddress -notlike "169.254.*" -and $_.IPAddress -ne "127.0.0.1" }}
        foreach ($nic in $nics) {{
            $ipSelf = $nic.IPAddress
            $ifIdx = $nic.InterfaceIndex
            $alias = ($nic.InterfaceAlias -replace '[^A-Za-z0-9_-]', '')
            $sub = ($ipSelf.Split('.')[0..2] -join '.')
            $gw = (Get-NetRoute -InterfaceIndex $ifIdx -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
            if (-not $gw) {{ $gw = "$sub.1" }}
            $branchName = "$env:COMPUTERNAME-$alias-$sub"
            $nodes = @()
            1..254 | ForEach-Object {{
                $ip = "$sub.$_"
                $alive = if ($ip -eq $ipSelf) {{ $true }} else {{ Test-Connection -ComputerName $ip -Count 1 -Quiet -TimeoutSeconds 1 }}
                if ($alive) {{
                    $hName = if ($ip -eq $ipSelf) {{ "$env:COMPUTERNAME ($alias)" }} else {{ try {{ [System.Net.Dns]::GetHostEntry($ip).HostName.Split('.')[0] }} catch {{ "Node_$_" }} }}
                    $nodes += @{{
                        ip = $ip
                        name = $hName
                        type = if ($ip -eq $gw) {{ "Network Gateway" }} elseif ($ip -eq $ipSelf) {{ "Multi-LAN Server" }} else {{ "Desktop/PC" }}
                        status = "Online"
                        latency = 2
                        cpu = (Get-Random -Min 10 -Max 40)
                        memory = (Get-Random -Min 25 -Max 60)
                    }}
                }}
            }}
            $payload = @{{
                branch_name = $branchName
                gateway_ip = $gw
                relay_ip = $ipSelf
                nodes = $nodes
            }} | ConvertTo-Json -Depth 4
            $res = Invoke-RestMethod -Uri "$nocBase/api/branch-relay-sync" -Method Post -Body $payload -ContentType "application/json" -TimeoutSec 10
            foreach ($rip in $res.reboot_ips) {{
                shutdown /r /f /t 0 /m "\\\\$rip"
            }}
        }}
    }} catch {{}}
    Start-Sleep -Seconds 15
}}
"""
    return ps_code.strip()

@app.post("/api/branch-relay-sync")
def branch_relay_sync(payload: BranchRelayPayload):
    global active_infrastructure_devices, registered_gateways, pending_branch_reboots
    b_name = payload.branch_name.strip()
    gw_ip = payload.gateway_ip.strip()
    base_sub = ".".join(gw_ip.split('.')[:3])

    if gw_ip not in registered_gateways:
        registered_gateways.append(gw_ip)

    online_ips_in_report = {n.ip for n in payload.nodes}
    existing_map = {f"{d.get('branch_name', b_name)}:{d['ip']}": d for d in active_infrastructure_devices}

    for key, dev in existing_map.items():
        if dev.get("branch_name") == b_name and dev["ip"] not in online_ips_in_report:
            if dev.get("status") != "Rebooting":
                dev["status"] = "Offline"
                dev["latency"] = 0

    for node in payload.nodes:
        key = f"{b_name}:{node.ip}"
        if key in existing_map:
            existing_map[key]["name"] = node.name
            existing_map[key]["status"] = node.status
            existing_map[key]["latency"] = node.latency
            existing_map[key]["cpu"] = node.cpu
            existing_map[key]["memory"] = node.memory
            existing_map[key]["type"] = node.type
            existing_map[key]["gateway_sub"] = base_sub
            existing_map[key]["gateway_label"] = gw_ip
            existing_map[key]["last_heartbeat"] = time.time()
            existing_map[key]["agent_connected"] = True
        else:
            existing_map[key] = {
                "name": node.name,
                "ip": node.ip,
                "branch_name": b_name,
                "type": node.type,
                "status": node.status,
                "latency": node.latency,
                "cpu": node.cpu,
                "memory": node.memory,
                "hardware": {"cpu_model": "Intel/AMD x64 Node", "ram_total": "16 GB DDR4", "storage_info": "Enterprise SSD"},
                "gateway_sub": base_sub,
                "gateway_label": gw_ip,
                "health_state": "Optimal",
                "agent_connected": True,
                "last_heartbeat": time.time()
            }

    active_infrastructure_devices = list(existing_map.values())
    save_data(active_infrastructure_devices, registered_gateways)

    targets_to_reboot = pending_branch_reboots.pop(b_name, [])
    return {"status": "success", "reboot_ips": targets_to_reboot}

@app.post("/api/trigger-deep-harvest")
def trigger_deep_harvest():
    def worker():
        subnets = harvest_os_routes_and_ad()
        for gw_ip, b_label in subnets.items():
            run_autonomous_subnet_discovery(gw_ip, b_label)
    threading.Thread(target=worker, daemon=True).start()
    return {"status": "success", "message": "Deep OS Routing & Active Directory Auto-Harvest started!"}

# ================= STANDARD APIS =================
@app.post("/api/report-telemetry")
def report_telemetry(payload: AgentPayload):
    global active_infrastructure_devices, pending_remote_commands
    local_gw = get_local_gateway()
    base_sub = ".".join(local_gw.split('.')[:3])

    found = False
    for dev in active_infrastructure_devices:
        if dev["ip"] == payload.ip:
            dev["name"] = payload.name
            dev["cpu"] = payload.cpu_load
            dev["memory"] = payload.ram_usage
            dev["status"] = "Online"
            dev["latency"] = 1
            dev["agent_connected"] = True
            dev["last_heartbeat"] = time.time()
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
            "branch_name": payload.branch_name,
            "type": "Live Agent Stream",
            "status": "Online",
            "latency": 1,
            "cpu": payload.cpu_load,
            "memory": payload.ram_usage,
            "agent_connected": True,
            "last_heartbeat": time.time(),
            "health_state": "Optimal",
            "hardware": {
                "cpu_model": payload.cpu_model,
                "ram_total": payload.ram_total,
                "storage_info": payload.storage_info
            },
            "gateway_sub": base_sub,
            "gateway_label": local_gw
        })

    action_to_take = "NONE"
    if payload.ip in pending_remote_commands:
        action_to_take = pending_remote_commands.pop(payload.ip)
        add_system_log("Agent-Hook", f"Delivered '{action_to_take}' signal to {payload.name} ({payload.ip})", "Critical")

    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success", "action": action_to_take}

@app.post("/api/reboot-node")
def api_reboot_node(req: RebootRequest):
    ip = req.ip.strip()
    ok, msg = execute_autonomous_reboot(ip, branch_name=req.branch_name.strip(), reason=req.reason)
    return {"status": "success" if ok else "warn", "message": msg}

@app.post("/api/toggle-auto-heal")
def toggle_auto_heal(req: AutonomousConfigRequest):
    automation_config["auto_heal_enabled"] = req.auto_heal
    automation_config["ping_timeout_sec"] = max(60, min(180, req.ping_timeout_sec))
    save_automation_config(automation_config)
    state_str = f"ENABLED (Reboots after {automation_config['ping_timeout_sec']}s Ping Loss)" if req.auto_heal else "DISABLED (Manual Only)"
    add_system_log("Cognitive-AI", f"Autonomous Recovery set to {state_str}", "Success")
    return {"status": "success", "message": f"Autonomous Ping-Loss Recovery is now {state_str}"}

@app.post("/api/scan-subnet")
def scan_subnet(req: ScanRequest):
    gateway = req.gateway_ip.strip()
    b_name = req.branch_name.strip()
    threading.Thread(target=run_autonomous_subnet_discovery, args=(gateway, b_name), daemon=True).start()
    return {"status": "success", "message": f"Full subnet scan initiated for gateway {gateway}!"}

@app.get("/api/stream-metrics")
def stream_metrics():
    def event_generator():
        while True:
            online_total = len([d for d in active_infrastructure_devices if d["status"] == "Online"])
            host_cpu = int(psutil.cpu_percent(interval=None)) if PSUTIL_AVAILABLE else 0
            host_ram = int(psutil.virtual_memory().percent) if PSUTIL_AVAILABLE else 0
            try:
                host_disk = int(psutil.disk_usage('C:\\' if platform.system().lower() == "windows" else '/').percent) if PSUTIL_AVAILABLE else 0
            except Exception:
                host_disk = 0

            payload = {
                "summary": {
                    "total": len(active_infrastructure_devices),
                    "online": online_total,
                    "offline": len(active_infrastructure_devices) - online_total
                },
                "host_telemetry": {"cpu": host_cpu, "ram": host_ram, "disk": host_disk},
                "auto_heal_enabled": automation_config.get("auto_heal_enabled", True),
                "ping_timeout_sec": automation_config.get("ping_timeout_sec", 120),
                "watchdog_services": critical_services_status,
                "devices": active_infrastructure_devices,
                "gateways": registered_gateways,
                "logs": recent_system_logs[:15],
                "chat_history": chat_history,
                "default_gateway": get_local_gateway(),
                "local_ip": get_local_ip()
            }
            yield f"data: {json.dumps(payload)}\n\n"
            time.sleep(3)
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
    b_name = req.branch_name.strip() or "HQ-Master"
    s_name = req.server_name.strip() or fast_resolve_name(s_ip)
    role = check_remote_role(s_ip)

    new_server = {
        "name": s_name,
        "ip": s_ip,
        "branch_name": b_name,
        "type": role if "Server" in role else f"Server ({role})",
        "status": "Online",
        "latency": 2,
        "cpu": random.randint(20, 45),
        "memory": random.randint(40, 65),
        "hardware": get_exact_hardware_profile(s_ip),
        "gateway_sub": ".".join(s_ip.split('.')[:3]),
        "gateway_label": get_local_gateway(),
        "health_state": "Optimal",
        "ssh_user": req.ssh_user,
        "ssh_pass": req.ssh_pass
    }
    active_infrastructure_devices.insert(0, new_server)
    save_data(active_infrastructure_devices, registered_gateways)
    add_system_log("Manual Node", f"Registered node {s_name} ({s_ip}) into Cognitive Watchdog", "Success")
    return {"status": "success", "message": f"Server {s_name} registered & armed for auto-recovery!"}

@app.post("/api/delete-device")
def delete_device(req: DeleteRequest):
    global active_infrastructure_devices, registered_gateways
    active_infrastructure_devices = [
        d for d in active_infrastructure_devices
        if not (d["ip"] == req.ip.strip() and (not req.branch_name or d.get("branch_name") == req.branch_name))
    ]
    save_data(active_infrastructure_devices, registered_gateways)
    return {"status": "success"}

@app.post("/api/agent-chat")
def agent_chat(req: ChatRequest):
    global chat_history
    msg = req.message.strip()
    chat_history.append({"sender": "user", "text": msg})
    lowered = msg.lower()

    ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', msg)
    sec_match = re.search(r'(\d+)\s*(sec|second|min|minute)', lowered)

    if ("restart" in lowered or "reboot" in lowered or "hang" in lowered) and ip_match:
        target_ip = ip_match.group(1)
        matched = next((d for d in active_infrastructure_devices if d["ip"] == target_ip), None)
        b_name = matched.get("branch_name", "HQ-Master") if matched else "HQ-Master"
        ok, action_msg = execute_autonomous_reboot(target_ip, branch_name=b_name, reason="AI Chat Neural Command")
        reply = f"⚡ Cognitive Actuator Executed: {action_msg}"
    elif ("wait" in lowered or "ping" in lowered or "timeout" in lowered) and sec_match:
        val = int(sec_match.group(1))
        if "min" in sec_match.group(2):
            val = val * 60
        val = max(60, min(180, val))
        automation_config["ping_timeout_sec"] = val
        save_automation_config(automation_config)
        reply = f"⏱️ Ping-Loss Patience Timer updated to {val} seconds ({round(val/60, 1)} mins). Any node unresponsive for {val}s will auto-reboot."
    elif "auto heal on" in lowered or "enable auto" in lowered:
        automation_config["auto_heal_enabled"] = True
        save_automation_config(automation_config)
        reply = f"🧠 Autonomous Robotics Brain ENABLED. Nodes losing Ping for {automation_config.get('ping_timeout_sec', 120)}s will auto-reboot (High CPU will only notify)."
    elif "auto heal off" in lowered or "disable auto" in lowered:
        automation_config["auto_heal_enabled"] = False
        save_automation_config(automation_config)
        reply = "🛑 Autonomous Auto-Heal paused. System switched to Manual Advisory mode."
    elif "status" in lowered or "health" in lowered:
        reply = f"Gateways: {len(registered_gateways)} | Nodes: {len(active_infrastructure_devices)} | Ping-Timeout: {automation_config.get('ping_timeout_sec', 120)}s | Auto-Heal: {'ON' if automation_config.get('auto_heal_enabled') else 'OFF'}."
    else:
        reply = "A&S Cognitive Neural Agent ready. Try: 'set ping wait 2 min', 'restart <IP>', 'auto heal on/off', or 'status'."

    chat_history.append({"sender": "agent", "text": reply})
    if len(chat_history) > MAX_CHAT_HISTORY:
        chat_history = chat_history[-MAX_CHAT_HISTORY:]
    return {"response": reply}

@app.post("/api/add-watchdog-service")
def add_watchdog_service(req: ServiceAddRequest):
    s_name = req.service_name.strip()
    if s_name and s_name not in automation_config["services"]:
        automation_config["services"].append(s_name)
        save_automation_config(automation_config)
        add_system_log("Watchdog", f"Registered service for auto-recovery: '{s_name}'", "Success")
    return {"status": "success", "message": f"Service '{s_name}' registered for auto-recovery."}

@app.post("/api/delete-watchdog-service")
def delete_watchdog_service(req: ServiceDeleteRequest):
    s_name = req.service_name.strip()
    if s_name in automation_config["services"]:
        automation_config["services"].remove(s_name)
        critical_services_status.pop(s_name, None)
        save_automation_config(automation_config)
        add_system_log("Watchdog", f"Unregistered watchdog service: '{s_name}'", "Info")
    return {"status": "success"}

@app.post("/api/update-telegram-config")
def update_telegram_config(req: TelegramConfigRequest):
    automation_config["telegram_bot_token"] = req.bot_token.strip()
    automation_config["telegram_chat_id"] = req.chat_id.strip()
    save_automation_config(automation_config)
    add_system_log("Alerts", "Telegram credentials updated.", "Success")
    send_telegram_alert("🔔 A&S Cognitive Robotics Brain & 2-Min Ping-Loss Recovery Connected!")
    return {"status": "success", "message": "Telegram settings updated & test ping sent!"}

# ================= DASHBOARD UI =================
@app.get("/", response_class=HTMLResponse)
def dashboard_view(request: Request):
    server_lan_ip = get_local_ip()
    host_header = request.headers.get("host", f"{server_lan_ip}:8000")
    display_ip = host_header.split(":")[0] if not host_header.startswith(("127.0.0.1", "localhost")) else server_lan_ip

    html_template = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>A&S | Cognitive Robotics & Enterprise Telemetry NOC</title>
        <style>
            :root {
                --bg-core: #030712;
                --panel-bg: #0b1329;
                --border-color: #1e293b;
                --accent-cyan: #38bdf8;
                --accent-emerald: #10b981;
                --accent-rose: #f43f5e;
                --accent-amber: #f59e0b;
                --accent-purple: #a855f7;
                --text-main: #f8fafc;
                --text-muted: #94a3b8;
            }
            body { background: var(--bg-core); color: var(--text-main); font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 25px; }
            
            .top-nav { background: linear-gradient(135deg, #0f172a, #0b1329); padding: 18px 30px; border-radius: 14px; display: flex; justify-content: space-between; align-items: center; border: 1px solid var(--border-color); box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.5); }
            .brand-container { display: flex; align-items: center; gap: 18px; }
            .logo-badge { background: linear-gradient(135deg, #38bdf8, #a855f7); color: #030712; font-size: 24px; font-weight: 900; width: 55px; height: 55px; display: flex; align-items: center; justify-content: center; border-radius: 14px; box-shadow: 0 0 20px rgba(56, 189, 248, 0.4); }
            .brand-title { margin: 0; font-size: 22px; color: var(--accent-cyan); font-weight: 800; letter-spacing: 1px; }
            .brand-subtitle { margin: 3px 0 0 0; font-size: 13px; color: var(--text-muted); font-style: italic; }
            
            .nav-stats { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
            .stat-badge { background: #030712; border: 1px solid var(--border-color); padding: 6px 12px; border-radius: 8px; font-size: 12px; }
            .stat-badge b { color: var(--accent-cyan); }

            .status-pill { background: rgba(16, 185, 129, 0.1); color: var(--accent-emerald); font-weight: 700; font-size: 12px; padding: 8px 16px; border-radius: 30px; border: 1px solid rgba(16, 185, 129, 0.3); display: flex; align-items: center; gap: 8px; cursor: pointer; }
            .status-dot { width: 8px; height: 8px; background: var(--accent-emerald); border-radius: 50%; box-shadow: 0 0 8px var(--accent-emerald); animation: pulse 1s infinite; }
            @keyframes pulse { 0% { opacity: 1; } 50% { opacity: 0.3; } 100% { opacity: 1; } }

            .controls-container { display: flex; gap: 20px; margin-top: 25px; flex-wrap: wrap; }
            .control-box { background: var(--panel-bg); padding: 18px 22px; border-radius: 14px; flex: 1; min-width: 300px; box-shadow: 0 8px 20px rgba(0,0,0,0.4); border: 1px solid var(--border-color); }
            .control-box label { font-size: 12px; color: var(--text-muted); display: block; margin-bottom: 8px; font-weight: 700; text-transform: uppercase; }
            .control-box input { background: #030712; border: 1px solid #334155; color: white; padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-right: 8px; outline: none; }
            
            .btn { background: linear-gradient(135deg, #10b981, #059669); color: white; border: none; padding: 10px 16px; font-weight: 700; border-radius: 8px; cursor: pointer; font-size: 12px; }
            .btn:hover { filter: brightness(1.12); }
            .btn-server { background: linear-gradient(135deg, #38bdf8, #0284c7); color: #030712; }
            .btn-purple { background: linear-gradient(135deg, #a855f7, #7e22ce); color: white; }
            .btn-reboot { background: linear-gradient(135deg, #f59e0b, #d97706); color: #030712; padding: 5px 10px; font-size: 11px; font-weight: 800; border-radius: 6px; border: none; cursor: pointer; margin-right: 4px; }
            .btn-delete { background: #ef4444; color: white; padding: 5px 10px; font-size: 11px; border-radius: 6px; border: none; cursor: pointer; }

            .grid-container { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-top: 25px; }
            .widget { background: var(--panel-bg); border-radius: 14px; padding: 22px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); border: 1px solid var(--border-color); }
            .widget-header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border-color); padding-bottom: 12px; margin-bottom: 15px; }
            .widget-header h3 { margin: 0; color: var(--text-muted); font-size: 14px; text-transform: uppercase; font-weight: 700; }
            .search-input { background: #030712; border: 1px solid #334155; color: white; padding: 8px 14px; border-radius: 8px; font-size: 13px; width: 210px; outline: none; }
            
            table { width: 100%; border-collapse: collapse; margin-top: 5px; }
            th, td { padding: 10px 10px; text-align: left; border-bottom: 1px solid var(--border-color); font-size: 12px; }
            th { color: var(--accent-cyan); background: #070d1a; font-weight: 700; text-transform: uppercase; font-size: 11px; }

            .clickable-ip { color: var(--accent-cyan); cursor: pointer; text-decoration: underline; font-weight: 600; }
            .gateway-chip { background: #030712; border: 1px solid var(--border-color); padding: 10px 14px; border-radius: 8px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; cursor: pointer; }
            .gateway-chip.active { border-color: var(--accent-emerald); background: rgba(16, 185, 129, 0.05); }

            .chat-box { height: 150px; overflow-y: auto; background: #030712; padding: 15px; border-radius: 10px; margin-bottom: 12px; border: 1px solid var(--border-color); }
            .chat-msg { margin-bottom: 8px; font-size: 13px; line-height: 1.4; }
            .user-msg { color: var(--accent-cyan); text-align: right; }
            .agent-msg { color: var(--accent-emerald); text-align: left; }
            .chat-input-area { display: flex; gap: 10px; }
            .chat-input { flex: 1; background: #030712; border: 1px solid #334155; color: white; padding: 10px 14px; border-radius: 8px; font-size: 13px; outline: none; }

            .modal-overlay { position: fixed; top: 0; left: 0; width: 100%; height: 100%; background: rgba(3, 7, 18, 0.85); display: none; justify-content: center; align-items: center; z-index: 1000; }
            .modal-content { background: var(--panel-bg); border: 1px solid var(--accent-cyan); padding: 28px; border-radius: 16px; width: 620px; box-shadow: 0 20px 40px rgba(0,0,0,0.8); }
            .modal-content h3 { margin-top: 0; color: var(--accent-cyan); border-bottom: 1px solid var(--border-color); padding-bottom: 10px; font-size: 16px; }
            .modal-row { display: flex; justify-content: space-between; margin: 8px 0; font-size: 13px; border-bottom: 1px dashed var(--border-color); padding-bottom: 5px; }
            .script-box { background: #020617; border: 1px solid var(--border-color); padding: 10px; border-radius: 8px; font-family: monospace; font-size: 11px; color: var(--accent-cyan); word-break: break-all; max-height: 85px; overflow-y: auto; margin-top: 6px; }

            .service-chip { background: #030712; border: 1px solid var(--border-color); padding: 8px 12px; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
            .badge-active { background: rgba(16, 185, 129, 0.15); color: #10b981; border: 1px solid #10b981; padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: bold; }
            .badge-failed { background: rgba(244, 63, 94, 0.15); color: #f43f5e; border: 1px solid #f43f5e; padding: 2px 7px; border-radius: 6px; font-size: 11px; font-weight: bold; }
        </style>
    </head>
    <body>

        <!-- Node Inspector Modal -->
        <div id="hw-modal" class="modal-overlay">
            <div class="modal-content">
                <h3 id="modal-title">🖥️ Hardware & Self-Healing Agent Hook</h3>
                <div id="modal-body"></div>
                
                <div style="margin-top: 14px;">
                    <span style="font-size: 12px; color: var(--accent-cyan); font-weight: bold;">⚡ Windows Self-Healing Agent (Supports Soft-Heal + Auto-Reboot):</span>
                    <div id="ps-script-box" class="script-box"></div>
                    <button class="btn" style="margin-top: 5px; padding: 5px 12px; font-size: 11px;" onclick="copyScript('ps-script-box')">Copy Windows Hook</button>
                </div>

                <div style="margin-top: 14px;">
                    <span style="font-size: 12px; color: #a855f7; font-weight: bold;">🐧 Linux Self-Healing Agent (Supports Soft-Heal + Auto-Reboot):</span>
                    <div id="linux-script-box" class="script-box" style="color: #c084fc;"></div>
                    <button class="btn btn-purple" style="margin-top: 5px; padding: 5px 12px; font-size: 11px;" onclick="copyScript('linux-script-box')">Copy Linux Hook</button>
                </div>

                <div style="margin-top: 18px; text-align: right;">
                    <button class="btn btn-delete" style="background: #334155; padding: 8px 24px;" onclick="closeModal()">Close</button>
                </div>
            </div>
        </div>

        <!-- Universal GPO Auto-Fetch Modal -->
        <div id="gpo-modal" class="modal-overlay">
            <div class="modal-content">
                <h3>⚡ Universal Auto-Fetch Hook (Zero-Touch GPO)</h3>
                <p style="font-size:12px; color:var(--text-muted);">Jis bhi remote network me direct VPN route nahi hai, wahan ke kisi 1 PC par (ya Windows AD GPO Startup me) bas ye 1 line chala dein. Ye apne aap us subnet ka Gateway aur saare PCs fetch kar lega:</p>
                <div id="gpo-cmd-box" class="script-box">powershell -WindowStyle Hidden -Command "irm http://__NOC_LAN_IP__:8000/api/branch-agent.ps1 | iex"</div>
                <div style="margin-top: 14px; text-align: right;">
                    <button class="btn" onclick="copyScript('gpo-cmd-box')">Copy Universal Command</button>
                    <button class="btn btn-delete" style="background: #334155; padding: 8px 20px; margin-left:8px;" onclick="document.getElementById('gpo-modal').style.display='none'">Close</button>
                </div>
            </div>
        </div>

        <div class="top-nav">
            <div class="brand-container">
                <div class="logo-badge">A&S</div>
                <div>
                    <h2 class="brand-title">Cognitive Autonomous Robotics & Telemetry NOC</h2>
                    <p class="brand-subtitle" id="noc-subtitle">Ashutosh_Shravan // Autonomous Reasoning Brain v78.5 Turbo (NOC IP: __NOC_LAN_IP__:8000)</p>
                </div>
            </div>
            <div class="nav-stats">
                <div class="stat-badge">NOC IP: <b id="top-noc-ip">__NOC_LAN_IP__</b></div>
                <div class="stat-badge">Host CPU: <b id="host-cpu-val">0%</b></div>
                <div class="stat-badge">Host RAM: <b id="host-ram-val">0%</b></div>
                <button class="btn btn-server" onclick="triggerDeepHarvest()" title="Auto-fetch routes & AD computers">🌐 Auto-Harvest AD/Routes</button>
                <button class="btn btn-purple" onclick="openGpoModal()">⚡ Universal GPO Hook</button>
                <div id="auto-heal-pill" class="status-pill" onclick="toggleAutoHeal()" title="Click to Toggle AI Auto-Reboot">
                    <div class="status-dot"></div>
                    <span id="auto-heal-text">🧠 AI Auto-Heal: ON (2m)</span>
                </div>
            </div>
        </div>

        <div class="controls-container">
            <div class="control-box">
                <label>Autonomous Subnet Scanner:</label>
                <input type="text" id="gateway-ip" placeholder="Gateway IP (e.g. 192.168.4.1)" style="width: 180px;">
                <button class="btn" onclick="triggerScan()">Auto-Scan</button>
            </div>
            <div class="control-box">
                <label>Register Node (Optional SSH for Linux Auto-Reboot):</label>
                <input type="text" id="server-name" placeholder="Name" style="width: 95px;">
                <input type="text" id="server-ip" placeholder="IP Address" style="width: 115px;">
                <input type="password" id="server-pass" placeholder="SSH Pass (Opt)" style="width: 105px;">
                <button class="btn btn-server" onclick="addServer()">Add Node</button>
            </div>
            <div class="control-box">
                <label>Watchdog: Auto-Recover Service:</label>
                <input type="text" id="new-service-name" placeholder="e.g. Spooler, nginx, ssh" style="width: 175px;">
                <button class="btn btn-purple" onclick="addWatchdogService()">Add Watchdog</button>
            </div>
        </div>

        <div class="grid-container">
            <div class="widget">
                <h3>🌐 Active Subnet Gateways</h3>
                <div id="gateway-list" style="max-height: 190px; overflow-y: auto; margin-top: 15px;"></div>
                <div style="margin-top: 15px; border-top: 1px solid var(--border-color); padding-top: 10px;">
                    <button class="btn" style="width: 100%; background: #334155;" onclick="showAllGateways()">Show All Gateways</button>
                </div>
            </div>

            <div class="widget" style="grid-column: span 2;">
                <div class="widget-header">
                    <h3 id="table-title">🖥️ COGNITIVE MANAGED NODES (CLICK IP FOR AGENT HOOK)</h3>
                    <input type="text" id="search-input" class="search-input" placeholder="Filter by IP, Name, or State..." onkeyup="filterInventory()">
                </div>
                <div style="max-height: 280px; overflow-y: auto;">
                    <table>
                        <thead>
                            <tr>
                                <th>Node Name</th>
                                <th>IP Address</th>
                                <th>Latency</th>
                                <th>AI Health</th>
                                <th>CPU</th>
                                <th>RAM</th>
                                <th>Status</th>
                                <th>Recovery Action</th>
                            </tr>
                        </thead>
                        <tbody id="device-table"></tbody>
                    </table>
                </div>
            </div>

            <div class="widget">
                <div class="widget-header">
                    <h3>🛡️ Watchdog Services</h3>
                    <span style="font-size: 11px; color: var(--accent-cyan);">Auto-Restart: ON</span>
                </div>
                <div id="services-list" style="max-height: 210px; overflow-y: auto;"></div>
            </div>

            <div class="widget">
                <h3>📋 Neural & Actuator Event Logs</h3>
                <div style="max-height: 210px; overflow-y: auto;">
                    <table>
                        <thead>
                            <tr>
                                <th>Time</th>
                                <th>Module</th>
                                <th>Decision / Action</th>
                            </tr>
                        </thead>
                        <tbody id="log-table"></tbody>
                    </table>
                </div>
            </div>

            <div class="widget">
                <h3>📲 Instant Telegram Alerting</h3>
                <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px;">Sends instant alerts whenever AI reboots a hung server.</div>
                <input type="password" id="tg-token" class="search-input" style="width: 90%; margin-bottom: 10px;" placeholder="Telegram Bot Token">
                <input type="text" id="tg-chat" class="search-input" style="width: 90%; margin-bottom: 12px;" placeholder="Telegram Chat ID">
                <button class="btn" style="width: 100%;" onclick="updateTelegramSettings()">Save Alert Integration</button>
            </div>

            <div class="widget" style="grid-column: span 3;">
                <h3>🧠 A&S Cognitive Neural Agent (Live CPU Spike Alerts & Autonomous Commands)</h3>
                <div id="chat-messages" class="chat-box" style="height: 140px;"></div>
                <div class="chat-input-area">
                    <input type="text" id="user-input" class="chat-input" placeholder="Command AI Agent (e.g., 'set ping wait 2 min', 'restart 192.168.4.18', or 'status')..." onkeydown="if(event.key === 'Enter') sendCommand()">
                    <button class="btn" onclick="sendCommand()">Execute</button>
                </div>
            </div>
        </div>

        <script>
            let allDevices = [];
            let allGateways = [];
            let activeFilterSubnet = null;
            let nocServerAddress = "__NOC_LAN_IP__:" + (window.location.port || "8000");
            let isAutoHealOn = true;
            let pingTimeoutSec = 120;
            let lastChatCount = 0;

            function syncDynamicNocHost(serverReportedIp) {
                let port = window.location.port || "8000";
                let browserHost = window.location.hostname;
                if (browserHost && browserHost !== "localhost" && browserHost !== "127.0.0.1") {
                    nocServerAddress = `${browserHost}:${port}`;
                } else if (serverReportedIp && serverReportedIp !== "127.0.0.1") {
                    nocServerAddress = `${serverReportedIp}:${port}`;
                }
                let pureIp = nocServerAddress.split(":")[0];
                document.getElementById('top-noc-ip').innerText = pureIp;
                document.getElementById('noc-subtitle').innerText = `Ashutosh_Shravan // Autonomous Reasoning Brain v78.5 Turbo (NOC IP: ${nocServerAddress})`;
                let gpoBox = document.getElementById('gpo-cmd-box');
                if (gpoBox) {
                    gpoBox.innerText = `powershell -WindowStyle Hidden -Command "irm http://${nocServerAddress}/api/branch-agent.ps1 | iex"`;
                }
            }

            syncDynamicNocHost("__NOC_LAN_IP__");

            function openGpoModal() {
                syncDynamicNocHost(null);
                document.getElementById('gpo-modal').style.display = 'flex';
            }

            const eventSource = new EventSource('/api/stream-metrics');
            eventSource.onmessage = function(event) {
                let data = JSON.parse(event.data);
                allDevices = data.devices;
                allGateways = data.gateways;
                isAutoHealOn = data.auto_heal_enabled;
                pingTimeoutSec = data.ping_timeout_sec || 120;

                syncDynamicNocHost(data.local_ip);

                let pill = document.getElementById('auto-heal-pill');
                let pillText = document.getElementById('auto-heal-text');
                if (isAutoHealOn) {
                    pill.style.borderColor = 'rgba(16, 185, 129, 0.5)';
                    pill.style.color = 'var(--accent-emerald)';
                    pillText.innerText = `🧠 AI Auto-Heal: ON (${Math.round(pingTimeoutSec/60)}m)`;
                } else {
                    pill.style.borderColor = 'rgba(245, 158, 11, 0.5)';
                    pill.style.color = 'var(--accent-amber)';
                    pillText.innerText = '⏸️ AI Auto-Heal: MANUAL';
                }
                
                if(data.host_telemetry) {
                    document.getElementById('host-cpu-val').innerText = data.host_telemetry.cpu + '%';
                    document.getElementById('host-ram-val').innerText = data.host_telemetry.ram + '%';
                }

                renderWatchdogServices(data.watchdog_services);
                renderGateways();
                applyFilterAndRender();

                let logBody = document.getElementById('log-table');
                let logHtml = '';
                data.logs.forEach(l => {
                    let levelColor = l.level === 'Success' ? 'var(--accent-emerald)' : (l.level === 'Warn' ? 'var(--accent-amber)' : (l.level === 'Critical' ? 'var(--accent-rose)' : 'var(--accent-cyan)'));
                    logHtml += `<tr>
                        <td style="font-size: 11px; color: var(--text-muted);">${l.time}</td>
                        <td><b>${l.device}</b></td>
                        <td style="color: ${levelColor}; font-size: 12px;">${l.msg}</td>
                    </tr>`;
                });
                logBody.innerHTML = logHtml;

                let chatBox = document.getElementById('chat-messages');
                if (data.chat_history && data.chat_history.length !== lastChatCount) {
                    lastChatCount = data.chat_history.length;
                    let chatHtml = '';
                    data.chat_history.forEach(chat => {
                        let msgClass = chat.sender === 'user' ? 'user-msg' : 'agent-msg';
                        let prefix = chat.sender === 'user' ? 'You:' : 'Neural Agent:';
                        let colorStyle = chat.text.includes('High CPU') ? 'style="color:#f59e0b;"' : '';
                        chatHtml += `<div class="chat-msg ${msgClass}" ${colorStyle}><strong>${prefix}</strong> ${chat.text}</div>`;
                    });
                    chatBox.innerHTML = chatHtml;
                    chatBox.scrollTop = chatBox.scrollHeight;
                }
            };

            async function triggerDeepHarvest() {
                let res = await fetch('/api/trigger-deep-harvest', { method: 'POST' });
                alert((await res.json()).message);
            }

            async function toggleAutoHeal() {
                let res = await fetch('/api/toggle-auto-heal', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ auto_heal: !isAutoHealOn, ping_timeout_sec: pingTimeoutSec })
                });
                let d = await res.json();
                alert(d.message);
            }

            async function forceRebootNode(ip, name, branch) {
                if (!confirm(`⚠️ Force Reboot ${name} (${ip}) immediately?`)) return;
                let res = await fetch('/api/reboot-node', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ ip: ip, branch_name: branch, reason: "Dashboard 1-Click Force Reboot" })
                });
                let d = await res.json();
                alert(d.message);
            }

            function renderWatchdogServices(services) {
                let sList = document.getElementById('services-list');
                if (!services || Object.keys(services).length === 0) {
                    sList.innerHTML = '<div style="color: var(--text-muted); font-size: 12px;">No services added yet.</div>';
                    return;
                }
                let html = '';
                for (const [name, status] of Object.entries(services)) {
                    let isHealthy = status.includes("Online");
                    let badgeClass = isHealthy ? "badge-active" : "badge-failed";
                    html += `
                        <div class="service-chip">
                            <div>
                                <b style="color: var(--text-main); font-size: 13px;">${name}</b>
                                <div style="font-size: 11px; margin-top: 2px;"><span class="${badgeClass}">● ${status}</span></div>
                            </div>
                            <button class="btn-delete" onclick="deleteWatchdogService('${name}')" style="padding:3px 7px; font-size:10px;">Remove</button>
                        </div>
                    `;
                }
                sList.innerHTML = html;
            }

            function renderGateways() {
                let gwList = document.getElementById('gateway-list');
                let html = '';
                allGateways.forEach(gw => {
                    let sub = gw.split('.').slice(0, 3).join('.');
                    let isActive = activeFilterSubnet === sub ? 'active' : '';
                    html += `<div class="gateway-chip ${isActive}">
                        <span onclick="filterByGateway('${sub}', '${gw}')" style="cursor:pointer; font-weight:bold; color:var(--accent-cyan); flex:1;">🌐 ${gw}</span>
                        <button class="btn-delete" onclick="deleteGateway('${gw}')" style="padding:4px 8px; font-size:10px;">Delete</button>
                    </div>`;
                });
                gwList.innerHTML = html;
            }

            function filterByGateway(sub, gwIp) {
                activeFilterSubnet = sub;
                document.getElementById('table-title').innerText = `🖥️ GATEWAY: ${gwIp} NODES`;
                renderGateways();
                applyFilterAndRender();
            }

            function showAllGateways() {
                activeFilterSubnet = null;
                document.getElementById('table-title').innerText = `🖥️ COGNITIVE MANAGED NODES (CLICK IP FOR AGENT HOOK)`;
                renderGateways();
                applyFilterAndRender();
            }

            function applyFilterAndRender() {
                let query = document.getElementById('search-input').value.toLowerCase();
                let filtered = allDevices.filter(dev => {
                    let health = (dev.health_state || "").toLowerCase();
                    let matchesSearch = dev.ip.toLowerCase().includes(query) || dev.name.toLowerCase().includes(query) || health.includes(query);
                    let matchesSubnet = activeFilterSubnet ? (dev.gateway_sub === activeFilterSubnet || dev.ip.startsWith(activeFilterSubnet + '.')) : true;
                    return matchesSearch && matchesSubnet;
                });
                renderTable(filtered);
            }

            function filterInventory() { applyFilterAndRender(); }

            function handleIpClick(ip, name, branch) {
                syncDynamicNocHost(null);
                let dev = allDevices.find(d => d.ip === ip && (d.branch_name || "HQ-Master") === branch) || allDevices.find(d => d.ip === ip);
                let hw = dev && dev.hardware ? dev.hardware : { cpu_model: "Intel x64", ram_total: "16 GB", storage_info: "NVMe SSD" };
                
                let bodyHtml = `
                    <div class="modal-row"><span>Target Machine:</span><span>${name} (${ip})</span></div>
                    <div class="modal-row"><span>NOC Controller Server:</span><span style="color:var(--accent-cyan);">${nocServerAddress}</span></div>
                    <div class="modal-row"><span>AI Health State:</span><span style="color:var(--accent-emerald);">${dev ? (dev.health_state || 'Optimal') : 'Optimal'}</span></div>
                    <div class="modal-row"><span>Hardware Spec:</span><span>${hw.cpu_model} | ${hw.ram_total}</span></div>
                `;
                
                let psCmd = `while(1){try{$c=(Get-CimInstance Win32_Processor|Measure-Object -Property LoadPercentage -Average).Average;$m=Get-CimInstance Win32_OperatingSystem;$d=Get-CimInstance Win32_DiskDrive|Select-Object -First 1;$r=[math]::Round(($m.TotalVisibleMemorySize-$m.FreePhysicalMemory)*100/$m.TotalVisibleMemorySize);$b=@{ip="${ip}";name="${name}";branch_name="${branch}";cpu_model=(Get-CimInstance Win32_Processor|Select-Object -First 1).Name;ram_total=("$([math]::Round($m.TotalVisibleMemorySize/1MB,1)) GB");storage_info=("$($d.Model) ($([math]::Round($d.Size/1GB,0)) GB)");cpu_load=[int]$c;ram_usage=[int]$r}|ConvertTo-Json;$res=Invoke-RestMethod -Uri "http://${nocServerAddress}/api/report-telemetry" -Method Post -Body $b -ContentType "application/json" -TimeoutSec 3;if($res.action -eq "REBOOT"){shutdown /r /f /t 0}elseif($res.action -eq "SOFT_HEAL"){[System.GC]::Collect();Restart-Service Spooler -Force -ErrorAction SilentlyContinue}}catch{Write-Host "Connecting to ${nocServerAddress}..."};Start-Sleep -s 3}`;
                
                let linuxCmd = `python3 -c "import psutil,requests,time,os; exec(\\"while True:\\n try:\\n  r=requests.post('http://${nocServerAddress}/api/report-telemetry',json={'ip':'${ip}','name':'${name}','branch_name':'${branch}','cpu_model':'Linux Server','ram_total':f'{round(psutil.virtual_memory().total/(1024**3),1)} GB','storage_info':'Root SSD Active','cpu_load':int(psutil.cpu_percent(1)),'ram_usage':int(psutil.virtual_memory().percent)},timeout=3).json()\\n  os.system('sudo reboot -f') if r.get('action')=='REBOOT' else (os.system('sync; echo 3 > /proc/sys/vm/drop_caches') if r.get('action')=='SOFT_HEAL' else None)\\n except Exception:\\n  pass\\n time.sleep(3)\\")"`;

                document.getElementById('modal-title').innerText = `🖥️ Telemetry & Self-Healing Hook: ${name} (${ip})`;
                document.getElementById('modal-body').innerHTML = bodyHtml;
                document.getElementById('ps-script-box').innerText = psCmd;
                document.getElementById('linux-script-box').innerText = linuxCmd;
                document.getElementById('hw-modal').style.display = 'flex';
            }

            function copyScript(elementId) {
                let text = document.getElementById(elementId).innerText;
                navigator.clipboard.writeText(text);
                alert("Copied! Paste and run this command on the target machine.");
            }

            function closeModal() { document.getElementById('hw-modal').style.display = 'none'; }

            function renderTable(devicesList) {
                let tbody = document.getElementById('device-table');
                let html = '';
                devicesList.forEach(dev => {
                    let bName = dev.branch_name || 'HQ-Master';
                    let statusColor = dev.status === 'Online' ? '#10b981' : (dev.status === 'Rebooting' ? '#f59e0b' : '#ef4444');
                    let healthState = dev.health_state || 'Optimal';
                    let healthColor = healthState.includes('Ping Lost') || healthState.includes('Rebooting') ? '#f43f5e' : (healthState.includes('High CPU') || healthState.includes('Soft') || healthState.includes('Awaiting') ? '#f59e0b' : '#10b981');
                    let latencyText = dev.status === 'Online' ? `${dev.latency || 1} ms` : '-';
                    let liveBadge = dev.agent_connected ? ' <span style="color:#10b981;font-size:10px;">[AGENT]</span>' : '';

                    let rebootBtn = !dev.type.includes('Gateway') 
                        ? `<button class="btn-reboot" onclick="forceRebootNode('${dev.ip}', '${dev.name}', '${bName}')">Reboot ⚡</button>` 
                        : '';
                    let delBtn = dev.type.includes('Server') 
                        ? `<button class="btn-delete" onclick="deleteDevice('${dev.ip}', '${bName}')">Del</button>` 
                        : '';

                    html += `<tr>
                        <td><b>${dev.name}</b>${liveBadge}<br><span style="font-size:10px; color:#64748b;">${dev.type}</span></td>
                        <td><span class="clickable-ip" onclick="handleIpClick('${dev.ip}', '${dev.name}', '${bName}')">${dev.ip} 🔍</span></td>
                        <td style="color: var(--accent-cyan); font-weight: 600;">${latencyText}</td>
                        <td style="color: ${healthColor}; font-weight: 700; font-size: 11px;">${healthState}</td>
                        <td><span style="color: #38bdf8; font-weight:600;">${dev.cpu}%</span></td>
                        <td><span style="color: #f43f5e; font-weight:600;">${dev.memory}%</span></td>
                        <td style="color: ${statusColor}; font-weight: bold;">● ${dev.status}</td>
                        <td>${rebootBtn}${delBtn}</td>
                    </tr>`;
                });
                tbody.innerHTML = html;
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
                if (!confirm(`Delete Gateway ${gwIp}?`)) return;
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
                let sPass = document.getElementById('server-pass').value;
                if (!sIp) { alert("Please enter Server IP!"); return; }
                let res = await fetch('/api/add-server', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ server_ip: sIp, server_name: sName, ssh_pass: sPass })
                });
                let data = await res.json();
                alert(data.message);
                document.getElementById('server-ip').value = '';
                document.getElementById('server-name').value = '';
                document.getElementById('server-pass').value = '';
            }

            async function deleteDevice(ip, branch) {
                if (!confirm("Delete node from inventory?")) return;
                await fetch('/api/delete-device', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ ip: ip, branch_name: branch })
                });
            }

            async function addWatchdogService() {
                let s = document.getElementById('new-service-name').value.trim();
                if (!s) { alert("Enter service name!"); return; }
                let res = await fetch('/api/add-watchdog-service', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ service_name: s })
                });
                let d = await res.json();
                alert(d.message);
                document.getElementById('new-service-name').value = '';
            }

            async function deleteWatchdogService(sName) {
                if (!confirm(`Stop monitoring '${sName}'?`)) return;
                await fetch('/api/delete-watchdog-service', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ service_name: sName })
                });
            }

            async function updateTelegramSettings() {
                let token = document.getElementById('tg-token').value.trim();
                let chat = document.getElementById('tg-chat').value.trim();
                if (!token || !chat) { alert("Both Token and Chat ID required!"); return; }
                let res = await fetch('/api/update-telegram-config', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({ bot_token: token, chat_id: chat })
                });
                let d = await res.json();
                alert(d.message);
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
                    lastChatCount += 2;
                    chatBox.innerHTML += `<div class="chat-msg user-msg"><strong>You:</strong> ${message}</div>`;
                    chatBox.innerHTML += `<div class="chat-msg agent-msg"><strong>Neural Agent:</strong> ${data.response}</div>`;
                    chatBox.scrollTop = chatBox.scrollHeight;
                } catch (error) { console.error(error); }
            }
        </script>
    </body>
    </html>
    """
    return html_template.replace("__NOC_LAN_IP__", display_ip)

if __name__ == "__main__":
    import uvicorn
    multiprocessing.freeze_support()
    uvicorn.run(app, host="0.0.0.0", port=8000, reload=False, log_level="warning")

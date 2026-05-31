from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import threading
import requests
import time
from urllib.parse import urlparse, parse_qs

# In-memory session tracking for the ML features
# Structure: { "IP": { ...features... } }
active_sessions = {}

class HTTPHoneypot(BaseHTTPRequestHandler):
    
    def process_telemetry(self, attack_type, payload_str):
        client_ip = self.client_address[0]
        current_time = time.time()
        
        # Initialize session if new IP
        if client_ip not in active_sessions:
            active_sessions[client_ip] = {
                "start_time": current_time,
                "event_count": 0,
                "unique_paths": set(),
                "total_args": 0,
                "max_args": 0,
                "error_count": 0,
                "total_bytes": 0
            }
            
        session = active_sessions[client_ip]
        
        # Update BETH Features (Host/Behavioral)
        session["event_count"] += 1
        
        parsed_url = urlparse(self.path)
        session["unique_paths"].add(parsed_url.path)
        
        # Calculate arguments (query params + crude json keys if applicable)
        query_params = parse_qs(parsed_url.query)
        arg_count = len(query_params)
        
        # If POST JSON, add to arg count
        if payload_str and payload_str.startswith('{'):
            try:
                json_data = json.loads(payload_str)
                if isinstance(json_data, dict):
                    arg_count += len(json_data.keys())
            except:
                pass
                
        session["total_args"] += arg_count
        if arg_count > session["max_args"]:
            session["max_args"] = arg_count
            
        # Determine fake error responses
        is_error = False
        if parsed_url.path not in ['/', '/login', '/index.html']:
            is_error = True
            session["error_count"] += 1
            
        # Update CICIDS Features (Network Approximation)
        payload_size = len(payload_str) if payload_str else 0
        session["total_bytes"] += payload_size + len(self.path)
        flow_duration = current_time - session["start_time"]
        
        # Calculate derived metrics
        unique_events = len(session["unique_paths"])
        avg_args = session["total_args"] / session["event_count"] if session["event_count"] > 0 else 0
        
        # Build the structured telemetry payload
        # Map honeypot-observable data to the 20 CICIDS features the model expects.
        # Some features are approximated from HTTP-level telemetry.
        fwd_packets = session["event_count"]
        bwd_packets = session["event_count"]  # approx: 1 response per request
        fwd_len = session["total_bytes"]
        bwd_len = session["total_bytes"] * 2  # response bodies are typically larger
        pkt_count = fwd_packets + bwd_packets
        flow_bytes_per_sec = session["total_bytes"] / max(flow_duration, 0.001)
        flow_pkts_per_sec = pkt_count / max(flow_duration, 0.001)

        cicids_features = {
            'Destination Port':           self.server.server_port,
            'Flow Duration':              flow_duration * 1e6,  # CICIDS uses microseconds
            'Total Fwd Packets':          fwd_packets,
            'Total Backward Packets':     bwd_packets,
            'Total Length of Fwd Packets': fwd_len,
            'Total Length of Bwd Packets': bwd_len,
            'Fwd Packet Length Max':       payload_size if payload_size > 0 else len(self.path),
            'Fwd Packet Length Min':       min(len(self.path), payload_size) if payload_size > 0 else 0,
            'Flow Bytes/s':               flow_bytes_per_sec,
            'Flow Packets/s':             flow_pkts_per_sec,
            'Flow IAT Mean':              (flow_duration * 1e6) / max(pkt_count, 1),
            'Fwd IAT Total':              flow_duration * 1e6,
            'Bwd IAT Total':              flow_duration * 1e6,
            'Fwd PSH Flags':              1 if payload_size > 0 else 0,
            'SYN Flag Count':             1,  # every TCP flow starts with SYN
            'RST Flag Count':             0,
            'ACK Flag Count':             pkt_count,
            'Avg Fwd Segment Size':       fwd_len / max(fwd_packets, 1),
            'Avg Bwd Segment Size':       bwd_len / max(bwd_packets, 1),
            'Init_Win_bytes_forward':      65535,  # default TCP window
        }

        # Capture headers for deeper analysis (like User-Agent)
        user_agent = self.headers.get('User-Agent', 'Unknown')
        
        telemetry_data = {
            'ip': client_ip,
            'port': self.server.server_port,
            'type': attack_type,
            'user_agent': user_agent,
            'raw_payload': payload_str or "",
            'features': {
                'host': {
                    'event_count': session["event_count"],
                    'unique_events': unique_events,
                    'avg_args': avg_args,
                    'max_args': session["max_args"],
                    'error_count': session["error_count"]
                },
                'network': cicids_features
            }
        }
        
        # POST to the Flask Hub
        try:
            # Increase timeout and log results for debugging
            resp = requests.post('http://localhost:8000/api/attack', json=telemetry_data, timeout=5)
            with open('telemetry_debug.log', 'a') as f:
                f.write(f"[{time.ctime()}] IP: {client_ip} | Type: {attack_type} | Status: {resp.status_code}\n")
            if resp.status_code != 200:
                print(f"[-] Hub returned error {resp.status_code}: {resp.text}")
        except Exception as e:
            with open('telemetry_debug.log', 'a') as f:
                f.write(f"[{time.ctime()}] FAILED to reach hub: {e}\n")
            print(f"[-] Failed to log attack to hub: {e}")
            
        return is_error

    def do_GET(self):
        is_error = False
        
        # Serve the fake portal
        try:
            path = self.path
            if path == '/' or path == '/index.html':
                is_error = self.process_telemetry('benign_visit', "")
                file_path = 'fake_portal/index.html'
                content_type = 'text/html'
            elif path == '/styles.css':
                is_error = self.process_telemetry('benign_visit', "")
                file_path = 'fake_portal/styles.css'
                content_type = 'text/css'
            else:
                is_error = self.process_telemetry('http_get_scan', "")
                raise FileNotFoundError
                
            with open(file_path, 'rb') as f:
                content = f.read()
                
            self.send_response(200)
            self.send_header('Content-type', content_type)
            self.end_headers()
            self.wfile.write(content)
            
        except FileNotFoundError:
            self.send_response(404)
            self.send_header('Content-type', 'text/html')
            self.end_headers()
            self.wfile.write(b"<html><body><h1>404 Not Found</h1><p>The requested resource was not found on this server.</p></body></html>")

    def do_POST(self):
        content_length = int(self.headers.get('Content-Length', 0))
        post_data = self.rfile.read(content_length)
        payload_str = post_data.decode('utf-8', 'ignore')
        
        # Parse JSON to make it readable in the dashboard if it's the login form
        display_payload = payload_str
        try:
            import json
            data = json.loads(payload_str)
            if 'username' in data and 'password' in data:
                display_payload = f"Username: {data['username']} | Password: {data['password']}"
        except:
            pass

        # Determine attack type hint
        if self.path == '/login':
            attack_type = 'brute_force'
        else:
            attack_type = 'http_post_exploit'
            
        is_error = self.process_telemetry(attack_type, display_payload)
        
        # Always return authentication failed
        self.send_response(401)
        self.send_header('Content-type', 'application/json')
        self.end_headers()
        self.wfile.write(b'{"status":"error", "message": "Authentication failed. Invalid credentials or unauthorized IP."}')

    def do_HEAD(self):
        self.process_telemetry('http_head_scan', "")
        self.send_response(200)
        self.end_headers()

    def do_OPTIONS(self):
        self.process_telemetry('http_options_scan', "")
        self.send_response(200)
        self.send_header('Allow', 'GET, POST, OPTIONS, HEAD')
        self.end_headers()

    def do_PUT(self):
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length).decode('utf-8', 'ignore') if content_length > 0 else ""
        self.process_telemetry('http_put_exploit', body)
        self.send_response(403)
        self.end_headers()

    def do_DELETE(self):
        self.process_telemetry('http_delete_exploit', "")
        self.send_response(403)
        self.end_headers()

class HoneypotServer:
    def __init__(self, port=8080):
        self.port = port
        self.server = HTTPServer(('0.0.0.0', port), HTTPHoneypot)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.daemon = True

    def start(self):
        print(f"[+] Starting ML-Aware HTTP honeypot on port {self.port}")
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

if __name__ == '__main__':
    honeypot = HoneypotServer(port=8080)
    try:
        honeypot.start()
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Shutting down honeypot...")
        honeypot.stop()

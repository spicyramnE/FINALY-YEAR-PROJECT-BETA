from flask import Flask, request, jsonify, session, make_response
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO, emit
from flask_cors import CORS
from datetime import datetime, timedelta

import os
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
import logging
import socket
import threading
from sklearn.ensemble import RandomForestClassifier
import joblib
import numpy as np
import pandas as pd
import random
import time
import requests
import re

# Load environment variables
# Load environment variables
load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Force SQLite locally if SQL Server driver is missing (common on macOS)
default_sqlite = f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'honeypot.db')}"
db_url = os.getenv('DATABASE_URL', default_sqlite)
if 'mssql' in db_url.lower():
    try:
        import pyodbc  # noqa: F401
    except Exception:
        db_url = default_sqlite
        os.environ['DATABASE_URL'] = db_url
else:
    os.environ.setdefault('DATABASE_URL', db_url)

# Ensure SQLite directory exists
if db_url.startswith('sqlite:///'):
    db_path = db_url.replace('sqlite:///', '')
    db_dir = os.path.dirname(db_path)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Initialize the app
app = Flask(__name__)

app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'dev-key-123')
app.config['SQLALCHEMY_DATABASE_URI'] = db_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False



# Initialize extensions
db = SQLAlchemy(app)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# Models
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(500), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)

class AttackLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), nullable=False)
    port = db.Column(db.Integer, nullable=False)
    attack_type = db.Column(db.String(100), nullable=False)
    timestamp = db.Column(db.DateTime, default=lambda: datetime.utcnow() + timedelta(hours=5, minutes=30))
    payload = db.Column(db.Text, nullable=True)
    user_agent = db.Column(db.String(500), nullable=True)
    severity = db.Column(db.String(20), default='low')
    is_blocked = db.Column(db.Boolean, default=False)
    processed = db.Column(db.Boolean, default=False)
    # New ML metadata columns
    host_score = db.Column(db.Float, default=0.0)
    network_score = db.Column(db.Float, default=0.0)
    final_score = db.Column(db.Float, default=0.0)
    model_label = db.Column(db.String(100), nullable=True)
    feedback_label = db.Column(db.String(100), nullable=True)

class DecoyService(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    port = db.Column(db.Integer, nullable=False, unique=True)
    service_type = db.Column(db.String(50), nullable=False)
    is_active = db.Column(db.Boolean, default=True)
    last_rotated = db.Column(db.DateTime, default=lambda: datetime.utcnow() + timedelta(hours=5, minutes=30))

class BlockedIP(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50), unique=True, nullable=False)
    reason = db.Column(db.String(200))
    blocked_at = db.Column(db.DateTime, default=lambda: datetime.utcnow() + timedelta(hours=5, minutes=30))
    blocked_by = db.Column(db.String(50))

# AI Model Integration
class HostPredictor:
    def __init__(self):
        self.model_if = None
        self.model_rf = None
        self.scaler = None
        self.features = ["event_count", "unique_events", "avg_args", "max_args", "error_count"]
        self.load_models()
        
    def load_models(self):
        try:
            # We copy standard BETH models here
            self.model_if = joblib.load('ml/models/model_if.pkl')
            self.model_rf = joblib.load('ml/models/model_rf.pkl')
            self.scaler = joblib.load('ml/models/scaler.pkl')
            logger.info("Successfully loaded BETH models.")
        except Exception as e:
            logger.error(f"Failed to load BETH models (will default to 0.5): {e}")
            
    def predict(self, feature_dict):
        if not self.model_if or not self.model_rf or not self.scaler:
            return 0.5
        try:
            X = pd.DataFrame([[feature_dict.get(f, 0) for f in self.features]], columns=self.features)
            X_scaled = self.scaler.transform(X)
            
            if_score_raw = self.model_if.decision_function(X_scaled)[0]
            if_score = 1 / (1 + np.exp(-if_score_raw))
            rf_prob = self.model_rf.predict_proba(X_scaled)[0, 1]
            
            # BETH Ensemble weight
            return (0.6 * rf_prob) + (0.4 * if_score)
        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return 0.5

class NetworkPredictor:
    """CICIDS-trained network-layer predictor (XGBoost / Random Forest).
    Loads the real model produced by CICIDS_HoneyShield.ipynb.
    """
    def __init__(self):
        self.model = None
        self.scaler = None
        self.le = None
        self.features = None
        self.benign_idx = 0
        self.load_models()

    def load_models(self):
        models_dir = os.path.join(BASE_DIR, 'ml', 'models', 'cicids')
        try:
            self.model = joblib.load(os.path.join(models_dir, 'cicids_model.joblib'))
            self.scaler = joblib.load(os.path.join(models_dir, 'cicids_scaler.joblib'))
            self.le = joblib.load(os.path.join(models_dir, 'cicids_label_encoder.joblib'))
            self.features = joblib.load(os.path.join(models_dir, 'cicids_features.joblib'))
            self.benign_idx = int(np.where(self.le.classes_ == 'BENIGN')[0][0])
            logger.info(f"Successfully loaded CICIDS model ({len(self.features)} features, "
                        f"{len(self.le.classes_)} classes).")
        except Exception as e:
            logger.error(f"Failed to load CICIDS models (will fall back to heuristic): {e}")

    def predict(self, feature_dict, reported_type="Benign"):
        """Return (network_score, attack_type) using the real CICIDS model.
        Falls back to a simple heuristic if the model isn't loaded."""
        # --- Real model path ---
        if self.model and self.scaler and self.le and self.features:
            try:
                vec = pd.DataFrame(
                    [[feature_dict.get(f, 0.0) for f in self.features]],
                    columns=self.features)
                vec_s = self.scaler.transform(vec)
                probs = self.model.predict_proba(vec_s)[0]
                top_idx = int(np.argmax(probs))
                network_score = float(1.0 - probs[self.benign_idx])
                attack_type = str(self.le.classes_[top_idx])
                return round(network_score, 4), attack_type
            except Exception as e:
                logger.error(f"CICIDS prediction error, falling back: {e}")

        # --- Heuristic fallback (original placeholder logic) ---
        if reported_type == 'web_exploit':
            return 0.6, "Web Attack"
        elif reported_type == 'http_post_exploit':
            return 0.85, "Command Abuse"
        elif reported_type == 'brute_force':
            return 0.8, "SSH Brute Force"
        return 0.1, "BENIGN"

# Initialize Predictors
host_predictor = HostPredictor()
network_predictor = NetworkPredictor()

# Standalone /api/network_score endpoint for direct CICIDS inference
@app.route('/api/network_score', methods=['POST'])
def network_score_api():
    """Direct CICIDS model inference endpoint.
    POST JSON: {"flow_features": {feature_name: value, ...}}
    Returns: {network_score, attack_type, confidence}
    """
    data = request.get_json(silent=True) or {}
    flow_features = data.get('flow_features', {})
    if not flow_features:
        return jsonify({'error': 'flow_features dict required'}), 400
    try:
        if not (network_predictor.model and network_predictor.scaler):
            return jsonify({'error': 'CICIDS model not loaded'}), 503
        vec = pd.DataFrame(
            [[flow_features.get(f, 0.0) for f in network_predictor.features]],
            columns=network_predictor.features)
        vec_s = network_predictor.scaler.transform(vec)
        probs = network_predictor.model.predict_proba(vec_s)[0]
        top_idx = int(np.argmax(probs))
        return jsonify({
            'network_score': round(float(1.0 - probs[network_predictor.benign_idx]), 4),
            'attack_type': str(network_predictor.le.classes_[top_idx]),
            'confidence': round(float(probs[top_idx]), 4),
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def detect_payload_anomaly(payload):
    """Rule-based check for common web attacks in the raw payload using regex."""
    if not payload: return 0.0, "Benign"
    payload = payload.lower()
    
    # Robust attack signatures using regex for better flexibility (handling spaces, quotes, etc.)
    signatures = [
        (r"(union\s+select|select\s+.*\s+from|admin'|' or '|'or'|' or 1=1|'or 1=1|--|#|/\*)", 0.95, "SQL Injection"),
        (r"(<script|alert\(|onerror|onload|javascript:|eval\(|atob\(|document\.cookie)", 0.90, "XSS Attack"),
        (r"(/etc/passwd|/\.env|/\.git|phpmyadmin|wp-admin|\.\./|/proc/|backup)", 0.85, "Path Traversal")
    ]
    
    for pattern, score, label in signatures:
        if re.search(pattern, payload):
            return score, label
            
    if len(payload) > 5000: return 0.7, "Large Payload Anomaly"
    return 0.0, "Benign"

def fusion_layer(host_score, network_score, payload_score=0.0, ddos_score=0.0, hint="Benign"):
    """
    Consolidates scores from Host (BETH), Network (CICIDS), Payload (Rules), and DDoS.
    Weights are tuned to ensure high-confidence detections from any layer trigger an alert.
    """
    # Take the highest of the four scores for sensitivity
    base_score = max(host_score, network_score, payload_score, ddos_score)
    
    # If explicitly flagged as benign visit, only override if no major threat is detected
    if hint == 'benign_visit' and base_score < 0.7:
        final_score = 0.0
    else:
        final_score = base_score
    
    # Determine severity
    if final_score > 0.75:
        sev_lvl = "high"
    elif final_score > 0.40:
        sev_lvl = "medium"
    else:
        sev_lvl = "low"
        
    # Logging for transparency in the console
    logger.info(f"Fusion Analysis: Host={host_score:.2f}, Net={network_score:.2f}, "
                f"Payload={payload_score:.2f} -> Final={final_score:.2f} ({sev_lvl})")
        
    return round(float(final_score), 4), sev_lvl

# ... (HoneypotServer and other classes) ...

# Mapping for technical CICIDS labels to human-readable names
CICIDS_LABEL_MAP = {
    'BENIGN': 'Benign Traffic',
    'DDoS': 'DDoS Attack',
    'DoS Hulk': 'DoS Hulk (Flood)',
    'DoS GoldenEye': 'DoS GoldenEye',
    'DoS slowloris': 'DoS Slowloris',
    'DoS Slowhttptest': 'DoS Slow HTTP',
    'PortScan': 'Port Scanning',
    'FTP-Patator': 'FTP Brute Force',
    'SSH-Patator': 'SSH Brute Force',
    'Bot': 'Botnet Activity',
    'Web Attack': 'Web Vulnerability',
    'Infiltration': 'System Infiltration',
    'Heartbleed': 'Heartbleed Vulnerability'
}

# Honeypot servers
honeypots = []

class HoneypotServer:
    def __init__(self, port, service_type='http'):
        self.port = port
        self.service_type = service_type
        self.running = False
        self.thread = None
        
    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True
        self.thread.start()
        
    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join()
            
    def _run(self):
        if self.service_type == 'http':
            self._run_http()
        elif self.service_type == 'ssh':
            self._run_ssh()
            
    def _run_http(self):
        server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind(('0.0.0.0', self.port))
        server_socket.listen(5)
        
        logger.info(f"HTTP honeypot running on port {self.port}")
        
        while self.running:
            try:
                client_socket, addr = server_socket.accept()
                client_thread = threading.Thread(target=self._handle_http_connection, args=(client_socket, addr))
                client_thread.daemon = True
                client_thread.start()
            except Exception as e:
                logger.error(f"Error in HTTP honeypot: {e}")
                
    def _handle_http_connection(self, client_socket, addr):
        try:
            request = client_socket.recv(1024).decode('utf-8')
            if not request:
                return
                
            # Log the request
            self._log_attack(addr[0], self.port, 'http_request', request)
            
            # Send a fake response
            response = "HTTP/1.1 200 OK\r\n"
            response += "Content-Type: text/html\r\n\r\n"
            response += "<html><body><h1>Welcome to Admin Panel</h1></body></html>"
            
            client_socket.send(response.encode('utf-8'))
        except Exception as e:
            logger.error(f"Error handling HTTP connection: {e}")
        finally:
            client_socket.close()
            
    def _run_ssh(self):
        # SSH honeypot implementation would go here
        pass
        
    def _log_attack(self, ip, port, attack_type, payload=None):
        # Ensure DB/session are tied to an app context inside worker threads
        with app.app_context():
            try:
                # For demo purposes, we assign a default severity and extract payload
                severity = 'medium' if 'exploit' in attack_type or 'request' in attack_type else 'low'
                
                # Log to database
                attack = AttackLog(
                    ip_address=ip,
                    port=port,
                    attack_type=attack_type,
                    payload=str(payload)[:1000] if payload else None,  # Limit payload size
                    severity=severity
                )
                db.session.add(attack)
                db.session.commit()
                
                # Emit socket event
                socketio.emit('new_attack', {
                    'id': attack.id,
                    'ip': ip,
                    'port': port,
                    'type': attack_type,
                    'severity': severity,
                    'timestamp': attack.timestamp.isoformat()
                })
                
                # Block high severity attacks
                if severity == 'high' and not BlockedIP.query.filter_by(ip_address=ip).first():
                    blocked = BlockedIP(
                        ip_address=ip,
                        reason=f"High severity attack detected: {attack_type}",
                        blocked_by='auto'
                    )
                    db.session.add(blocked)
                    db.session.commit()
                    
                    # Block the IP (Windows specific)
                    try:
                        os.system(f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}')
                    except Exception as e:
                        logger.error(f"Failed to block IP {ip}: {e}")
                        
            except Exception as e:
                db.session.rollback()
                logger.error(f"Error logging attack: {e}")



# API Endpoints
@app.route('/api/dashboard')
def dashboard_data():
    # Get stats
    stats = {
        'total_attacks': AttackLog.query.count(),
        'active_honeypots': DecoyService.query.filter_by(is_active=True).count(),
        'high_severity': AttackLog.query.filter_by(severity='high').count(),
        'blocked_ips': BlockedIP.query.count()
    }
    
    # Get recent attacks
    recent_attacks = AttackLog.query.order_by(AttackLog.timestamp.desc()).limit(10).all()
    
    # Get attack distribution with consolidation logic
    raw_dist = db.session.query(
        AttackLog.attack_type,
        db.func.count(AttackLog.id).label('count')
    ).group_by(AttackLog.attack_type).all()
    
    # Consolidate labels for a cleaner pie chart
    consolidated = {}
    for label, count in raw_dist:
        # Normalize labels
        norm_label = label.strip()
        if norm_label.upper() == 'BENIGN':
            norm_label = 'Benign Traffic'
        elif 'DoS' in norm_label or 'DDoS' in norm_label:
            norm_label = 'DoS/DDoS Attacks'
        elif 'Brute Force' in norm_label or 'SSH-Patator' in norm_label or 'FTP-Patator' in norm_label:
            norm_label = 'Brute Force'
        elif 'SQL' in norm_label or 'XSS' in norm_label or 'Web' in norm_label:
            norm_label = 'Web Attacks'
        elif 'Anomaly' in norm_label or 'Threat Detected' in norm_label:
            norm_label = 'System Anomalies'
            
        consolidated[norm_label] = consolidated.get(norm_label, 0) + count
        
    # Convert to list and group very small categories into 'Other'
    dist_list = []
    total_attacks = sum(consolidated.values())
    other_count = 0
    
    for label, count in consolidated.items():
        # If a category is less than 2% of total, group into 'Other'
        if total_attacks > 50 and count / total_attacks < 0.02:
            other_count += count
        else:
            dist_list.append({'type': label, 'count': count})
            
    if other_count > 0:
        dist_list.append({'type': 'Other Threats', 'count': other_count})
    
    # Attack trends (last 7 days)
    start_date = datetime.utcnow().date() - timedelta(days=6)
    from sqlalchemy import func

    trend_rows = db.session.query(
        func.date(AttackLog.timestamp).label('date'),
        func.count(AttackLog.id)
    ).filter(AttackLog.timestamp >= datetime.combine(start_date, datetime.min.time())).group_by(
        func.date(AttackLog.timestamp)
    ).all()

    counts_by_date = {str(row[0]): row[1] for row in trend_rows}
    attack_trends = []
    for i in range(7):
        d = start_date + timedelta(days=i)
        key = d.isoformat()
        attack_trends.append({'date': key, 'count': counts_by_date.get(key, 0)})
    
    return jsonify({
        'stats': stats,
        'recent_attacks': [{
            'id': a.id,
            'ip': a.ip_address,
            'port': a.port,
            'type': a.attack_type,
            'severity': a.severity,
            'timestamp': a.timestamp.isoformat(),
            'blocked': a.is_blocked
        } for a in recent_attacks],
        'attack_distribution': sorted(dist_list, key=lambda x: x['count'], reverse=True),
        'attack_trends': attack_trends
    })

@app.route('/api/block', methods=['POST'])
def block_ip():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401

    data = request.get_json(silent=True) or {}
    ip = data.get('ip')
    if not ip:
        return jsonify({'error': 'IP is required'}), 400

    try:
        blocked = BlockedIP.query.filter_by(ip_address=ip).first()
        if not blocked:
            blocked = BlockedIP(ip_address=ip, reason='Manual block', blocked_by='user')
            db.session.add(blocked)

        # Mark existing attack logs as blocked
        AttackLog.query.filter_by(ip_address=ip).update({'is_blocked': True})
        db.session.commit()

        # Block the IP (best-effort on Windows)
        try:
            os.system(f'netsh advfirewall firewall add rule name="Block {ip}" dir=in action=block remoteip={ip}')
        except Exception as e:
            logger.error(f"Failed to apply firewall rule for {ip}: {e}")

        return jsonify({'success': True})
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to block IP {ip}: {e}")
        return jsonify({'error': 'Failed to block IP'}), 500

# In-memory store for rate-based DDoS detection
RECENT_REQUESTS = {} # {ip: [timestamp1, timestamp2, ...]}

def check_ddos_rate(ip):
    """Detect high-frequency requests from a single source."""
    now = time.time()
    if ip not in RECENT_REQUESTS:
        RECENT_REQUESTS[ip] = []
    
    # Keep only last 10 seconds of history
    RECENT_REQUESTS[ip] = [t for t in RECENT_REQUESTS[ip] if now - t < 10]
    RECENT_REQUESTS[ip].append(now)
    
    count = len(RECENT_REQUESTS[ip])
    if count > 30: # > 3 req/s over 10s
        return 0.9, "DDoS Activity"
    elif count > 10:
        return 0.5, "High Traffic/DoS"
    return 0.0, None

@app.route('/api/attack', methods=['POST'])
def log_attack_api():
    data = request.get_json(silent=True) or {}
    ip = data.get('ip') or request.remote_addr
    port = int(data.get('port') or 0)
    
    # Extract telemetry sent by honeypot
    features = data.get('features', {'host': {}, 'network': {}})
    payload = data.get('raw_payload', '')
    attack_hint = data.get('type', 'Benign')
    user_agent = data.get('user_agent', 'Unknown')
    logger.info(f"Incoming Request: IP={ip}, Agent='{user_agent}', Hint='{attack_hint}'")
    
    # 1. Rate-based DDoS Detection
    ddos_score, ddos_label = check_ddos_rate(ip)
    
    # 2. ML Pipeline Inferencing
    host_score = host_predictor.predict(features.get('host', {}))
    network_score, raw_attack_type = network_predictor.predict(features.get('network', {}), attack_hint)
    
    # Map technical model label to readable label
    attack_type = CICIDS_LABEL_MAP.get(raw_attack_type, raw_attack_type)
    
    # 3. Payload Rule Engine
    payload_score, payload_label = detect_payload_anomaly(payload)
    
    # Rules & Fusion Engine
    final_score, severity = fusion_layer(host_score, network_score, payload_score, ddos_score, attack_hint)

    # Label Refinement: Prioritize specific detections
    # We always use the model label if it's not Benign
    if attack_type.upper() != 'BENIGN TRAFFIC' and attack_type.upper() != 'BENIGN':
        # Keep the model label
        pass
    else:
        # Fallback to Payload Rules or Hints
        if payload_score > 0.5:
            attack_type = payload_label
        elif ddos_score > 0.8:
            attack_type = ddos_label
        else:
            hint_map = {
                'http_post_exploit': 'Unauthorized Command',
                'brute_force': 'Brute Force Attempt',
                'ddos_flood': 'DDoS Attack',
                'web_exploit': 'Web Attack',
                'http_get_scan': 'Network Discovery',
                'http_head_scan': 'Header Enumeration',
                'http_options_scan': 'Service Discovery',
                'benign_visit': 'Benign Traffic'
            }
            attack_type = hint_map.get(attack_hint, "Benign Traffic" if final_score < 0.2 else "Threat Detected")

    # 4. Scanner Identification (User-Agent based) - Override for demo clarity
    if 'Nmap' in user_agent:
        attack_type = "Network Discovery (Nmap)"
        severity = 'high'
        final_score = max(final_score, 0.85)
    elif 'Nikto' in user_agent:
        attack_type = "Web Vulnerability Scan (Nikto)"
        severity = 'high'
        final_score = max(final_score, 0.90)
    elif 'sqlmap' in user_agent.lower():
        attack_type = "Automated SQL Injection (sqlmap)"
        severity = 'high'
        final_score = max(final_score, 0.98)

    try:
        attack = AttackLog(
            ip_address=ip,
            port=port,
            attack_type=attack_type,
            payload=str(payload)[:1000] if payload else None,
            user_agent=user_agent[:500],
            severity=severity,
            host_score=round(float(host_score), 4),
            network_score=round(float(network_score), 4),
            final_score=round(float(final_score), 4),
            model_label=raw_attack_type
        )
        db.session.add(attack)

        # Auto-block if flagged
        if severity == 'high' or data.get('block'):
            attack.is_blocked = True
            if not BlockedIP.query.filter_by(ip_address=ip).first():
                db.session.add(BlockedIP(
                    ip_address=ip,
                    reason=f'Auto-blocked ({attack_type})',
                    blocked_by='auto'
                ))

        db.session.commit()

        socketio.emit('new_attack', {
            'id': attack.id,
            'ip': ip,
            'port': port,
            'type': attack_type,
            'severity': severity,
            'timestamp': attack.timestamp.isoformat(),
            'blocked': attack.is_blocked,
            'host_score': attack.host_score,
            'network_score': attack.network_score,
            'final_score': attack.final_score,
            'model_label': attack.model_label,
            'features': features,
            'payload': str(payload)[:1000] if payload else None
        })

        return jsonify({'success': True, 'attack_id': attack.id, 'severity': severity, 'final_score': final_score})
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error logging attack via API: {e}")
        return jsonify({'error': 'Failed to log attack'}), 500

@app.route('/api/attacks')
def list_attacks():
    """Return paginated, filterable attack logs for the Threat Logs page."""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 50, type=int)
    per_page = min(per_page, 200)  # cap

    severity = request.args.get('severity', '').strip().lower()
    attack_type = request.args.get('type', '').strip()
    search_ip = request.args.get('ip', '').strip()
    sort_dir = request.args.get('sort', 'desc').strip().lower()

    query = AttackLog.query

    if severity and severity != 'all':
        query = query.filter(AttackLog.severity == severity)
    if attack_type and attack_type != 'all':
        query = query.filter(AttackLog.attack_type == attack_type)
    if search_ip:
        query = query.filter(AttackLog.ip_address.contains(search_ip))

    order = AttackLog.timestamp.desc() if sort_dir == 'desc' else AttackLog.timestamp.asc()
    pagination = query.order_by(order).paginate(page=page, per_page=per_page, error_out=False)

    # Distinct attack types for filter dropdown
    types = [row[0] for row in db.session.query(AttackLog.attack_type).distinct().all()]

    return jsonify({
        'attacks': [{
            'id': a.id,
            'ip': a.ip_address,
            'port': a.port,
            'type': a.attack_type,
            'severity': a.severity,
            'timestamp': a.timestamp.isoformat(),
            'blocked': a.is_blocked,
            'payload': a.payload or '',
            'user_agent': a.user_agent or 'Unknown',
            'host_score': a.host_score,
            'network_score': a.network_score,
            'final_score': a.final_score,
            'model_label': a.model_label,
            'feedback_label': a.feedback_label
        } for a in pagination.items],
        'total': pagination.total,
        'page': pagination.page,
        'pages': pagination.pages,
        'per_page': per_page,
        'attack_types': sorted(types)
    })

@app.route('/api/attacks/<int:attack_id>/feedback', methods=['POST'])
def submit_feedback(attack_id):
    """Save human-in-the-loop correction for an attack log."""
    attack = AttackLog.query.get_or_404(attack_id)
    data = request.get_json(silent=True) or {}
    
    correct_label = data.get('correct_label')
    if not correct_label:
        return jsonify({'error': 'Correct label required'}), 400
        
    try:
        attack.feedback_label = correct_label
        db.session.commit()
        
        # Log the correction for retraining visibility
        logger.info(f"Feedback Received for Log #{attack_id}: Model said '{attack.model_label}', Human corrected to '{correct_label}'")
        
        return jsonify({'success': True, 'id': attack_id, 'feedback': correct_label})
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to save feedback for log {attack_id}: {e}")
        return jsonify({'error': 'Failed to save feedback'}), 500

def _serialize_service(service):
    """Build a UI-friendly honeypot service payload."""
    # Consider a service "running" if marked active in DB
    running = service.is_active
    icon_map = {
        'http': 'globe2',
        'ssh': 'terminal',
        'ftp': 'folder-symlink',
        'mysql': 'database'
    }
    last = AttackLog.query.filter_by(port=service.port).order_by(AttackLog.timestamp.desc()).first()
    return {
        'id': service.id,
        'name': service.name,
        'port': service.port,
        'service_type': service.service_type,
        'icon': icon_map.get(service.service_type, 'shield-lock'),
        'status': 'running' if running else 'stopped',
        'is_active': service.is_active,
        'last_activity': last.timestamp.isoformat() if last else None
    }

def _start_service(service):
    """Start a single honeypot service if not already running."""
    if any(h.port == service.port and h.running for h in honeypots):
        return
    hp = HoneypotServer(port=service.port, service_type=service.service_type)
    hp.start()
    honeypots.append(hp)

def _stop_service(service):
    """Stop a single honeypot service if running."""
    for h in list(honeypots):
        if h.port == service.port:
            h.stop()
            honeypots.remove(h)
            break

@app.route('/api/honeypots')
def list_honeypots():
    """Return honeypot services with status for the dashboard."""
    services = DecoyService.query.order_by(DecoyService.port).all()
    payload = [_serialize_service(s) for s in services]
    return jsonify({
        'services': payload,
        'active': sum(1 for s in payload if s['status'] == 'running')
    })

@app.route('/api/honeypots/<int:service_id>/<action>', methods=['POST'])
def toggle_honeypot(service_id, action):
    """Start/stop honeypot services from the UI."""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    service = DecoyService.query.get_or_404(service_id)
    try:
        if action == 'start':
            service.is_active = True
            _start_service(service)
        elif action == 'stop':
            service.is_active = False
            _stop_service(service)
        else:
            return jsonify({'error': 'Invalid action'}), 400
        db.session.commit()
        return jsonify({'success': True})
    except Exception as e:
        db.session.rollback()
        logger.error(f"Failed to {action} service {service_id}: {e}")
        return jsonify({'error': f'Failed to {action} service'}), 500

@app.route('/api/honeypots/<int:service_id>/logs')
def honeypot_logs(service_id):
    """Return recent logs for a honeypot service."""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    service = DecoyService.query.get_or_404(service_id)
    logs = AttackLog.query.filter_by(port=service.port).order_by(AttackLog.timestamp.desc()).limit(50).all()
    return jsonify({
        'logs': [{
            'id': a.id,
            'ip': a.ip_address,
            'type': a.attack_type,
            'severity': a.severity,
            'timestamp': a.timestamp.isoformat()
        } for a in logs]
    })

# Socket.IO events
@socketio.on('connect')
def handle_connect():
    logger.info('Client connected')

@socketio.on('disconnect')
def handle_disconnect():
    logger.info('Client disconnected')

# Initialize the database and start honeypots
def init_db():
    with app.app_context():
        db.create_all()
        
        # Create admin user if not exists
        if not User.query.filter_by(username='admin').first():
            admin = User(
                username='admin',
                password_hash=generate_password_hash('admin123'),
                is_admin=True
            )
            db.session.add(admin)
            db.session.commit()
            
        # Create default decoy services if not exist
        if not DecoyService.query.first():
            services = [
                DecoyService(name='HTTP Server', port=8080, service_type='http'),
                DecoyService(name='SSH Server', port=2222, service_type='ssh'),
                DecoyService(name='FTP Server', port=2121, service_type='ftp'),
                DecoyService(name='MySQL Server', port=3306, service_type='mysql')
            ]
            db.session.bulk_save_objects(services)
            db.session.commit()

def start_honeypots():
    # Ensure DB access happens inside app context
    with app.app_context():
        # Stop any running honeypots
        for honeypot in honeypots:
            honeypot.stop()
        honeypots.clear()
        
        # Start new honeypots
        services = DecoyService.query.filter_by(is_active=True).all()
        for service in services:
            honeypot = HoneypotServer(port=service.port, service_type=service.service_type)
            honeypot.start()
            honeypots.append(honeypot)

# Import CLI commands
from cli.commands import init_app

# Initialize CLI
init_app(app)

@app.route('/api/export/logs', methods=['GET'])
def export_logs():
    import csv
    from io import StringIO
    from flask import Response
    
    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'IP Address', 'Port', 'Attack Type', 'Severity', 'Blocked', 'Timestamp', 'Payload'])
    
    attacks = AttackLog.query.order_by(AttackLog.timestamp.desc()).all()
    for a in attacks:
        cw.writerow([
            a.id,
            a.ip_address,
            a.port,
            a.attack_type,
            a.severity,
            a.is_blocked,
            a.timestamp.isoformat(),
            a.payload or ''
        ])
        
    output = si.getvalue()
    return Response(
        output,
        mimetype='text/csv',
        headers={"Content-Disposition": "attachment;filename=honeyshield_attack_logs.csv"}
    )

if __name__ == '__main__':
    # Initialize database
    init_db()
    
    # Start the honeypots in a separate thread
    # start_honeypots()  # Disabled to use the external ML-aware honeypot_http.py
    
    # Start the Flask app
    # Disable reloader to prevent duplicate honeypot startup threads
    socketio.run(app, host='0.0.0.0', port=8000, debug=True, use_reloader=False)
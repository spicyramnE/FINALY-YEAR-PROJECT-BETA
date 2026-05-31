# 🛡️ AI-Powered Cyber Deception System (HoneyShield-IDS)

A comprehensive AI-driven cyber deception platform that deploys intelligent honeypots to detect, analyze, and mitigate cyber threats in real-time. The system combines multiple decoy services with machine learning to identify and respond to malicious activities.

## 🌟 Key Features

- **Multi-Service Honeypots**: Deceptive services including HTTP, SSH, FTP, and MySQL
- **Real-time Threat Detection**: AI-powered analysis of attack patterns
- **Automated Response**: Immediate action against high-risk threats
- **Interactive Dashboard**: Real-time monitoring and visualization
- **Behavioral Analysis**: Machine learning models to identify novel attack vectors
- **Threat Intelligence**: Integration with threat feeds for enhanced detection

## 🏗️ System Architecture

```mermaid
graph TD
    A[Attacker] -->|Probes| B[Honeypot Services]
    B -->|Logs| C[Data Collection]
    C --> D[AI Analysis Engine]
    D -->|Alerts| E[Dashboard]
    D -->|Block IP| F[Firewall]
    E -->|Manual Actions| F
    G[Threat Intelligence] --> D
    H[Database] <--> C
    H <--> D
    H <--> E
```

## 🧩 Components

### 1. Honeypot Services
- **HTTP/HTTPS Honeypot**: Mimics web services
- **SSH Honeypot**: Catches brute-force attempts
- **FTP Honeypot**: Traps credential stuffing
- **MySQL Honeypot**: Detects SQL injection attempts

### 2. AI Engine
- **Feature Extraction**: Network patterns, payload analysis, behavior metrics
- **Machine Learning Models**:
  - Random Forest Classifier
  - Anomaly Detection
  - Behavioral Analysis
- **Threat Scoring**: Risk assessment of detected activities

### 3. Dashboard
- Real-time attack visualization
- Threat level indicators
- Incident response controls
- System health monitoring

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- SQL Server 2017+ (or SQLite for development)
- ODBC Driver 17/18 for SQL Server
- Windows/Linux/Unix OS
- 8GB+ RAM recommended

### Installation

1. **Clone and Setup**
   ```bash
   git clone <repository-url>
   cd cyber-deception-system
   python -m venv venv
   source venv/bin/activate  # Linux/Mac
   pip install -r requirements.txt
   ```

2. **Initialize the System**
   ```bash
   python init_db.py
   ```

3. **Start Services**
   ```bash
   # Start main application
   python app.py
   
   # Start High-Interaction UI Honeypot
   python honeypot_http.py
   ```

4. **Access Dashboard**
   - Run the React SPA: `cd frontend && npm run dev`
   - URL: `http://localhost:5173`

## 🔍 How It Works

### Attack Detection Flow

```mermaid
sequenceDiagram
    participant A as Attacker
    participant H as Honeypot
    participant D as Detector
    participant F as Firewall
    participant DB as Database
    participant UI as Dashboard
    
    A->>H: Sends malicious request
    H->>D: Logs activity
    D->>DB: Stores raw data
    D->>D: AI Analysis
    alt High Risk
        D->>F: Block IP
        D->>UI: High priority alert
    else Medium/Low Risk
        D->>UI: Log event
    end
    UI->>DB: Query attack history
    DB-->>UI: Return results
    UI->>UI: Update visualizations
```

## 🛡️ Security Features

- **Multi-layered Deception**: Multiple honeypot types to detect various attack vectors
- **Behavioral Analysis**: Identifies anomalies in user behavior
- **Automated Response**: Immediate action against confirmed threats

## 📊 AI/ML Implementation

### Features Used
- Network-level features (source IP, port, protocol)
- Payload analysis
- Request frequency
- Session duration
- Failed authentication attempts
- Command patterns

## 👤 Project Authors
- **Tejas Pendse**
- **Siddharth Chintawar**
- **Shouryaa Jain**
- **Anushka Thakur**

## 🙏 Acknowledgments
- Inspired by modern AI-driven cyber deception research and open-source honeypot architectures.

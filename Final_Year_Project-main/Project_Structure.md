# Project Structure & ML Architecture: HoneyShield-IDS

---

## 👤 Project Authors
- **Tejas Pendse**
- **Siddharth Chintawar**
- **Shouryaa Jain**
- **Anushka Thakur**

---

## 📂 Project Structure Overview

- `app.py`: Main Flask Hub (Backend) handling API requests, ML fusion, and dashboard integration.
- `honeypot_http.py`: Standalone ML-aware HTTP honeypot service.
- `frontend/`: React + Vite real-time threat intelligence dashboard.
- `ml/`: Core intelligence layer containing models (`models/`) and simulation scripts.
- `fake_portal/`: Deception layer providing the realistic bait login portal.
- `instance/honeypot.db`: SQLite database for persistent threat logging.

---

## 🧠 ML Model Architecture

HoneyShield-IDS utilizes a **Multi-Layered Cyber Deception & Threat Analysis** approach. The core engine is a dual-layer machine learning pipeline.

### 1. Layer 1: Host-Based (BETH)
- **Objective**: Identify zero-day behavioral anomalies.
- **Model**: Ensemble of Isolation Forest and Random Forest.
- **Features**: Event counts, unique actions, and request complexity.

### 2. Layer 2: Network-Flow (CICIDS)
- **Objective**: Categorize known attack vectors (DDoS, SQLi, Brute Force).
- **Model**: XGBoost (Extreme Gradient Boosting).
- **Features**: Flow duration, packet length variance, and TCP flags.

### 3. Fusion & Decision Layer
The final threat assessment is calculated using a **max-pooling** strategy:
$$Score_{final} = \max(S_h, S_n, S_p, S_{ddos})$$

This ensures that high-confidence detections at any layer trigger an immediate response.

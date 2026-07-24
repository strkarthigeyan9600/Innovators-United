# ARES Live 3-System Jury Demonstration Guide

This guide details the step-by-step procedure to execute a **live 3-system cyber defense demonstration** for hackathon judges and juries.

---

## 🖥️ System Architecture Setup

```
   ┌────────────────────────┐                   ┌────────────────────────┐
   │  SYSTEM 2: CLIENT      │                   │  SYSTEM 3: ATTACKER    │
   │  (Legitimate User)     │                   │  (Attacker System)     │
   │                        │                   │                        │
   │  client_demo.py        │                   │  attack_demo.py        │
   └───────────┬────────────┘                   └───────────┬────────────┘
               │                                            │
               │ HTTP Requests                              │ Multi-Vector Attacks
               ▼                                            ▼
 ┌─────────────────────────────────────────────────────────────────────────────┐
 │                      SYSTEM 1: RASPBERRY PI SERVER                          │
 │                                                                             │
 │  • ARES Gateway: http://<PI_IP>:8000/api/v1/secure-endpoint                │
 │  • Live Jury Dashboard: http://<PI_IP>:8000                                 │
 │  • Autonomous Response Engine (Rate Control, Streaming ML, AI Forecasting)  │
 └─────────────────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Step 1: System 1 Setup (Raspberry Pi Server)

On the **Raspberry Pi** (or Server Machine):

1. Open terminal and navigate to the project directory:
   ```bash
   cd Innovators-United
   ```
2. Start the ARES Server Gateway in Protected Mode:
   ```bash
   python server_scripts/run_server.py
   ```
3. Note down the displayed Raspberry Pi IP address (e.g. `http://192.168.1.50:8000`).
4. Open the **Live Jury Dashboard** in a web browser on the Pi or a presentation display:
   ```
   http://<PI_IP>:8000
   ```

---

## 💻 Step 2: System 2 Setup (Legitimate Client System)

On the **Client Laptop/System**:

1. Set the Raspberry Pi server URL in your terminal:
   - **Linux / macOS**:
     ```bash
     export ARES_SERVER_URL="http://<PI_IP>:8000/api/v1/secure-endpoint"
     ```
   - **Windows (PowerShell)**:
     ```powershell
     $env:ARES_SERVER_URL="http://<PI_IP>:8000/api/v1/secure-endpoint"
     ```
2. Run the clean client traffic generator:
   ```bash
   python client_scripts/client_demo.py
   ```
3. **What the Jury Sees**:
   - Terminal prints green `[HTTP 200 OK]` logs with `Risk Score: 0.0` and `Action: ALLOW`.
   - On the Live Dashboard, traffic appears in the baseline timeline without triggering blocks.

---

## ⚡ Step 3: System 3 Setup (Attacker System)

On the **Attacker Laptop/System**:

1. Set the Raspberry Pi server URL in your terminal:
   - **Linux / macOS**:
     ```bash
     export ARES_SERVER_URL="http://<PI_IP>:8000/api/v1/secure-endpoint"
     ```
   - **Windows (PowerShell)**:
     ```powershell
     $env:ARES_SERVER_URL="http://<PI_IP>:8000/api/v1/secure-endpoint"
     ```
2. Run the interactive Attacker Demonstration Suite:
   ```bash
   python attacker_scripts/attack_demo.py
   ```
3. Select Option `4` to execute a **Full Multi-Vector Attack Campaign**:
   - **Vector 1**: Credential Stuffing & Auth Abuse
   - **Vector 2**: High-Volume Botnet Burst Attack
   - **Vector 3**: Payload Fuzzing & Anomaly Injection

4. **What the Jury Sees on the Attacker Terminal**:
   - Credential stuffing attempts get flagged: `[HTTP 403 FORBIDDEN - BLOCKED BY ARES]`.
   - Botnet burst attacks trigger rate limits: `[HTTP 429 TOO MANY REQUESTS]`.
   - Anomalous payloads trigger concept drift and elevated risk scoring.

5. **What the Jury Sees on the Live Dashboard (`http://<PI_IP>:8000`)**:
   - **Active Campaigns**: Number of correlated attack campaigns increases in real time.
   - **AI Threat Forecast**: Sequence model displays upcoming target endpoint, predicted attack vector, and estimated severity (`high` / `critical`).
   - **Knowledge Graph**: Entity nodes (IP, JA4, Payload Hash) expand visually.
   - **Attack Heatmap**: Geographic and IP threat signals update live.

---

## 📊 Step 4: Comparison Demo (Protected vs Unprotected)

To visually prove the impact to the jury:

1. On the **Raspberry Pi**, stop the server and restart in **Unprotected Mode**:
   - **Linux / macOS**:
     ```bash
     ARES_PROTECTION_ENABLED=0 python server_scripts/run_server.py
     ```
   - **Windows (PowerShell)**:
     ```powershell
     $env:ARES_PROTECTION_ENABLED="0"
     python server_scripts/run_server.py
     ```
2. Re-run `python attacker_scripts/attack_demo.py` from the **Attacker System**.
3. **Key Highlight for Jury**:
   - In Unprotected Mode, **all malicious burst traffic and bad credentials pass straight into the backend** with HTTP 200.
   - In Protected Mode, ARES **instantly intercepts, mitigates, and explains** the threat before business logic is touched.

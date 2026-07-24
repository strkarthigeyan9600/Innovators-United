# ARES Backend Architecture v1.0
## Enterprise-Grade High-Performance API Security Pipeline

![ARES Architecture Banner](https://img.shields.io/badge/Architecture-v1.0--Enterprise-38bdf8?style=for-the-badge)
![Security Layers](https://img.shields.io/badge/Security_Layers-8_Modular_Layers-10b981?style=for-the-badge)
![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge)
![Tests Status](https://img.shields.io/badge/Tests-13%2F13_Passed-success?style=for-the-badge)

---

## 📌 Executive Summary

**ARES (Autonomous Cyber Defense Backend)** is a high-performance, enterprise-grade 8-layer API security pipeline designed to protect modern cloud APIs against network-level floods, authentication abuse, distributed rate surges, client identity spoofing, backend overload, and zero-day web attack anomalies.

By combining low-level Linux kernel packet filtering (**eBPF/XDP**) with modern gateway proxies (**Envoy Proxy / Proxy-WASM**), adaptive concurrency control (**TCP Vegas AIMD**), dynamic **JA4 TLS/HTTP fingerprinting**, and machine learning anomaly detection (**Isolation Forest**), ARES delivers sub-millisecond security enforcement before malicious traffic reaches core application servers.

---

## 🏗️ 8-Layer Request Flow Architecture

```text
                                    Internet Request
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 1 - NETWORK PROTECTION                         │
├──────────────────────────────────────────────────────────────────────────┤
│ XDP + eBPF Kernel Filter                                                 │
│  • Drops malformed packets & blacklisted IPs                             │
│  • SYN Flood & UDP Flood Mitigation at driver/kernel level               │
│ Output: Clean Network Packets                                            │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 2 - API GATEWAY                                │
├──────────────────────────────────────────────────────────────────────────┤
│ Envoy Proxy                                                              │
│  • HTTP Routing, TLS Termination & Request Metadata Extraction           │
│ Output: Parsed HTTP Requests                                             │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 3 - SECURITY FILTER                            │
├──────────────────────────────────────────────────────────────────────────┤
│ Proxy-WASM Module                                                        │
│  • JWT Validation, API Key Verification & WAF Security Rules             │
│ Output: Validated Requests                                               │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 4 - RATE CONTROL                               │
├──────────────────────────────────────────────────────────────────────────┤
│ Redis Rate Limiter                                                       │
│  • Token Bucket & Sliding Window Throttling                              │
│ Output: Allowed / Throttled Requests                                     │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 5 - CLIENT IDENTIFICATION                      │
├──────────────────────────────────────────────────────────────────────────┤
│ JA4 Fingerprinting                                                       │
│  • TLS & HTTP Header Hashing, Bot Detection & Device Classification      │
│ Output: Verified Client Identity                                         │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 6 - LOAD PROTECTION                            │
├──────────────────────────────────────────────────────────────────────────┤
│ Adaptive Concurrency Control                                             │
│  • Dynamic Inflight Throttling (TCP Vegas/AIMD) & Priority Queue         │
│ Output: Stable Backend Traffic                                           │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 7 - AI THREAT DETECTION                        │
├──────────────────────────────────────────────────────────────────────────┤
│ Isolation Forest Engine                                                  │
│  • Feature Extraction, Anomaly Scoring & Risk Score Generation (0-100)   │
│ Output: Threat Mitigation Action (ALLOW / CHALLENGE / BLOCK)             │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
┌──────────────────────────────────────────────────────────────────────────┐
│                     LAYER 8 - OBSERVABILITY                              │
├──────────────────────────────────────────────────────────────────────────┤
│ Dashboard & Monitoring                                                   │
│  • Real-Time Web Telemetry UI, Prometheus Exporter & Audit Logging       │
└──────────────────────────────────────────────────────────────────────────┘
                                           │
                                           ▼
                                    Backend Target API
```

---

## 🛠️ Layer-by-Layer Technical Breakdown

| Layer | Module Name | Primary Responsibilities | Core Files |
| :--- | :--- | :--- | :--- |
| **Layer 1** | **Network Protection** | Operates at the network interface layer using eBPF hooks to drop SYN/UDP flood attacks before socket allocation. Includes cross-platform fallback kernel loader. | [`kernel/ebpf/xdp_filter.c`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/kernel/ebpf/xdp_filter.c)<br>[`kernel/loader/ebpf_loader.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/kernel/loader/ebpf_loader.py) |
| **Layer 2** | **API Gateway** | Manages TLS termination, edge proxy routing, downstream connection pooling, and HTTP protocol parsing via Envoy. | [`gateway/envoy/envoy.yaml`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/gateway/envoy/envoy.yaml) |
| **Layer 3** | **Security Filter** | High-performance WebAssembly evaluator enforcing cryptographic JWT signature verification, API Key authorization, forbidden headers, and WAF regex filters. | [`gateway/proxy_wasm/filter_config.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/gateway/proxy_wasm/filter_config.py)<br>[`api/auth.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/api/auth.py) |
| **Layer 4** | **Rate Control** | Dual-stage Redis-backed rate limiter combining **Token Bucket** (for smooth burst capacity) and **Sliding Window** (to eliminate window boundary abuse). | [`rate_limiter/token_bucket.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/rate_limiter/token_bucket.py)<br>[`rate_limiter/sliding_window.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/rate_limiter/sliding_window.py) |
| **Layer 5** | **Client Identification** | Generates standardized **JA4 fingerprints** hashing SSL ciphers, TLS extensions, and ALPN tokens to detect scrapers, headless browsers, and malicious tools. | [`fingerprint/ja4.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/fingerprint/ja4.py)<br>[`fingerprint/parser.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/fingerprint/parser.py) |
| **Layer 6** | **Load Protection** | Prevents backend server exhaustion using **Adaptive Concurrency Limiting** (TCP Vegas AIMD algorithm based on round-trip latency feedback) and priority request queues. | [`concurrency/adaptive.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/concurrency/adaptive.py)<br>[`concurrency/queue.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/concurrency/queue.py) |
| **Layer 7** | **AI Threat Detection** | Unsupervised **Isolation Forest** machine learning model evaluating multi-dimensional request feature vectors (payload entropy, path length, error history) to detect zero-day exploits. | [`ai/isolation_forest.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/ai/isolation_forest.py)<br>[`ai/risk_score.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/ai/risk_score.py) |
| **Layer 8** | **Observability** | Exports Prometheus metrics, logs structured JSON security audit events, provisions Grafana dashboards, and serves a live interactive visual monitoring UI. | [`monitoring/prometheus.py`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/monitoring/prometheus.py)<br>[`static/index.html`](file:///c:/Users/VIGNESH%20KUMAR/SENTRA%20%E2%80%93%20Autonomous%20Cyber%20Defense/backend/static/index.html) |

---

## 🚀 Quickstart Guide

1. **Navigate to the backend folder**:
   ```bash
   cd backend
   ```

2. **Install Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

3. **Start the Application**:
   ```bash
   python app/main.py
   ```

4. **Access the Live Interactive Dashboard**:
   Open **`http://localhost:8000`** in your browser.

---

## 🧪 Running Verification & Tests

Execute tests by running:

```bash
cd backend
python -m pytest -v
```

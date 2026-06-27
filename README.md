# 🛡️ NetShield v2.0 - Asynchronous Firewall & Dynamic Threat Intelligence Core

NetShield is an enterprise-grade, lightweight, and asynchronous network firewall simulation written in Python. It utilizes low-level socket programming (`asyncio.start_server`) to inspect, filter, and mitigate network-level threats in real-time without introducing blocking overhead to systems.

---

## 🚀 Key Architectural Features

* **Asynchronous Network Core:** Built entirely on top of Python's `asyncio` streams to handle concurrent TCP connections efficiently.
* **Dynamic DoS & Port Scan Mitigation:** Features an active rate-limiting engine that monitors connection history per IP within a moving time window. If a threshold is breached, the IP is automatically blacklisted in memory.
* **Asynchronous Threat Intelligence:** Simulates an independent background worker task that periodically updates global malicious IP pools (e.g., TOR exit nodes, known C2 servers) without disrupting active gateway traffic.
* **SOC-Ready Logging:** Implements highly structured console logs aligned with Security Operations Center (SOC) standards for immediate incident response.

---

## 🛠️ Installation & Deployment

### 1. Requirements
Ensure you have Python 3.8+ installed on your system. No external dependencies are required for the core engine, as it relies heavily on native asynchronous capabilities.

### 2. Running the Firewall
Execute the core firewall script using your terminal:
```bash
python NetShield.py
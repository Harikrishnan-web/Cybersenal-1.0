# 3. Verification, Responsible AI & Limitations Report

## 3.1 Human-in-the-Loop (HITL) Governance
* **Advisory-Only Architecture:** CyberSentinel is strictly a decision-support tool. It does **not** execute automated firewall blocks (`ufw`/`iptables`), account lockouts, or endpoint isolation.
* **Mandatory Sign-Off:** Every exported incident report appends `[HUMAN ANALYST SIGN-OFF REQUIRED]`, ensuring a qualified SOC analyst verifies the alert before any network action affecting students or faculty is taken.

## 3.2 Safe-Use & Data Privacy Controls
* **100% Synthetic & Dummy Data:** All network flows (`network_traffic_dataset.csv`) and system logs (`sample_system.log`) are synthetically generated with `seed=42`. No real university IP addresses, student credentials, or live packet captures were used.
* **Defensive Scope Only:** Zero offensive scanning or exploitation scripts were built or executed.

## 3.3 Documented Scope Adaptations (Per Project Handbook Guidelines)
1. **Synthetic Flow Dataset vs. Raw Multi-GB PCAPs:** Rather than processing raw multi-gigabyte CIC-IDS2017 PCAP captures, we generated a 2,500-row synthetic dataset modeled directly on the 6 canonical flow features from NSL-KDD/CIC-IDS2017 so models train reproducibly in under 2 seconds on standard hardware.
2. **Deterministic Offline Fallback:** Built offline MITRE ATT&CK triage templates directly into `app.py` alongside the Gemini API integration so live demos remain reliable without external API rate limits or network drops.

## 3.4 Known Technical Limitations
* **Encrypted Payload Blindness:** Flow-level metadata cannot inspect encrypted TLS/HTTPS payloads; deep packet inspection (DPI) or endpoint telemetry is still needed for encrypted C2 channels.
* **LLM Hallucination Risk:** Generative models can occasionally misidentify rare MITRE sub-techniques; analysts must cross-check technique IDs against the official MITRE ATT&CK matrix.

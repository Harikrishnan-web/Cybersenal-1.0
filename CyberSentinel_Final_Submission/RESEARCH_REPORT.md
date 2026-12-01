# 1. Research Report: CyberSentinel (AI-Based Cyber Threat Detection)

## 1.1 Problem Definition
A university campus network generates thousands of firewall, authentication, and endpoint logs daily across student dormitories, labs, and administrative servers. A small campus IT security team cannot manually inspect every log entry, resulting in severe alert fatigue and delayed incident containment. **CyberSentinel** solves this by filtering benign network noise with hybrid machine learning and mapping high-risk alerts to MITRE ATT&CK incident summaries for rapid human review.

## 1.2 Common Campus Network Threats & Role of a SOC Analyst
* **Port Scans (Reconnaissance / Discovery — T1046):** Attackers probe sequential TCP/UDP ports to discover exposed campus servers and unpatched services.
* **Brute Force Attacks (Credential Access — T1110):** Automated scripts execute rapid password-guessing attempts against SSH, RDP, and student portal logins.
* **Distributed Denial of Service / SYN Floods (Impact — T1498):** High-volume half-open TCP SYN packets exhaust server connection tables, taking university services offline.
* **Malware Beaconing (Command & Control — T1071):** Compromised lab machines send periodic, fixed-size HTTP/HTTPS callbacks to external Command-and-Control (C2) servers.
* **Role of a SOC Analyst:** Tier-1 and Tier-2 Security Operations Center (SOC) analysts monitor alert queues, separate true positives from benign traffic spikes (such as nightly backups), map adversary behaviors to the MITRE ATT&CK framework, and coordinate human-approved containment.

## 1.3 Literature & Tool Research Synthesis
* **Research Tools Used (2+ Required):**
  1. **Google Gemini:** Used for threat-model structuring, feature engineering design, and Python prototype synthesis.
  2. **Google NotebookLM:** Used to organize source-grounded study notes comparing NSL-KDD / CIC-IDS2017 flow features and MITRE ATT&CK Enterprise tactics.
* **Key Research Findings:**
  * *Hybrid Detection Necessity:* Purely supervised classifiers achieve near-100% precision on known signatures (Port Scans, SYN Floods) but miss novel zero-day anomalies. Pairing Random Forest with an unsupervised Isolation Forest trained solely on normal traffic captures unseen behavioral outliers (Sommer & Paxson, *Outside the Closed World*, IEEE S&P).
  * *Feature Selection:* Six core network flow attributes (`duration`, `src_bytes`, `dst_bytes`, `failed_logins`, `conn_count`, `syn_error_rate`) derived from NSL-KDD and CIC-IDS2017 effectively separate normal bursts from malicious flows.

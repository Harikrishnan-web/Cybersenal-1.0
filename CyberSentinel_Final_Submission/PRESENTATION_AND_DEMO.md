# 4. Presentation Deck & Live Demo Script (7 Slides)

## Slide-by-Slide Content
* **Slide 1 — Title:** CyberSentinel: AI-Based Cyber Threat Detection for University Networks (Project 06)
* **Slide 2 — Problem & SOC Context:** Campus networks generate thousands of daily alerts; small IT teams face alert fatigue across Port Scans, Brute Force, DDoS, and Malware Beaconing.
* **Slide 3 — System Architecture:** Dual-pipeline design combining Hybrid ML (`Random Forest` + `Logistic Regression` + `Isolation Forest`) and Regex Log Parsing into a Streamlit SOC Dashboard + Gemini Analyst Assistant (see `architecture_diagram.png`).
* **Slide 4 — Model Benchmark Comparison:** Random Forest & Logistic Regression achieve 1.0000 F1 on known signatures, while Isolation Forest (0.8447 F1) detects unseen zero-day anomalies without prior labels (see `model_comparison.csv`).
* **Slide 5 — 10-Scenario & Adversarial Audit:** 10/10 PASS (Precision: 1.00, Recall: 1.00) across normal backup bursts, stealth scans, padded flows, and zero-day exfiltration (see `test_scenarios_answer_key.csv`).
* **Slide 6 — Live Demo Walkthrough:**
  1. Open Tab 1 (`Network Flow Detection`) to inspect risk-ranked traffic.
  2. Open Tab 2 (`System Log Pipeline`), select the SSH Brute Force (`192.168.1.105`) or Malware Beacon (`LAB-PC-04`) alert, generate the MITRE ATT&CK brief, and download the `.txt` report.
  3. Open Tab 3 (`Model Benchmarks & 10-Scenario Audit`) to show the verified answer key.
* **Slide 7 — Responsible AI & Limitations:** Mandatory human-in-the-loop sign-off, 100% synthetic data isolation, and documented scope adaptations.

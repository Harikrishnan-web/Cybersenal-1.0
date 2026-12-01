# 2. Prompt Library & Reproducibility Log

## 2.1 Reproducibility Configuration
* **Random Seed:** `42` (`np.random.seed(42)`, `random_state=42` across `train_test_split`, `RandomForestClassifier`, `LogisticRegression`, and `IsolationForest`)
* **Dataset Split:** 75% Training / 25% Stratified Testing (`2,500` synthetic flows)
* **LLM Model Version:** `gemini-2.5-flash` (with deterministic offline MITRE ATT&CK rule templates as fallback)

## 2.2 Recorded Prompts & Iterations

### Prompt A: SOC Tier-2 Alert Triage & MITRE ATT&CK Mapping (Production Prompt)
* **Role / Context:** Tier-2 SOC Security Analyst Assistant
* **Prompt Text:**
```text
You are a Tier-2 SOC Security Analyst Assistant. Analyze the following security alert and provide:
1. **MITRE ATT&CK Mapping**: Technique ID and Name (e.g., T1110 Brute Force, T1046 Network Service Discovery, T1498 Network Denial of Service, T1071 Application Layer Protocol).
2. **Incident Summary**: A concise 2-sentence explanation of what happened.
3. **Recommended Next Steps**: 3 actionable containment/investigation steps for the human analyst.

Alert Data:
{alert_details}
```
* **Evolution Notes:** Early unformatted prompts produced long prose paragraphs that omitted MITRE IDs. Enforcing a strict 3-part numbered schema reduced analyst reading time and ensured consistent incident exports.

### Prompt B: Synthetic Dataset & Edge-Case Generation Prompt
* **Prompt Text:**
```text
Generate realistic statistical distributions for 6 network flow features (duration, src_bytes, dst_bytes, failed_logins, conn_count, syn_error_rate) covering standard web traffic, legitimate high-volume backup bursts, SYN port scans, SSH brute force, DDoS floods, and periodic C2 malware beaconing.
```

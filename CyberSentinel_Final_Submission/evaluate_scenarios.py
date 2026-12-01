import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import precision_score, recall_score

def run_10_test_scenarios():
    rf_model = joblib.load("rf_model.pkl")
    iso_model = joblib.load("iso_model.pkl")
    scaler = joblib.load("scaler.pkl")

    scenarios = [
        {"id": 1, "name": "Standard Web Browsing", "category": "Normal", "features": [1.8, 480, 1350, 0, 4, 0.01], "expected": 0},
        {"id": 2, "name": "Normal University Backup Burst", "category": "Normal Burst", "features": [8.5, 4100, 380, 0, 12, 0.02], "expected": 0},
        {"id": 3, "name": "Fast Nmap SYN Port Scan", "category": "Known Attack", "features": [0.05, 60, 0, 0, 180, 0.92], "expected": 1},
        {"id": 4, "name": "Slow Stealth Port Scan (Adversarial)", "category": "Adversarial Noise", "features": [0.4, 70, 0, 0, 45, 0.65], "expected": 1},
        {"id": 5, "name": "SSH Root Brute Force", "category": "Known Attack", "features": [1.2, 310, 290, 18, 22, 0.05], "expected": 1},
        {"id": 6, "name": "Low-and-Slow Credential Stuffing", "category": "Adversarial Noise", "features": [2.5, 290, 310, 6, 8, 0.02], "expected": 1},
        {"id": 7, "name": "High-Volume SYN Flood DDoS", "category": "Known Attack", "features": [0.02, 40, 0, 0, 850, 0.88], "expected": 1},
        {"id": 8, "name": "Periodic C2 Malware Beaconing", "category": "Known Attack", "features": [10.0, 152, 148, 0, 2, 0.0], "expected": 1},
        {"id": 9, "name": "Novel Zero-Day Exfiltration Anomaly", "category": "New Attack Type", "features": [25.0, 15000, 50, 0, 1, 0.0], "expected": 1},
        {"id": 10, "name": "Adversarial Padded Malicious Flow", "category": "Adversarial Noise", "features": [0.15, 510, 1180, 0, 140, 0.78], "expected": 1},
    ]

    cols = ["duration", "src_bytes", "dst_bytes", "failed_logins", "conn_count", "syn_error_rate"]
    df_scen = pd.DataFrame([s["features"] for s in scenarios], columns=cols)
    X_scaled = scaler.transform(df_scen)

    rf_s = rf_model.predict(X_scaled)
    iso_s = np.where(iso_model.predict(X_scaled) == -1, 1, 0)
    hyb_s = np.maximum(rf_s, iso_s)

    y_true = [s["expected"] for s in scenarios]
    rows = []
    for i, s in enumerate(scenarios):
        rows.append({
            "Scenario_ID": s["id"],
            "Scenario_Name": s["name"],
            "Test_Category": s["category"],
            "Expected_Answer_Key": "Malicious" if s["expected"] == 1 else "Normal",
            "RF_Prediction": "Malicious" if rf_s[i] == 1 else "Normal",
            "IsoForest_Prediction": "Anomaly" if iso_s[i] == 1 else "Normal",
            "Hybrid_System_Verdict": "Malicious" if hyb_s[i] == 1 else "Normal",
            "Result": "PASS" if hyb_s[i] == s["expected"] else "FAIL"
        })
    res_df = pd.DataFrame(rows)
    res_df.to_csv("test_scenarios_answer_key.csv", index=False)
    print(res_df.to_string(index=False))
    print(f"\nPrecision: {precision_score(y_true, hyb_s):.4f} | Recall: {recall_score(y_true, hyb_s):.4f}")

if __name__ == "__main__":
    run_10_test_scenarios()

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import precision_score, recall_score, f1_score, accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

np.random.seed(42)

def generate_synthetic_network_data(n_samples=2500):
    data, labels, attack_types = [], [], []
    for _ in range(n_samples):
        rand = np.random.rand()
        if rand < 0.60:  # Standard Normal Traffic
            duration = np.random.exponential(2.0)
            src_bytes = np.random.normal(500, 150)
            dst_bytes = np.random.normal(1200, 400)
            failed_logins = 0
            conn_count = np.random.randint(1, 15)
            syn_error_rate = np.random.uniform(0.0, 0.05)
            label, attack = 0, "Normal"
        elif rand < 0.68:  # Normal University Backup Burst
            duration = np.random.uniform(5.0, 12.0)
            src_bytes = np.random.normal(4000, 600)
            dst_bytes = np.random.normal(400, 100)
            failed_logins = 0
            conn_count = np.random.randint(5, 18)
            syn_error_rate = np.random.uniform(0.0, 0.03)
            label, attack = 0, "Normal_Burst"
        elif rand < 0.77:  # Port Scan
            duration = np.random.uniform(0.01, 0.25)
            src_bytes = np.random.randint(40, 100)
            dst_bytes = 0
            failed_logins = 0
            conn_count = np.random.randint(70, 250)
            syn_error_rate = np.random.uniform(0.65, 1.0)
            label, attack = 1, "Port Scan"
        elif rand < 0.86:  # Brute Force
            duration = np.random.uniform(0.5, 3.0)
            src_bytes = np.random.normal(300, 50)
            dst_bytes = np.random.normal(300, 50)
            failed_logins = np.random.randint(5, 30)
            conn_count = np.random.randint(8, 40)
            syn_error_rate = np.random.uniform(0.0, 0.1)
            label, attack = 1, "Brute Force"
        elif rand < 0.93:  # DDoS
            duration = np.random.uniform(0.01, 0.5)
            src_bytes = np.random.randint(20, 80)
            dst_bytes = np.random.randint(0, 40)
            failed_logins = 0
            conn_count = np.random.randint(300, 1000)
            syn_error_rate = np.random.uniform(0.5, 0.95)
            label, attack = 1, "DDoS"
        else:  # Malware Beaconing
            duration = np.random.uniform(5.0, 15.0)
            src_bytes = np.random.normal(150, 10)
            dst_bytes = np.random.normal(150, 10)
            failed_logins = 0
            conn_count = np.random.randint(1, 5)
            syn_error_rate = 0.0
            label, attack = 1, "Malware Beaconing"

        data.append([
            max(0.01, round(duration, 3)),
            max(0, round(src_bytes, 1)),
            max(0, round(dst_bytes, 1)),
            failed_logins,
            conn_count,
            round(syn_error_rate, 3),
        ])
        labels.append(label)
        attack_types.append(attack)

    cols = ["duration", "src_bytes", "dst_bytes", "failed_logins", "conn_count", "syn_error_rate"]
    df = pd.DataFrame(data, columns=cols)
    df["is_malicious"] = labels
    df["attack_category"] = attack_types
    return df

if __name__ == "__main__":
    df = generate_synthetic_network_data(2500)
    df.to_csv("network_traffic_dataset.csv", index=False)

    cols = ["duration", "src_bytes", "dst_bytes", "failed_logins", "conn_count", "syn_error_rate"]
    X, y = df[cols], df["is_malicious"]
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    rf_model = RandomForestClassifier(n_estimators=100, random_state=42).fit(X_train_scaled, y_train)
    lr_model = LogisticRegression(random_state=42).fit(X_train_scaled, y_train)
    iso_model = IsolationForest(contamination=0.05, random_state=42).fit(X_train_scaled[y_train == 0])

    comp_rows = []
    for name, mtype, preds in [
        ("Random Forest", "Supervised Classifier", rf_model.predict(X_test_scaled)),
        ("Logistic Regression", "Supervised Classifier", lr_model.predict(X_test_scaled)),
        ("Isolation Forest", "Unsupervised Anomaly Detector", np.where(iso_model.predict(X_test_scaled) == -1, 1, 0)),
    ]:
        comp_rows.append({
            "Model": name,
            "Type": mtype,
            "Accuracy": round(accuracy_score(y_test, preds), 4),
            "Precision": round(precision_score(y_test, preds), 4),
            "Recall": round(recall_score(y_test, preds), 4),
            "F1_Score": round(f1_score(y_test, preds), 4),
        })
    df_comp = pd.DataFrame(comp_rows)
    df_comp.to_csv("model_comparison.csv", index=False)
    print(df_comp.to_string(index=False))

    joblib.dump(rf_model, "rf_model.pkl")
    joblib.dump(lr_model, "lr_model.pkl")
    joblib.dump(iso_model, "iso_model.pkl")
    joblib.dump(scaler, "scaler.pkl")

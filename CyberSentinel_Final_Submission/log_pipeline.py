import re
import pandas as pd

def parse_and_flag_logs(log_lines):
    """Parses raw system/firewall logs and flags suspicious patterns."""
    parsed_events = []
    failed_login_counts = {}
    port_scan_tracker = {}

    for line in log_lines:
        line = line.strip()
        if not line:
            continue

        # Extract timestamp and severity level
        ts_match = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (INFO|WARN|ALERT) (.*)$", line)
        if not ts_match:
            continue
        timestamp, level, message = ts_match.groups()

        # Extract source IP if present
        ip_match = re.search(r"(?:from |src=|SRC=)([\d\.]+)", message)
        src_ip = ip_match.group(1) if ip_match else "Unknown"

        threat_type = "Normal Activity"
        severity = "Low"
        is_suspicious = False

        # Rule 1: SSH Brute Force Detection
        if "Failed password" in message:
            failed_login_counts[src_ip] = failed_login_counts.get(src_ip, 0) + 1
            if failed_login_counts[src_ip] >= 3:
                threat_type = "Brute Force (SSH)"
                severity = "High"
                is_suspicious = True

        # Rule 2: DDoS / SYN Flood Detection
        elif "SYN_FLOOD_DETECTED" in message:
            threat_type = "DDoS / SYN Flood"
            severity = "Critical"
            is_suspicious = True

        # Rule 3: Firewall Port Scan Detection
        elif "[UFW BLOCK]" in message:
            dpt_match = re.search(r"DPT=(\d+)", message)
            port = dpt_match.group(1) if dpt_match else "0"
            port_scan_tracker.setdefault(src_ip, set()).add(port)
            if len(port_scan_tracker[src_ip]) >= 3:
                threat_type = "Port Scan"
                severity = "Medium"
                is_suspicious = True

        # Rule 4: Malware C2 Beaconing
        elif "periodic HTTP beacon" in message:
            threat_type = "Malware Beaconing"
            severity = "Critical"
            is_suspicious = True

        parsed_events.append({
            "timestamp": timestamp,
            "level": level,
            "src_ip": src_ip,
            "threat_type": threat_type,
            "severity": severity,
            "is_suspicious": is_suspicious,
            "raw_log": message
        })

    return pd.DataFrame(parsed_events)

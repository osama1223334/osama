import pandas as pd
import joblib
import sqlite3
import subprocess
import datetime
import os
import sys
from extract_features import extract_features

DB_PATH     = "smart_table.db"
MODEL_PATH  = "ai/model.pkl"
RAW_LOG     = "data/arp_log.csv"


STRONG_ANOMALY_SCORE = -1.0



def build_trusted_baseline(raw_logs, dominance_ratio=3.0):
    baseline = {}
    for ip, group in raw_logs.groupby("src_ip"):
        mac_counts = group["src_mac"].value_counts()
        if len(mac_counts) == 1:
            baseline[ip] = mac_counts.index[0]
        elif mac_counts.iloc[0] >= dominance_ratio * mac_counts.iloc[1]:
            baseline[ip] = mac_counts.index[0]
        else:
            baseline[ip] = None
    return baseline



def block_mac(mac):
    check = ["sudo", "iptables", "-C", "INPUT", "-m", "mac", "--mac-source", mac, "-j", "DROP"]
    insert = ["sudo", "iptables", "-I", "INPUT", "-m", "mac", "--mac-source", mac, "-j", "DROP"]

    try:
        already = subprocess.run(check, capture_output=True).returncode == 0
        if already:
            print(f"  [i] Rule already present for {mac}, skipping insert.")
            return True
        subprocess.run(insert, check=True, capture_output=True)
        print(f"  [+] Blocked MAC: {mac}")
        return True
    except (subprocess.CalledProcessError, FileNotFoundError) as e:  
        stderr = getattr(e, "stderr", None)
        print(f"  [!] iptables failed for {mac}: {stderr.decode().strip() if stderr else e}")
        return False



def run_smart_dai():
    print("--- Starting E-DAI Smart Engine ---")

    if not os.path.exists(MODEL_PATH):
        print(f"[!] Model not found at {MODEL_PATH}. Run train_ai.py first.")
        return
    if not os.path.exists(RAW_LOG):
        print(f"[!] Raw log not found at {RAW_LOG}. Run capture_arp.py first.")
        return

    
    model_data = joblib.load(MODEL_PATH)
    scaler = model_data["scaler"]
    model  = model_data["model"]

    
    try:
        raw_logs = pd.read_csv(RAW_LOG)
    except Exception as e:
        print(f"[!] Could not read {RAW_LOG}: {e}")
        return

    if raw_logs.empty:
        print("[!] Raw log is empty.")
        return

    
    features = extract_features(raw_logs)

    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    scan_id = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT, ip_address TEXT, mac_address TEXT,
            status TEXT, reason TEXT, decision_score REAL, timestamp DATETIME
        )
    ''')

    
    print("\n--- Trusted Baseline ---")
    trusted_baseline = build_trusted_baseline(raw_logs)
    for ip, mac in trusted_baseline.items():
        print(f"  {ip:18s} -> {mac if mac else '(ambiguous)'}")

    
    print("\n--- AI Analyzing Live Network Traffic ---")
    FEATURES = ["packets_sent", "mac_count", "packet_rate", "reply_ratio"]

    for _, row in features.iterrows():
        ip = row["src_ip"]
        macs_for_ip  = raw_logs.loc[raw_logs["src_ip"] == ip, "src_mac"].unique().tolist()
        trusted_mac  = trusted_baseline.get(ip)

        
        ai_input = row[FEATURES].to_frame().T
        ai_input_scaled = scaler.transform(ai_input)
        prediction = model.predict(ai_input_scaled)[0]
        decision_score = float(model.decision_function(ai_input_scaled)[0])

        
        is_attack = False
        offender_mac = None
        reason = "normal behavior"

        if prediction == -1:
            
            if row["mac_count"] > 1:
                is_attack = True
                if trusted_mac is not None:
                    offender_mac = next((m for m in macs_for_ip if m != trusted_mac), macs_for_ip[-1])
                else:
                    
                    counts = raw_logs.loc[raw_logs["src_ip"] == ip, "src_mac"].value_counts()
                    offender_mac = counts.index[-1]
                reason = f"multiple MACs claiming {ip}"
            
            
            elif row["packets_sent"] > 50:
                is_attack = True
                offender_mac = macs_for_ip[0]
                reason = f"AI flagged ARP flooding ({row['packets_sent']} packets)"
            
            
            else:
              
                if decision_score < STRONG_ANOMALY_SCORE:
                    is_attack = True
                    offender_mac = trusted_mac if trusted_mac else macs_for_ip[0]
                    reason = f"AI vetoed trusted baseline (score {decision_score:+.3f})"
                else:
                    reason = f"AI flagged but ignored (score {decision_score:+.3f} within tolerance)"

        
        if is_attack:
            status = "Blocked"
            mac = offender_mac
            print(f"  [ALERT] IP: {ip:15s} | OFFENDER MAC: {mac} | score={decision_score:+.3f} | {reason}")
        else:
            status = "Trusted"
            mac = trusted_mac if trusted_mac else macs_for_ip[0]
            print(f"  [OK]    IP: {ip:15s} | MAC: {mac} | score={decision_score:+.3f} | {reason}")

        
        cursor.execute('''
            INSERT INTO devices (scan_id, ip_address, mac_address, status, reason, decision_score, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (scan_id, ip, mac, status, reason, decision_score, datetime.datetime.now().isoformat()))

    conn.commit()

    
    print("\n--- Enforcing Decisions ---")
    cursor.execute("SELECT DISTINCT mac_address FROM devices WHERE scan_id = ? AND status = 'Blocked'", (scan_id,))
    blocked = [r[0] for r in cursor.fetchall()]

    if not blocked:
        print("  Network is clean. No attacks found.")
    else:
        for mac in blocked:
                    
            block_mac(mac)
            print(f"  [+] Ban enforced on MAC: {mac}")

    conn.close()
    print(f"\n--- Scan {scan_id} complete ---")


if __name__ == "__main__":
    run_smart_dai()
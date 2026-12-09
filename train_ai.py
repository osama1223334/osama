import pandas as pd
import joblib
import numpy as np
import os  # E-DAI fix: ensure ai/ exists before saving the model
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from extract_features import extract_features

RAW_LOG = "data/arp_log.csv"


print("Loading raw ARP log...")
raw = pd.read_csv(RAW_LOG)

features = extract_features(raw)
print(f"Extracted features for {len(features)} IPs")


FLOOD_PACKETS_THRESHOLD = 50


normal_mask = ((features["packets_sent"] <= FLOOD_PACKETS_THRESHOLD)
               & (features["mac_count"] <= 1))
features_normal = features[normal_mask].copy()

print(f"\nBaseline filtering:")
print(f"  Total IPs        : {len(features)}")
print(f"  Kept as normal   : {len(features_normal)}")
print(f"  Removed (attack) : {len(features) - len(features_normal)}")
print(f"\nKept IPs:\n{features_normal[['src_ip', 'packets_sent', 'reply_ratio']].to_string(index=False)}")


FEATURES = ["packets_sent", "mac_count", "packet_rate", "reply_ratio"]

X_real = features_normal[FEATURES]

np.random.seed(42)
X_synthetic = pd.DataFrame({
    "packets_sent": np.random.randint(1, 30, 300),
    "mac_count":    np.ones(300),
    "packet_rate":  np.random.uniform(0.001, 0.5, 300), 
    "reply_ratio":  np.random.uniform(0.1, 0.9, 300),
})

X_train = pd.concat([X_real, X_synthetic], ignore_index=True)
print(f"\nTraining data: {len(X_real)} real + {len(X_synthetic)} synthetic = {len(X_train)} rows")


print("Scaling features...")
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)


print("Training One-Class SVM...")
model = OneClassSVM(kernel="rbf", gamma="scale", nu=0.05)
model.fit(X_train_scaled)


os.makedirs("ai", exist_ok=True)  
joblib.dump({"scaler": scaler, "model": model}, "ai/model.pkl")
print("\nSuccess! Scaler and AI Model saved to ai/model.pkl")
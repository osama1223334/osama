import pandas as pd

INPUT_FILE = "data/arp_log.csv"
OUTPUT_FILE = "data/features.csv"


def extract_features(raw_df):

    features = raw_df.groupby("src_ip").agg(
        packets_sent=("timestamp", "count"),
        mac_count=("src_mac", "nunique"),
        first_seen=("timestamp", "min"),
        last_seen=("timestamp", "max"),
        requests=("op", lambda x: (x == 1).sum()),
        replies=("op", lambda x: (x == 2).sum()),
    ).reset_index()

    features["active_duration"] = features["last_seen"] - features["first_seen"]
   
    capture_span = raw_df["timestamp"].max() - raw_df["timestamp"].min()
    rate_span = features["active_duration"].replace(0, capture_span if capture_span > 0 else 1.0)
    features["packet_rate"] = features["packets_sent"] / rate_span
    features["reply_ratio"] = features["replies"] / features["packets_sent"]

    return features



if __name__ == "__main__":
    df = pd.read_csv(INPUT_FILE)
    print(f"Loaded {len(df)} ARP packets")

    features = extract_features(df)

    features.to_csv(OUTPUT_FILE, index=False)
    print(f"\nSaved features for {len(features)} IPs to {OUTPUT_FILE}\n")
    print(features.to_string())
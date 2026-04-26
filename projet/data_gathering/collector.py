import json
import os
import pandas as pd
from data_gathering.full_exports import fetch_full_threatfox, fetch_full_urlhaus

def collect_yearly_intel():
    """Collects one year of data with JSON serialization fix."""
    print("🚀 AutoSOC: Starting Yearly Intelligence Collection...")
    
    # 1. Fetch Data
    df_tf = fetch_full_threatfox()
    df_uh = fetch_full_urlhaus()
    
    # 2. Combine
    dfs = []
    required_cols = ['timestamp', 'value', 'threat', 'source']
    for name, df_src in [("ThreatFox", df_tf), ("URLhaus", df_uh)]:
        if not df_src.empty:
            if 'threat' not in df_src.columns: df_src['threat'] = 'unknown'
            missing = [c for c in required_cols if c not in df_src.columns]
            if not missing: dfs.append(df_src[required_cols])
    
    if not dfs: return
    master_df = pd.concat(dfs, ignore_index=True)

    # 3. Filter for the last 365 days
    master_df['timestamp'] = pd.to_datetime(master_df['timestamp'], errors='coerce', utc=True)
    master_df = master_df.dropna(subset=['timestamp'])
    one_year_ago = pd.Timestamp.now(tz='UTC') - pd.Timedelta(days=365)
    master_df = master_df[master_df['timestamp'] > one_year_ago]
    
    # 4. Save to CSV
    master_df.to_csv('historical_intel_yearly.csv', index=False)
    print(f"💾 Yearly Dataset saved ( {len(master_df)} records)")
    
    # 5. Update ai_output.json (FIX: Convert Timestamps to Strings)
    # We convert the head(50) to a dict and then ensure all values are JSON serializable
    threats_list = master_df.head(50).copy()
    threats_list['timestamp'] = threats_list['timestamp'].astype(str)
    
    output = {
        "metadata": {
            "total_indicators": len(master_df),
            "range": "1 Year",
            "last_updated": str(pd.Timestamp.now())
        },
        "threats": threats_list.to_dict(orient="records")
    }
    
    with open('ai_output.json', 'w') as f:
        json.dump(output, f, indent=2)
    
    print("✅ Yearly Collection Complete.")

if __name__ == "__main__":
    collect_yearly_intel()

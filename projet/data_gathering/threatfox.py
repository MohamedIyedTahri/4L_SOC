import requests
import pandas as pd
from datetime import datetime

def fetch_historical_ips_timeseries():
    """Scrapes the latest available data from ThreatFox."""
    print("📥 Fetching Latest Data from ThreatFox...")
    url = "https://threatfox.abuse.ch/export/json/recent/"
    
    try:
        resp = requests.get(url, timeout=15)
        json_data = resp.json()
        
        rows = []
        # ThreatFox Recent API is a dict of lists: {"ID": [{...}]}
        for ioc_id, ioc_list in json_data.items():
            if isinstance(ioc_list, list):
                for ioc in ioc_list:
                    ts_str = ioc.get("first_seen_utc") or ioc.get("first_seen")
                    if not ts_str: continue
                    
                    rows.append({
                        "threat": ioc.get("malware", "unknown"),
                        "value": ioc.get("ioc_value"),
                        "timestamp": ts_str,
                        "date": ts_str.split(' ')[0],
                        "source": "ThreatFox"
                    })
        
        if not rows: 
            print("⚠️ ThreatFox: No rows parsed. Check API format.")
            return pd.DataFrame()
            
        return pd.DataFrame(rows).sort_values(by="timestamp", ascending=False)
    except Exception as e:
        print(f"Error fetching ThreatFox: {e}")
        return pd.DataFrame()

if __name__ == "__main__":
    df = fetch_historical_ips_timeseries()
    print(df.head())

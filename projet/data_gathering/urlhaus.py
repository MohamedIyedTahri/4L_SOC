import requests
import pandas as pd

def fetch_historical_urls_timeseries():
    """Scrapes the latest available data from URLhaus."""
    print("📥 Fetching Latest Data from URLhaus...")
    url = "https://urlhaus.abuse.ch/downloads/json_recent/"
    
    try:
        resp = requests.get(url, timeout=15)
        json_data = resp.json()
        
        rows = []
        # URLhaus Recent API is also a dict of lists: {"ID": [{...}]}
        for url_id, url_list in json_data.items():
            if isinstance(url_list, list):
                for item in url_list:
                    ts_str = item.get('dateadded')
                    if not ts_str: continue
                    
                    rows.append({
                        "threat": item.get('threat', 'unknown'),
                        "value": item.get('url'),
                        "timestamp": ts_str,
                        "date": ts_str.split(' ')[0],
                        "source": "URLhaus"
                    })
        
        if not rows: 
            print("⚠️ URLhaus: No rows parsed. Check API format.")
            return pd.DataFrame()
            
        return pd.DataFrame(rows).sort_values(by="date", ascending=False)
    except Exception as e:
        print(f"Error fetching URLhaus: {e}")
        return pd.DataFrame()

if __name__ == "__main__":
    df = fetch_historical_urls_timeseries()
    print(df.head())

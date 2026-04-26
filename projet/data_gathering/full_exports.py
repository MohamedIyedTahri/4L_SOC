import requests
import pandas as pd
import io
import zipfile
import gzip

def fetch_full_threatfox():
    """Fetches ThreatFox with ZIP handling and explicit schema."""
    print("📥 Fetching FULL ThreatFox Historical Export...")
    url = "https://threatfox.abuse.ch/export/csv/full/"
    try:
        resp = requests.get(url, timeout=60)
        with zipfile.ZipFile(io.BytesIO(resp.content)) as z:
            csv_name = [f for f in z.namelist() if f.endswith('.csv')][0]
            with z.open(csv_name) as f:
                cols = ["timestamp", "ioc_id", "value", "ioc_type", "threat", "fk_malware", "confidence", "reference", "tags", "anonymous", "reporter", "threat_desc", "malware_alias", "malware_printable", "last_seen", "confidence_desc"]
                df = pd.read_csv(f, comment='#', names=cols, quotechar='"', skipinitialspace=True, low_memory=False)
                df['source'] = 'ThreatFox'
                return df
    except Exception as e:
        print(f"Error fetching full ThreatFox: {e}")
        return pd.DataFrame()

def fetch_full_urlhaus():
    """Fetches URLhaus with explicit 9-column schema."""
    print("📥 Fetching FULL URLhaus Historical Export...")
    url = "https://urlhaus.abuse.ch/downloads/csv/"
    try:
        resp = requests.get(url, timeout=60)
        content = gzip.decompress(resp.content).decode('utf-8') if resp.content[:2] == b'\x1f\x8b' else resp.text
        # Official URLhaus Schema: id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
        cols = ['id', 'timestamp', 'value', 'status', 'last_online', 'threat', 'tags', 'link', 'reporter']
        df = pd.read_csv(io.StringIO(content), comment='#', names=cols, quotechar='"', skipinitialspace=True, on_bad_lines='skip', engine='python')
        df['source'] = 'URLhaus'
        return df
    except Exception as e:
        print(f"Error fetching full URLhaus: {e}")
        return pd.DataFrame()

import requests
import pandas as pd

def fetch_cisa_kev():
    """Fetches the CISA Known Exploited Vulnerabilities (KEV) catalog."""
    print("📥 Fetching CISA KEV Catalog (Confirmed Exploits)...")
    url = "https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv"
    try:
        df = pd.read_csv(url)
        # Standardize columns
        df = df.rename(columns={'cveID': 'id', 'shortDescription': 'description'})
        df['source'] = 'CISA KEV'
        print(f"✅ Loaded {len(df)} confirmed exploits.")
        return df
    except Exception as e:
        print(f"Error: {e}")
        return pd.DataFrame()

def fetch_phishtank():
    """Fetches the latest phishing URLs from PhishTank."""
    print("📥 Fetching PhishTank Feed...")
    # Using a public mirror/direct link for the PoC
    url = "http://data.phishtank.com/data/online-valid.csv"
    try:
        # Note: PhishTank often requires a User-Agent
        headers = {'User-Agent': 'phishtank/AutoSOC-Hackathon'}
        resp = requests.get(url, headers=headers, timeout=15)
        df = pd.read_csv(io.StringIO(resp.text))
        df = df.rename(columns={'url': 'value', 'target': 'threat'})
        df['source'] = 'PhishTank'
        return df.head(500) # Limit for PoC
    except:
        # Fallback sample for demo if PhishTank is rate-limiting
        return pd.DataFrame([{'value': 'http://login-microsoft-verify.com', 'threat': 'Microsoft Phish', 'source': 'PhishTank'}])

if __name__ == "__main__":
    import io
    print(fetch_cisa_kev().head())

import requests

def get_cve_details(cve_id):
    """Fetches technical details for a specific CVE from MITRE/CVE.org."""
    url = f"https://cveawg.mitre.org/api/cve/{cve_id}"
    try:
        resp = requests.get(url, timeout=10).json()
        cna = resp.get('containers', {}).get('cna', {})
        desc = cna.get('descriptions', [{}])[0].get('value', 'N/A')
        return {
            "threat": cve_id,
            "description": desc,
            "source": "CVE.org"
        }
    except Exception as e:
        print(f"Error fetching CVE {cve_id}: {e}")
        return None

if __name__ == "__main__":
    print(get_cve_details("CVE-2024-3400"))

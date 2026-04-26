from __future__ import annotations

from pathlib import Path
from typing import Dict, Iterable
from xml.etree import ElementTree as ET

import pandas as pd
import requests

from .text_processing import build_full_text, html_to_text


def load_csv_if_exists(path: Path) -> pd.DataFrame:
    if path.exists():
        return pd.read_csv(path)
    return pd.DataFrame()


def normalize_source_frame(df: pd.DataFrame, source_name: str, text_columns=None) -> pd.DataFrame:
    if df.empty:
        return df

    frame = df.copy()
    if 'source' not in frame.columns:
        frame['source'] = source_name
    else:
        frame['source'] = frame['source'].fillna(source_name)

    if text_columns is None:
        text_columns = ['id', 'title', 'description', 'threat', 'value', 'summary', 'shortDescription', 'reference_url', 'url', 'link', 'tags']

    available_columns = [column for column in text_columns if column in frame.columns]
    if available_columns:
        frame['full_text'] = frame.apply(lambda row: build_full_text(row, available_columns), axis=1)
    else:
        frame['full_text'] = ''

    return frame


def fetch_cisa_kev_live(url: str) -> pd.DataFrame:
    try:
        df = pd.read_csv(url)
        df = df.rename(columns={'cveID': 'id', 'shortDescription': 'description'})
        df['source'] = 'CISA KEV'
        return normalize_source_frame(df, 'CISA KEV')
    except Exception:
        return pd.DataFrame()


def fetch_nvd_matches(terms: Iterable[str], api_url: str, results_per_term: int = 20) -> pd.DataFrame:
    frames = []
    headers = {'User-Agent': 'AutoSOC-Architecture-Search/1.0'}

    for term in terms:
        try:
            response = requests.get(
                api_url,
                params={'keywordSearch': term, 'resultsPerPage': results_per_term},
                headers=headers,
                timeout=30,
            )
            response.raise_for_status()
            payload = response.json()
            rows = []

            for item in payload.get('vulnerabilities', []):
                cve = item.get('cve', {})
                descriptions = cve.get('descriptions', [])
                description = next(
                    (entry.get('value', '') for entry in descriptions if entry.get('lang', 'en') == 'en'),
                    descriptions[0].get('value', '') if descriptions else ''
                )
                references = [ref.get('url', '') for ref in cve.get('references', []) if ref.get('url')]
                rows.append({
                    'id': cve.get('id', ''),
                    'title': cve.get('id', ''),
                    'description': description,
                    'reference_url': ' | '.join(references),
                    'query_term': term,
                    'source': 'NVD',
                })

            if rows:
                frames.append(normalize_source_frame(pd.DataFrame(rows), 'NVD'))
        except Exception:
            continue

    if not frames:
        return pd.DataFrame()
    return pd.concat(frames, ignore_index=True, sort=False)


def fetch_exploit_db_feed(feed_url: str) -> pd.DataFrame:
    headers = {'User-Agent': 'AutoSOC-Architecture-Search/1.0'}
    try:
        response = requests.get(feed_url, headers=headers, timeout=30)
        response.raise_for_status()
        root = ET.fromstring(response.text)
        rows = []

        for item in root.findall('.//item'): 
            title = item.findtext('title', default='')
            link = item.findtext('link', default='')
            description = item.findtext('description', default='')
            published = item.findtext('pubDate', default='')
            rows.append({
                'id': link,
                'title': html_to_text(title),
                'description': html_to_text(description),
                'reference_url': link,
                'published': published,
                'source': 'Exploit-DB',
            })

        if not rows:
            return pd.DataFrame()
        return normalize_source_frame(pd.DataFrame(rows), 'Exploit-DB')
    except Exception:
        return pd.DataFrame()


def fetch_vendor_advisories(indexes: Dict[str, str]) -> pd.DataFrame:
    headers = {'User-Agent': 'AutoSOC-Architecture-Search/1.0'}
    frames = []

    for vendor, url in indexes.items():
        try:
            response = requests.get(url, headers=headers, timeout=30)
            response.raise_for_status()
            rows = [{
                'id': vendor,
                'title': vendor,
                'description': html_to_text(response.text),
                'reference_url': url,
                'source': f'{vendor} advisories',
            }]
            frames.append(normalize_source_frame(pd.DataFrame(rows), f'{vendor} advisories'))
        except Exception:
            continue

    if not frames:
        return pd.DataFrame()
    return pd.concat(frames, ignore_index=True, sort=False)


def collect_sources(local_sources: Dict[str, Path], nvd_api_url: str, exploit_db_feed_url: str, vendor_indexes: Dict[str, str], terms: Iterable[str]) -> pd.DataFrame:
    frames = []

    for source_name, path in local_sources.items():
        df = load_csv_if_exists(path)
        if not df.empty:
            frames.append(normalize_source_frame(df, source_name))

    kev_live = fetch_cisa_kev_live('https://www.cisa.gov/sites/default/files/csv/known_exploited_vulnerabilities.csv')
    if not kev_live.empty:
        frames.append(kev_live)

    nvd_matches = fetch_nvd_matches(terms, nvd_api_url, results_per_term=20)
    if not nvd_matches.empty:
        frames.append(nvd_matches)

    exploit_db_feed = fetch_exploit_db_feed(exploit_db_feed_url)
    if not exploit_db_feed.empty:
        frames.append(exploit_db_feed)

    vendor_advisories = fetch_vendor_advisories(vendor_indexes)
    if not vendor_advisories.empty:
        frames.append(vendor_advisories)

    if not frames:
        return pd.DataFrame()
    return pd.concat(frames, ignore_index=True, sort=False)

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional

import requests


def extract_json_block(text: str):
    if not text:
        return None

    cleaned = text.strip()
    if cleaned.startswith('```'):
        cleaned = re.sub(r'^```(?:json)?\s*', '', cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r'\s*```$', '', cleaned)

    try:
        return json.loads(cleaned)
    except Exception:
        pass

    decoder = json.JSONDecoder()
    for i in range(len(cleaned)):
        try:
            obj, _ = decoder.raw_decode(cleaned[i:])
            return obj
        except Exception:
            continue

    return None


def call_openrouter_chat(system_prompt: str, user_prompt: str, api_key: str, model: str, url: str, temperature: float = 0.2) -> Optional[Dict[str, Any]]:
    if not api_key:
        return None

    headers = {
        'Authorization': f'Bearer {api_key}',
        'Content-Type': 'application/json',
        'HTTP-Referer': 'https://github.com/githubcopilot',
        'X-Title': 'AutoSOC Architecture Source Search',
    }

    payload = {
        'model': model,
        'temperature': temperature,
        'messages': [
            {'role': 'system', 'content': system_prompt},
            {'role': 'user', 'content': user_prompt},
        ],
    }

    try:
        response = requests.post(url, headers=headers, json=payload, timeout=120)
        response.raise_for_status()
        content = response.json()['choices'][0]['message']['content']
        parsed = extract_json_block(content)
        if parsed is not None:
            return parsed
        return {'error': 'invalid_json_from_model', 'raw_response': content}
    except Exception as exc:
        return {'error': str(exc)}

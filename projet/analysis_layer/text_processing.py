from __future__ import annotations

import re
from html import unescape
from typing import Iterable

import pandas as pd
import spacy
from spacy.lang.en.stop_words import STOP_WORDS


def html_to_text(value) -> str:
    text = '' if value is None else str(value)
    text = re.sub(r'<script.*?>.*?</script>', ' ', text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r'<style.*?>.*?</style>', ' ', text, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r'<[^>]+>', ' ', text)
    text = unescape(text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text


def build_full_text(row: pd.Series, columns: Iterable[str]) -> str:
    parts = []
    for column in columns:
        value = row.get(column, '')
        if pd.isna(value):
            continue
        text = str(value).strip()
        if text and text not in parts:
            parts.append(text)
    return ' | '.join(parts)


def load_spacy_pipeline():
    try:
        return spacy.load('xx_ent_wiki_sm')
    except Exception:
        try:
            return spacy.load('en_core_web_sm')
        except Exception:
            return spacy.blank('en')


_NLP = None
_STOP_WORDS = set(STOP_WORDS)


def get_nlp():
    global _NLP
    if _NLP is None:
        _NLP = load_spacy_pipeline()
    return _NLP


def clean_and_lemmatize(text: str) -> str:
    text = html_to_text(text)
    doc = get_nlp()(text)
    tokens = []
    for token in doc:
        if token.is_space or token.is_punct or token.like_num:
            continue
        lemma = token.lemma_.strip().lower() if token.lemma_ and token.lemma_ != '-PRON-' else token.text.lower()
        lemma = re.sub(r'[^a-z0-9\-]+', '', lemma)
        if not lemma or lemma in _STOP_WORDS or len(lemma) < 2:
            continue
        tokens.append(lemma)
    return ' '.join(tokens)

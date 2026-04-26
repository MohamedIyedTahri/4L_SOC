from __future__ import annotations

from typing import Iterable, Optional

import numpy as np
import pandas as pd
import re

from sentence_transformers import SentenceTransformer
from sklearn.feature_extraction.text import TfidfVectorizer


def search_architecture_terms(df: pd.DataFrame, terms: Iterable[str]) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=['source', 'record_id', 'matched_term', 'matched_column', 'matched_text', 'reference_url'])

    records = []
    for _, row in df.iterrows():
        row_text = row.get('full_text', '')
        if pd.isna(row_text):
            row_text = ''
        row_text = str(row_text).strip()
        if not row_text:
            fallback_columns = [column for column in ['id', 'title', 'description', 'threat', 'value', 'summary', 'shortDescription', 'reference_url', 'url', 'link', 'tags'] if column in df.columns]
            row_text = ' | '.join(
                str(row.get(column, '')).strip()
                for column in fallback_columns
                if str(row.get(column, '')).strip()
            )

        for term in terms:
            pattern = re.compile(re.escape(term), re.IGNORECASE)
            if row_text and pattern.search(row_text):
                records.append({
                    'source': row.get('source', 'unknown'),
                    'record_id': row.get('id', row.get('value', '')),
                    'matched_term': term,
                    'matched_column': 'full_text',
                    'matched_text': row_text,
                    'reference_url': row.get('reference_url', row.get('value', '')),
                    'query_term': row.get('query_term', ''),
                })
                break

    return pd.DataFrame(records)


def add_embeddings(matches_df: pd.DataFrame, architecture_terms: Iterable[str]) -> pd.DataFrame:
    if matches_df.empty:
        output = matches_df.copy()
        output['clean_text'] = []
        output['embedding_vector'] = []
        output['embedding_similarity'] = []
        return output

    from .text_processing import clean_and_lemmatize

    architecture_terms = list(architecture_terms)
    output = matches_df.copy()
    output['clean_text'] = output['matched_text'].fillna('').astype(str).map(clean_and_lemmatize)

    embedding_model: Optional[SentenceTransformer] = None
    try:
        embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
    except Exception:
        embedding_model = None

    if embedding_model is not None:
        term_embeddings = embedding_model.encode(architecture_terms, normalize_embeddings=True, show_progress_bar=False)
        term_lookup = {term: idx for idx, term in enumerate(architecture_terms)}
        match_embeddings = embedding_model.encode(output['clean_text'].tolist(), normalize_embeddings=True, show_progress_bar=False)
        output['embedding_vector'] = list(match_embeddings)
        output['embedding_similarity'] = [float(np.dot(vec, term_embeddings[term_lookup[term]])) for vec, term in zip(match_embeddings, output['matched_term'])]
        return output

    tfidf_embedder = TfidfVectorizer(max_features=512, ngram_range=(1, 2))
    tfidf_matrix = tfidf_embedder.fit_transform(output['clean_text'].tolist())
    output['embedding_vector'] = list(tfidf_matrix.toarray())
    output['embedding_similarity'] = 1.0
    return output

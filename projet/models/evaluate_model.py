import numpy as np
import pandas as pd
import xgboost as xgb
import pickle
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix, classification_report
from sklearn.model_selection import train_test_split
import os
import math
from collections import Counter
import re

MODEL_DIR = "/home/iyedpc1/hackathon2026/projet/models/"
DATA_PATH = "/home/iyedpc1/hackathon2026/projet/historical_intel_yearly.csv"

def extract_features(df_in):
    vals = df_in['value'].astype(str)
    df_feat = pd.DataFrame()
    df_feat['len'] = vals.str.len()
    df_feat['entropy'] = vals.apply(lambda s: -sum(p * math.log(p, 2) for p in [n/len(s) for n in Counter(s).values()]) if len(s)>0 else 0)
    df_feat['dot_count'] = vals.str.count('\\.')
    df_feat['digit_ratio'] = vals.apply(lambda x: sum(c.isdigit() for c in x)/len(x) if len(x)>0 else 0)
    
    def max_streak(s, pattern):
        streaks = re.findall(pattern, s)
        return max([len(st) for st in streaks]) if streaks else 0
    df_feat['max_digit_streak'] = vals.apply(lambda x: max_streak(x, r'\d+'))
    df_feat['max_consonant_streak'] = vals.apply(lambda x: max_streak(x.lower(), r'[bcdfghjklmnpqrstvwxyz]+'))
    
    df_feat['vowel_ratio'] = vals.apply(lambda s: sum(1 for c in s if c in 'aeiouAEIOU')/len(s) if len(s)>0 else 0)
    df_feat['consonant_ratio'] = vals.apply(lambda s: sum(1 for c in s if c.lower() in 'bcdfghjklmnpqrstvwxyz')/len(s) if len(s)>0 else 0)
    df_feat['non_alpha_ratio'] = vals.apply(lambda s: sum(1 for c in s if not c.isalnum())/len(s) if len(s)>0 else 0)
    
    df_feat['special_char_count'] = vals.apply(lambda x: sum(1 for c in x if c in '-_@?=&'))
    df_feat['path_depth'] = vals.str.count('/')
    
    df_feat['src_ThreatFox'] = (df_in['source'] == 'ThreatFox').astype(int)
    df_feat['src_URLhaus'] = (df_in['source'] == 'URLhaus').astype(int)
    
    return df_feat

print("Loading data...")
df = pd.read_csv(DATA_PATH)

print("Extracting features...")
df_eng = extract_features(df)

print("Creating labels...")
y = ((df_eng['entropy'] > df_eng['entropy'].quantile(0.99)) | (df_eng['len'] < df_eng['len'].quantile(0.01))).astype(int)

# SPLIT (Same seed as train_and_deploy)
_, df_test_idx = train_test_split(df.index, test_size=0.2, random_state=42)

df_test_vals = df.loc[df_test_idx, 'value'].astype(str)
y_test = y.loc[df_test_idx]
X_test_num = df_eng.loc[df_test_idx]

print("Loading models and transformers...")
with open(MODEL_DIR + "tfidf_vec.pkl", "rb") as f: vec = pickle.load(f)
with open(MODEL_DIR + "tfidf_svd.pkl", "rb") as f: svd = pickle.load(f)
with open(MODEL_DIR + "scaler.pkl", "rb") as f: scaler = pickle.load(f)
with open(MODEL_DIR + "feature_names.pkl", "rb") as f: final_names = pickle.load(f)

# Transform the test set ONLY using the fitted transformers
tfidf_test = vec.transform(df_test_vals)
tfidf_test_svd = svd.transform(tfidf_test)

all_feature_names = list(X_test_num.columns) + ['tfidf_1', 'tfidf_2', 'tfidf_3']
X_test_raw = np.hstack([X_test_num.values, tfidf_test_svd])

df_raw = pd.DataFrame(X_test_raw, columns=all_feature_names)
X_test_pruned = df_raw[final_names].values
X_test_scaled = scaler.transform(X_test_pruned).astype(np.float32)

print("Predicting with XGBoost...")
xgb_model = xgb.XGBClassifier()
xgb_model.load_model(MODEL_DIR + "xgb_model.json")

y_pred = xgb_model.predict(X_test_scaled)

print("\n--- Classification Report (Test Set Only) ---")
report = classification_report(y_test, y_pred)
print(report)

# Confusion Matrix
cm = confusion_matrix(y_test, y_pred)
plt.figure(figsize=(6,5))
sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', xticklabels=['Normal', 'Anomaly'], yticklabels=['Normal', 'Anomaly'])
plt.ylabel('True Label')
plt.xlabel('Predicted Label')
plt.title('XGBoost Confusion Matrix (Test Set)')
plt.tight_layout()
plt.savefig('/home/iyedpc1/hackathon2026/projet/deliverables/confusion_matrix.png', dpi=300)
print("Saved confusion_matrix.png to deliverables/")

with open('/home/iyedpc1/hackathon2026/projet/deliverables/metrics.txt', 'w') as f:
    f.write(report)

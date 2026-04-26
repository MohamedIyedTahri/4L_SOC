import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
import xgboost as xgb
import pickle
import re
import math
from sklearn.preprocessing import StandardScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.decomposition import TruncatedSVD
from sklearn.model_selection import train_test_split
from collections import Counter

# 1. Setup
MODEL_DIR = "/home/iyedpc1/hackathon2026/projet/models/"
DATA_PATH = "/home/iyedpc1/hackathon2026/projet/historical_intel_yearly.csv"

print("⏳ Loading 162k records...")
df = pd.read_csv(DATA_PATH)

# 2. Deep Scan Feature Engineering (16 Dimensions)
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

print("🧬 Extracting 16-Dimensional Features...")
df_eng = extract_features(df)

# Create Labels
y = ((df_eng['entropy'] > df_eng['entropy'].quantile(0.99)) | (df_eng['len'] < df_eng['len'].quantile(0.01))).astype(int)

# SPLIT FIRST to prevent Data Leakage
print("✂️ Splitting data (80/20)...")
df_train_idx, df_test_idx = train_test_split(df.index, test_size=0.2, random_state=42)

df_train_vals = df.loc[df_train_idx, 'value'].astype(str)
y_train = y.loc[df_train_idx]
X_train_num = df_eng.loc[df_train_idx]

print("⏳ Fitting TF-IDF on Training Set...")
vec = TfidfVectorizer(analyzer='char', ngram_range=(2, 3), max_features=50)
tfidf_train = vec.fit_transform(df_train_vals)
svd = TruncatedSVD(n_components=3)
tfidf_train_svd = svd.fit_transform(tfidf_train)

all_feature_names = list(X_train_num.columns) + ['tfidf_1', 'tfidf_2', 'tfidf_3']
X_train_raw = np.hstack([X_train_num.values, tfidf_train_svd])

# 3. MASTERY: Automated Pruning Loop (ONLY ON TRAIN)
def automated_pruning(X, names, threshold=0.90):
    df_corr = pd.DataFrame(X, columns=names).corr().abs()
    upper = df_corr.where(np.triu(np.ones(df_corr.shape), k=1).astype(bool))
    to_drop = [column for column in upper.columns if any(upper[column] > threshold)]
    print(f"🤖 Automated Pruning: Dropping {to_drop} due to high correlation.")
    indices_to_keep = [i for i, name in enumerate(names) if name not in to_drop]
    final_names = [name for name in names if name not in to_drop]
    return X[:, indices_to_keep], final_names

X_train_pruned, final_names = automated_pruning(X_train_raw, all_feature_names)

# Save Final Feature Order for Inference
with open(MODEL_DIR + "feature_names.pkl", "wb") as f: pickle.dump(final_names, f)

scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train_pruned).astype(np.float32)

# Save Assets
with open(MODEL_DIR + "scaler.pkl", "wb") as f: pickle.dump(scaler, f)
with open(MODEL_DIR + "tfidf_vec.pkl", "wb") as f: pickle.dump(vec, f)
with open(MODEL_DIR + "tfidf_svd.pkl", "wb") as f: pickle.dump(svd, f)

# 4. Train Models
print("🚀 Training XGBoost Classifier...")
scale_pos_weight = Counter(y_train)[0] / Counter(y_train)[1]
params = {
    'max_depth': 8,
    'learning_rate': 0.1,
    'scale_pos_weight': scale_pos_weight,
    'objective': 'binary:logistic',
}
xgb_model = xgb.XGBClassifier(**params)
xgb_model.fit(X_train_scaled, y_train)
xgb_model.save_model(MODEL_DIR + "xgb_model.json")

class LeanAE(nn.Module):
    def __init__(self, dim):
        super().__init__()
        self.enc = nn.Sequential(nn.Linear(dim, 16), nn.BatchNorm1d(16), nn.LeakyReLU(0.1), nn.Linear(16, 8), nn.BatchNorm1d(8), nn.LeakyReLU(0.1), nn.Linear(8, 4))
        self.dec = nn.Sequential(nn.Linear(4, 8), nn.BatchNorm1d(8), nn.LeakyReLU(0.1), nn.Linear(8, 16), nn.BatchNorm1d(16), nn.LeakyReLU(0.1), nn.Linear(16, dim))
    def forward(self, x): return self.dec(self.enc(x))

print("🚀 Training Lean Autoencoder...")
model_ae = LeanAE(X_train_scaled.shape[1])
optimizer = optim.Adam(model_ae.parameters(), lr=0.001)
loader = DataLoader(TensorDataset(torch.FloatTensor(X_train_scaled)), batch_size=512, shuffle=True)
for epoch in range(50):
    for batch in loader:
        optimizer.zero_grad()
        loss = nn.MSELoss()(model_ae(batch[0]), batch[0])
        loss.backward(); optimizer.step()

torch.save(model_ae.state_dict(), MODEL_DIR + "autoencoder.pth")
print(f"✅ MASTERY DEPLOYMENT COMPLETE! Models saved to {MODEL_DIR}")

import numpy as np
import torch
import torch.nn as nn
import xgboost as xgb
import pickle
import re
import math
import argparse
from collections import Counter

class LeanAE(nn.Module):
    def __init__(self, dim):
        super().__init__()
        self.enc = nn.Sequential(nn.Linear(dim, 16), nn.BatchNorm1d(16), nn.LeakyReLU(0.1), nn.Linear(16, 8), nn.BatchNorm1d(8), nn.LeakyReLU(0.1), nn.Linear(8, 4))
        self.dec = nn.Sequential(nn.Linear(4, 8), nn.BatchNorm1d(8), nn.LeakyReLU(0.1), nn.Linear(8, 16), nn.BatchNorm1d(16), nn.LeakyReLU(0.1), nn.Linear(16, dim))
    def forward(self, x): return self.dec(self.enc(x))

MODEL_DIR = "/home/iyedpc1/hackathon2026/projet/models/"

def load_assets():
    with open(MODEL_DIR + "scaler.pkl", "rb") as f: scaler = pickle.load(f)
    with open(MODEL_DIR + "tfidf_vec.pkl", "rb") as f: vec = pickle.load(f)
    with open(MODEL_DIR + "tfidf_svd.pkl", "rb") as f: svd = pickle.load(f)
    with open(MODEL_DIR + "feature_names.pkl", "rb") as f: final_names = pickle.load(f)
    xgb_model = xgb.XGBClassifier(); xgb_model.load_model(MODEL_DIR + "xgb_model.json")
    model_ae = LeanAE(len(scaler.mean_))
    model_ae.load_state_dict(torch.load(MODEL_DIR + "autoencoder.pth"))
    model_ae.eval()
    return scaler, vec, svd, final_names, xgb_model, model_ae

def extract_all_16_features(val, vec, svd):
    s = str(val)
    l = len(s) if len(s) > 0 else 1
    feat_dict = {
        'len': len(s),
        'entropy': -sum(p * math.log(p, 2) for p in [n/len(s) for n in Counter(s).values()]) if len(s)>0 else 0,
        'dot_count': s.count('.'),
        'digit_ratio': sum(c.isdigit() for c in s)/l,
        'max_digit_streak': max([len(st) for st in re.findall(r'\d+', s)]) if re.findall(r'\d+', s) else 0,
        'max_consonant_streak': max([len(st) for st in re.findall(r'[bcdfghjklmnpqrstvwxyz]+', s.lower())]) if re.findall(r'[bcdfghjklmnpqrstvwxyz]+', s.lower()) else 0,
        'vowel_ratio': sum(1 for c in s if c in 'aeiouAEIOU')/l,
        'consonant_ratio': sum(1 for c in s if c.lower() in 'bcdfghjklmnpqrstvwxyz')/l,
        'non_alpha_ratio': sum(1 for c in s if not c.isalnum())/l,
        'special_char_count': sum(1 for c in s if c in '-_@?=&'),
        'path_depth': s.count('/'),
        'src_ThreatFox': 1,
        'src_URLhaus': 0
    }
    tfidf_svd = svd.transform(vec.transform([s]))[0]
    feat_dict['tfidf_1'] = tfidf_svd[0]
    feat_dict['tfidf_2'] = tfidf_svd[1]
    feat_dict['tfidf_3'] = tfidf_svd[2]
    return feat_dict

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--indicator", type=str, required=True)
    args = parser.parse_args()
    try:
        scaler, vec, svd, final_names, xgb_model, model_ae = load_assets()
        all_feats = extract_all_16_features(args.indicator, vec, svd)
        
        # Mastery: Only keep the features the model was trained on
        pruned_feats = np.array([all_feats[name] for name in final_names]).reshape(1, -1)
        features_scaled = scaler.transform(pruned_feats).astype(np.float32)
        
        xgb_prob = xgb_model.predict_proba(features_scaled)[0, 1]
        with torch.no_grad():
            recon = model_ae(torch.FloatTensor(features_scaled))
            ae_error = torch.mean((torch.FloatTensor(features_scaled) - recon)**2).item()
            
        print(f"\n🛡️ AutoSOC Intelligence Report (Mastery Edition):")
        print(f"Target: {args.indicator}")
        print(f"--------------------------------------------------")
        print(f"Supervised Threat Class: {'ADVANCED ANOMALY' if xgb_prob > 0.8 else 'STANDARD THREAT'}")
        print(f"Threat Probability:      {xgb_prob*100:.2f}%")
        print(f"Neural Discovery Score:  {ae_error:.4f}")
        
        if xgb_prob > 0.8 or ae_error > 0.1:
            print("\n🚨 ALERT: HIGH-PRIORITY STEALTH THREAT DETECTED")
        else:
            print("\n✅ STATUS: STANDARD THREAT (BLOCK VIA FIREWALL)")
            
    except Exception as e: print(f"❌ Error: {e}")

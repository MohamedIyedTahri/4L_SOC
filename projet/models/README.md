# AutoSOC Model Deployment Hub

This directory holds the model-training, inference, and documentation assets for the AutoSOC Intelligence Platform.

## What this folder contains

- `train_and_deploy.py`: end-to-end training and artifact export.
- `inference.py`: command-line scoring entry point for a single indicator.
- `README.md`: deployment overview and usage notes.
- `Methodology.md`: technical explanation of the notebook and feature pipeline.

## Training summary

The current pipeline builds two models from the yearly intelligence dataset:

- An XGBoost classifier for supervised anomaly scoring.
- A compact autoencoder for reconstruction-error based anomaly discovery.

The feature stack is built from a 16-dimensional deep scan:

1. Lexical features: length, entropy, dot count, digit ratio.
2. Streak features: max digit streak, max consonant streak.
3. Ratio features: vowel ratio, consonant ratio, non-alphanumeric ratio.
4. Structural features: special-character count, path depth, source encoding.
5. Shape features: TF-IDF character n-grams reduced with SVD.

## Expected artifacts

The training script exports the assets below and the inference script expects them to live in this directory:

- `xgb_model.json`: serialized XGBoost classifier.
- `autoencoder.pth`: PyTorch autoencoder weights.
- `scaler.pkl`: fitted `StandardScaler` instance.
- `tfidf_vec.pkl`: fitted TF-IDF vectorizer.
- `tfidf_svd.pkl`: fitted SVD projector.
- `feature_names.pkl`: final post-pruning feature order.

## Performance snapshot

- XGBoost classifier accuracy: 99.48%.
- Autoencoder accuracy: 92.40%.
- Dataset size: 162,143 yearly threat indicators.

## Usage

Run the inference script from this directory after the artifacts have been generated:

```bash
python inference.py --indicator "malicious-domain.top"
```

## Important notes

- `train_and_deploy.py` currently expects the yearly CSV to be available at the path hard-coded in the script.
- `inference.py` scores a single raw indicator string and assumes the source-encoding columns used during training are available in the saved feature order.
- The notebook and training script use the same feature engineering logic, so any feature change should be applied consistently in both places.

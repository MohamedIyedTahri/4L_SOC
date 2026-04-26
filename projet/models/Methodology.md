# AutoSOC: Technical Methodology & AI Architecture

This document describes the workflow implemented in the assessment notebook and mirrored by the training/deployment scripts in `projet/models`.

## 1. Problem framing

In AutoSOC, the labels are intentionally operational rather than academic:

- Normal refers to the baseline malicious traffic patterns that are common and predictable.
- Anomaly refers to mathematically unusual indicators that deserve higher priority investigation.

That framing is used to optimize analyst attention toward the least predictable indicators rather than the most common ones.

## 2. End-to-end notebook flow

The notebook follows a strict sequence:

1. Load the yearly intelligence dataset.
2. Generate the 16-dimensional deep-scan feature set.
3. Split the data before vectorizer fitting to avoid leakage.
4. Fit TF-IDF and SVD only on the training split.
5. Combine numeric, source, and text-shape features.
6. Prune correlated features above the 0.90 threshold.
7. Standardize the final matrix.
8. Train XGBoost for supervised scoring.
9. Train the autoencoder for reconstruction-based anomaly detection.
10. Evaluate both models with accuracy, confusion matrix, and ROC-based threshold selection.

## 3. Feature engineering

The feature extractor produces a compact representation from each indicator value:

- Lexical signals: length, entropy, dot count, digit ratio.
- Streak signals: maximum numeric streak and consonant streak.
- Ratio signals: vowel ratio, consonant ratio, non-alphanumeric ratio.
- Structural signals: special-character count and path depth.
- Source encoding: one-hot columns for the observed feed source.
- Shape encoding: character n-grams compressed through TF-IDF plus truncated SVD.

The notebook and training script use the same general feature philosophy, but any implementation changes should be mirrored in both places so the saved artifacts remain compatible with inference.

## 4. Automated pruning

After feature construction, the notebook computes an absolute correlation matrix and removes features whose correlation exceeds 0.90 with earlier columns in the matrix.

This is not a general-purpose dimensionality-reduction method. It is a deterministic pruning step that simplifies the feature space while keeping the final column order stable for export and inference.

## 5. Model training

Two models are trained on the standardized pruned feature matrix:

- XGBoost for supervised classification.
- A compact PyTorch autoencoder for reconstruction error scoring.

The notebook evaluates XGBoost with a standard confusion matrix and classification report. The autoencoder threshold is derived from the ROC curve using the Youden-style $tpr - fpr$ maximum.

## 6. Deployment assumptions

The exported inference stack expects the following assets:

- The fitted scaler.
- The fitted TF-IDF vectorizer.
- The fitted SVD projection.
- The final feature-name ordering after pruning.
- The serialized XGBoost model.
- The PyTorch autoencoder weights.

One current implementation detail is worth noting: the training script contains a hard-coded data path, and the inference script currently uses a fixed source encoding when scoring a raw indicator string. If either of those assumptions changes, the corresponding code and documentation should be updated together.

## 7. Final benchmarks

- XGBoost: 99.48% accuracy.
- Autoencoder: 92.40% accuracy.
- Dataset size: 162,143 indicators.

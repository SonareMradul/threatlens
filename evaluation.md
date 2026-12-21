# ThreatLens model evaluation

Dataset: bundled synthetic generator - 3109 samples (1296 malicious, 1813 benign).

> **Caveat:** the bundled data is synthetic. These numbers show the pipeline works; they do NOT predict real-world accuracy.

## 5-fold cross-validation (mean +/- std)

| Model | Accuracy | Precision | Recall | F1 | ROC AUC |
|---|---|---|---|---|---|
| Random Forest (300 trees, shipped) | 0.946 +/- 0.003 | 0.954 +/- 0.007 | 0.915 +/- 0.009 | 0.934 +/- 0.004 | 0.982 +/- 0.004 |
| Gradient Boosting | 0.951 +/- 0.003 | 0.984 +/- 0.008 | 0.896 +/- 0.008 | 0.938 +/- 0.003 | 0.986 +/- 0.003 |
| Decision Tree | 0.939 +/- 0.007 | 0.938 +/- 0.010 | 0.914 +/- 0.013 | 0.926 +/- 0.008 | 0.955 +/- 0.012 |
| Logistic Regression | 0.934 +/- 0.003 | 0.941 +/- 0.003 | 0.899 +/- 0.007 | 0.919 +/- 0.004 | 0.973 +/- 0.003 |

## Random Forest on a 25% hold-out set

ROC AUC 0.965; false-positive rate 0.031; false-negative rate 0.111.

| | Predicted benign | Predicted malicious |
|---|---|---|
| Actually benign | 440 | 14 |
| Actually malicious | 36 | 288 |

## Permutation importance (F1 drop when a feature is shuffled)

| Feature | F1 drop |
|---|---|
| digit_ratio | 0.2672 |
| suspicious_keyword_count | 0.1872 |
| dot_count | 0.0252 |
| entropy | 0.0185 |
| hyphen_count | 0.0138 |
| tld_length | 0.0118 |
| length | 0.0087 |
| ip_literal_flag | 0.0006 |

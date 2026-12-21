"""Model comparison and evaluation for the ThreatLens classifier.

    python evaluate.py                    # bundled synthetic dataset (demo quality)
    python evaluate.py --csv labelled.csv # real data: columns domain,label (1 = malicious)

Compares the shipped Random Forest against three baselines on the same 8 lexical features using
5-fold stratified cross-validation, then reports a hold-out confusion matrix, an ROC AUC and a
permutation-importance ranking for the Random Forest. Writes evaluation.json and evaluation.md,
which can be pasted into the project report.
"""
import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_validate, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

import train
from ml import FEATURE_NAMES, feature_vector

OUT = Path(__file__).resolve().parent
SCORING = ["accuracy", "precision", "recall", "f1", "roc_auc"]


def models():
    return {
        "Random Forest (300 trees, shipped)": RandomForestClassifier(n_estimators=300, class_weight="balanced", random_state=42, n_jobs=-1),
        "Gradient Boosting": GradientBoostingClassifier(random_state=42),
        "Decision Tree": DecisionTreeClassifier(class_weight="balanced", random_state=42),
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(class_weight="balanced", max_iter=1000)),
    }


def main(csv_path: str | None) -> None:
    rows = train.load_csv(csv_path) if csv_path else train.build_dataset()
    X = np.array([feature_vector(h) for h, _ in rows], dtype=float)
    y = np.array([l for _, l in rows])
    synthetic = csv_path is None
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)

    comparison = {}
    for name, model in models().items():
        res = cross_validate(model, X, y, cv=cv, scoring=SCORING)
        comparison[name] = {m: [round(float(res[f"test_{m}"].mean()), 4), round(float(res[f"test_{m}"].std()), 4)] for m in SCORING}

    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    rf = models()["Random Forest (300 trees, shipped)"].fit(X_tr, y_tr)
    proba = rf.predict_proba(X_te)[:, 1]
    pred = (proba >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_te, pred).ravel()
    perm = permutation_importance(rf, X_te, y_te, scoring="f1", n_repeats=10, random_state=42, n_jobs=1)
    importance = sorted(({"feature": f, "f1_drop": round(float(m), 4), "std": round(float(s), 4)}
                         for f, m, s in zip(FEATURE_NAMES, perm.importances_mean, perm.importances_std)), key=lambda d: -d["f1_drop"])

    report = {"dataset": {"source": csv_path or "bundled synthetic generator", "synthetic": synthetic, "samples": int(len(y)),
                          "malicious": int(y.sum()), "benign": int((y == 0).sum())},
              "cross_validation_5fold": comparison,
              "holdout_random_forest": {"test_samples": int(len(y_te)), "roc_auc": round(float(roc_auc_score(y_te, proba)), 4),
                                        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
                                        "false_positive_rate": round(fp / max(fp + tn, 1), 4),
                                        "false_negative_rate": round(fn / max(fn + tp, 1), 4)},
              "permutation_importance": importance}
    (OUT / "evaluation.json").write_text(json.dumps(report, indent=2))

    md = ["# ThreatLens model evaluation", "",
          f"Dataset: {report['dataset']['source']} - {len(y)} samples ({int(y.sum())} malicious, {int((y == 0).sum())} benign).", ""]
    if synthetic:
        md += ["> **Caveat:** the bundled data is synthetic. These numbers show the pipeline works; they do NOT predict real-world accuracy.", ""]
    md += ["## 5-fold cross-validation (mean +/- std)", "", "| Model | Accuracy | Precision | Recall | F1 | ROC AUC |", "|---|---|---|---|---|---|"]
    for name, r in comparison.items():
        md.append("| " + name + " | " + " | ".join(f"{r[m][0]:.3f} +/- {r[m][1]:.3f}" for m in SCORING) + " |")
    h = report["holdout_random_forest"]
    md += ["", "## Random Forest on a 25% hold-out set", "",
           f"ROC AUC {h['roc_auc']:.3f}; false-positive rate {h['false_positive_rate']:.3f}; false-negative rate {h['false_negative_rate']:.3f}.", "",
           "| | Predicted benign | Predicted malicious |", "|---|---|---|",
           f"| Actually benign | {tn} | {fp} |", f"| Actually malicious | {fn} | {tp} |", "",
           "## Permutation importance (F1 drop when a feature is shuffled)", "", "| Feature | F1 drop |", "|---|---|"]
    md += [f"| {d['feature']} | {d['f1_drop']:.4f} |" for d in importance]
    (OUT / "evaluation.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))
    print("\nWrote evaluation.md and evaluation.json")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", help="labelled CSV with columns domain,label")
    main(ap.parse_args().csv)

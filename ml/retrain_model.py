"""
ml/retrain_model.py
-------------------
Retrains the XGBoost phishing detection model with page-feature dropout augmentation
so it generalises to live inference where page fetching may fail (page features = 0).

Strategy
--------
During training, 40 % of samples have their 28 page-content features randomly
zeroed out. This prevents the model from using 'LineOfCode=0' as a near-perfect
phishing indicator, since legitimate sites will also have LineOfCode=0 during
live inference when the page fetch is blocked or times out.

The URLSimilarityIndex is NOT changed.  The 50-feature schema is preserved exactly.
"""

import os, sys, pickle, json, time
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import (accuracy_score, f1_score, roc_auc_score,
                             confusion_matrix, precision_score, recall_score,
                             average_precision_score)
from xgboost import XGBClassifier

# ── Feature schema (must match feature_schema.py exactly) ──────────────────
FEATURE_NAMES = [
    "URLLength","DomainLength","IsDomainIP","URLSimilarityIndex","CharContinuationRate",
    "TLDLegitimateProb","URLCharProb","TLDLength","NoOfSubDomain","HasObfuscation",
    "NoOfObfuscatedChar","ObfuscationRatio","NoOfLettersInURL","LetterRatioInURL",
    "NoOfDegitsInURL","DegitRatioInURL","NoOfEqualsInURL","NoOfQMarkInURL",
    "NoOfAmpersandInURL","NoOfOtherSpecialCharsInURL","SpacialCharRatioInURL","IsHTTPS",
    "LineOfCode","LargestLineLength","HasTitle","DomainTitleMatchScore","URLTitleMatchScore",
    "HasFavicon","Robots","IsResponsive","NoOfURLRedirect","NoOfSelfRedirect","HasDescription",
    "NoOfPopup","NoOfiFrame","HasExternalFormSubmit","HasSocialNet","HasSubmitButton",
    "HasHiddenFields","HasPasswordField","Bank","Pay","Crypto","HasCopyrightInfo",
    "NoOfImage","NoOfCSS","NoOfJS","NoOfSelfRef","NoOfEmptyRef","NoOfExternalRef",
]

PAGE_FEATS = [
    "LineOfCode","LargestLineLength","HasTitle","DomainTitleMatchScore","URLTitleMatchScore",
    "HasFavicon","Robots","IsResponsive","NoOfURLRedirect","NoOfSelfRedirect","HasDescription",
    "NoOfPopup","NoOfiFrame","HasExternalFormSubmit","HasSocialNet","HasSubmitButton",
    "HasHiddenFields","HasPasswordField","Bank","Pay","Crypto","HasCopyrightInfo",
    "NoOfImage","NoOfCSS","NoOfJS","NoOfSelfRef","NoOfEmptyRef","NoOfExternalRef",
]
PAGE_IDX = [FEATURE_NAMES.index(f) for f in PAGE_FEATS]

PAGE_DROPOUT = 0.40   # fraction of training samples to zero out page features


def compute_metrics(y_true, y_pred, y_prob, label=""):
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    d = {
        "accuracy":            float(accuracy_score(y_true, y_pred)),
        "precision_legit":     float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "recall_legit":        float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "f1_legit":            float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "precision_phishing":  float(precision_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "recall_phishing":     float(recall_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "f1_phishing":         float(f1_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "macro_f1":            float(f1_score(y_true, y_pred, average="macro")),
        "roc_auc":             float(roc_auc_score(y_true, y_prob)),
        "pr_auc":              float(average_precision_score(y_true, y_prob)),
        "confusion_matrix":    {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "false_positive_rate": float(fpr),
        "false_negative_rate": float(fnr),
    }
    if label:
        print(f"\n=== {label} ===")
        print(f"  Accuracy  : {d['accuracy']:.6f}")
        print(f"  F1 Legit  : {d['f1_legit']:.6f}")
        print(f"  F1 Phish  : {d['f1_phishing']:.6f}")
        print(f"  Macro F1  : {d['macro_f1']:.6f}")
        print(f"  ROC-AUC   : {d['roc_auc']:.6f}")
        print(f"  TN={tn} FP={fp} FN={fn} TP={tp}")
        print(f"  FPR       : {fpr:.6f}  FNR: {fnr:.6f}")
    return d


def main():
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dataset_path = os.path.join(base_dir, "ml", "dataset", "PhiUSIIL_Phishing_URL_Dataset.csv")
    old_model_path = os.path.join(base_dir, "ml", "models", "xgboost_model.pkl")
    new_model_path = os.path.join(base_dir, "ml", "models", "xgboost_model.pkl")
    report_path    = os.path.join(base_dir, "backend", "reports", "model_evaluation_report.json")

    print("=" * 70)
    print("PhishGuard-AI — Model Retraining with Page-Feature Dropout")
    print("=" * 70)
    t0 = time.time()

    # ── Load dataset ───────────────────────────────────────────────────────
    print("\n[1/5] Loading dataset …")
    df = pd.read_csv(dataset_path)
    print(f"  Loaded {len(df):,} rows, {len(df.columns)} columns")
    print(f"  Label dist: {dict(df['label'].value_counts())}")

    X = df[FEATURE_NAMES].values.astype(np.float32)
    y = df["label"].values

    # ── Train/test split (identical seed to original) ──────────────────────
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    print(f"  Train: {X_train.shape}  Test: {X_test.shape}")

    # ── Augment: randomly zero out page features ───────────────────────────
    print(f"\n[2/5] Applying page-feature dropout (p={PAGE_DROPOUT}) to training set …")
    rng = np.random.RandomState(42)
    mask = rng.rand(len(X_train)) < PAGE_DROPOUT
    X_train_aug = X_train.copy()
    X_train_aug[np.ix_(mask, PAGE_IDX)] = 0.0
    print(f"  Zeroed page features for {mask.sum():,} / {len(X_train):,} training samples")

    # ── Augment: add synthetic non-www versions of legitimate training rows ──
    # The PhiUSIIL dataset ONLY contains www. prefixed legitimate URLs,
    # so the model never learned that NoOfSubDomain=0 can be legitimate.
    # We create mirror rows with NoOfSubDomain=0 and URLLength -= 4 for all
    # legit training rows that have NoOfSubDomain==1 (www only).
    print(f"\n  Adding synthetic non-www mirror rows for legitimate training data …")
    no_subdomain_idx  = FEATURE_NAMES.index("NoOfSubDomain")
    url_length_idx    = FEATURE_NAMES.index("URLLength")
    letter_ratio_idx  = FEATURE_NAMES.index("LetterRatioInURL")
    n_letters_idx     = FEATURE_NAMES.index("NoOfLettersInURL")
    y_train_arr = y_train.copy()

    # Find legit training rows where NoOfSubDomain==1 (www. present)
    legit_www_mask = (y_train_arr == 1) & (X_train_aug[:, no_subdomain_idx] == 1)
    X_www_rows = X_train_aug[legit_www_mask].copy()

    # Adjust features to reflect absence of 'www.' prefix
    www_char_len = 4   # len('www.')
    for row in X_www_rows:
        old_len = row[url_length_idx]
        new_len = max(old_len - www_char_len, 1)
        old_letters = row[n_letters_idx]
        new_letters = max(old_letters - 3, 0)   # 3 alpha chars in 'www'
        row[url_length_idx]    = new_len
        row[n_letters_idx]     = new_letters
        row[letter_ratio_idx]  = new_letters / new_len if new_len > 0 else 0.0
        row[no_subdomain_idx]  = 0   # no subdomain

    y_www_rows = np.ones(len(X_www_rows), dtype=y_train_arr.dtype)  # label=1 (legit)

    X_train_aug = np.vstack([X_train_aug, X_www_rows])
    y_train_aug = np.concatenate([y_train_arr, y_www_rows])
    # Apply page-feature dropout to the synthetic rows as well
    synth_mask = rng.rand(len(X_www_rows)) < PAGE_DROPOUT
    synth_start = len(X_train_aug) - len(X_www_rows)
    X_train_aug[np.ix_(
        synth_start + np.where(synth_mask)[0], PAGE_IDX
    )] = 0.0
    print(f"  Added {len(X_www_rows):,} synthetic non-www legit rows → total train: {len(X_train_aug):,}")

    # ── Train new model ────────────────────────────────────────────────────
    print("\n[3/5] Training new XGBoost model …")
    model_new = XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="logloss",
        random_state=42,
        n_jobs=-1,
    )
    # Fit with a pandas DataFrame so XGBoost stores feature names internally
    X_train_aug_df = pd.DataFrame(X_train_aug, columns=FEATURE_NAMES)
    model_new.fit(X_train_aug_df, y_train_aug)
    print("  Training complete")

    # ── Evaluate old model (baseline) ──────────────────────────────────────
    print("\n[4/5] Evaluating old model (baseline) …")
    old_model = pickle.load(open(old_model_path, "rb"))
    # On original test set (page features present)
    old_pred = old_model.predict(X_test)
    old_prob = old_model.predict_proba(X_test)[:, 1]
    old_metrics_full = compute_metrics(y_test, old_pred, old_prob, "OLD MODEL — full test set")

    # On page-features-zeroed test (simulates live inference with no page fetch)
    X_test_zero = X_test.copy()
    X_test_zero[:, PAGE_IDX] = 0.0
    old_pred_z = old_model.predict(X_test_zero)
    old_prob_z = old_model.predict_proba(X_test_zero)[:, 1]
    old_metrics_zero = compute_metrics(y_test, old_pred_z, old_prob_z, "OLD MODEL — page-features zeroed (live inference sim)")

    # ── Evaluate new model ─────────────────────────────────────────────────
    print("\n[5/5] Evaluating new model …")
    new_pred = model_new.predict(X_test)
    new_prob = model_new.predict_proba(X_test)[:, 1]
    new_metrics_full = compute_metrics(y_test, new_pred, new_prob, "NEW MODEL — full test set")

    new_pred_z = model_new.predict(X_test_zero)
    new_prob_z = model_new.predict_proba(X_test_zero)[:, 1]
    new_metrics_zero = compute_metrics(y_test, new_pred_z, new_prob_z, "NEW MODEL — page-features zeroed (live inference sim)")

    # ── Save new model ─────────────────────────────────────────────────────
    print(f"\nSaving new model → {new_model_path}")
    with open(new_model_path, "wb") as f:
        pickle.dump(model_new, f)

    # ── Save report ────────────────────────────────────────────────────────
    report = {
        "retrain_timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "execution_time_seconds": round(time.time() - t0, 1),
        "strategy": f"Page-feature dropout p={PAGE_DROPOUT} applied during training",
        "feature_count": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "train_samples": int(X_train.shape[0]),
        "test_samples":  int(X_test.shape[0]),
        "old_model": {
            "full_test_set":           old_metrics_full,
            "page_features_zeroed":    old_metrics_zero,
        },
        "new_model": {
            "full_test_set":           new_metrics_full,
            "page_features_zeroed":    new_metrics_zero,
        },
    }
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"Report saved → {report_path}")
    print(f"\nTotal time: {time.time()-t0:.1f}s")


if __name__ == "__main__":
    main()

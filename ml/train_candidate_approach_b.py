"""
ml/train_candidate_approach_b.py
--------------------------------
Approach B Candidate Pipeline (48 features: excludes URLSimilarityIndex and URLCharProb).

Preserves the production 50-feature model (ml/models/xgboost_model.pkl) and production
evaluation report (backend/reports/model_evaluation_report.json).

Steps:
1. Load PhiUSIIL_Phishing_URL_Dataset.csv (utf-8-sig) and deduplicate normalized URLs.
2. Recompute the 20 retained URL-string features using the live extractor
   (_extract_url_features) with zero network calls, retaining the 28 CSV page features.
3. Also compute the 50-feature live-extracted matrix on the test sets so the
   production 50-feature baseline can be compared apples-to-apples on identical URLs.
4. Primary evaluation: domain-disjoint GroupShuffleSplit on PSL registered domain
   (verified domain overlap == 0).
5. Secondary evaluation: stratified 80/20 random split benchmark.
6. Apply page-feature dropout (p=0.40) ONLY to training data.
7. Verify class mapping [0 = Phishing, 1 = Legitimate] and report Macro-F1, ROC-AUC,
   PR-AUC, FPR, and FNR for both full and page-features-zeroed test sets.
8. Save candidate artifacts separately:
   - ml/models/candidate_xgboost_48.pkl
   - ml/models/candidate_feature_names_48.json
   - backend/reports/candidate_evaluation_report.json
"""

import json
import os
import pickle
import sys
import time
from typing import Dict, List

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from xgboost import XGBClassifier

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from services.feature_schema import FEATURE_NAMES as PROD_FEATURE_NAMES  # noqa: E402
from services.url_feature_extractor import _extract_url_features  # noqa: E402

EXCLUDED_FEATURES = {"URLSimilarityIndex", "URLCharProb"}
CANDIDATE_FEATURE_NAMES: List[str] = [
    f for f in PROD_FEATURE_NAMES if f not in EXCLUDED_FEATURES
]
assert len(PROD_FEATURE_NAMES) == 50
assert len(CANDIDATE_FEATURE_NAMES) == 48

PAGE_FEATS: List[str] = [
    "LineOfCode", "LargestLineLength", "HasTitle", "DomainTitleMatchScore",
    "URLTitleMatchScore", "HasFavicon", "Robots", "IsResponsive",
    "NoOfURLRedirect", "NoOfSelfRedirect", "HasDescription", "NoOfPopup",
    "NoOfiFrame", "HasExternalFormSubmit", "HasSocialNet", "HasSubmitButton",
    "HasHiddenFields", "HasPasswordField", "Bank", "Pay", "Crypto",
    "HasCopyrightInfo", "NoOfImage", "NoOfCSS", "NoOfJS", "NoOfSelfRef",
    "NoOfEmptyRef", "NoOfExternalRef",
]
URL_FEATS_CANDIDATE: List[str] = [
    f for f in CANDIDATE_FEATURE_NAMES if f not in PAGE_FEATS
]
assert len(PAGE_FEATS) == 28
assert len(URL_FEATS_CANDIDATE) == 20

PAGE_DROPOUT = 0.40
RANDOM_STATE = 42


def normalize_url(url: str) -> str:
    if not isinstance(url, str):
        return ""
    u = url.strip().lower()
    if u.startswith("https://"):
        u = u[8:]
    elif u.startswith("http://"):
        u = u[7:]
    return u.rstrip("/")


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob_legit: np.ndarray) -> Dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_legit": float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "recall_legit": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "f1_legit": float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "precision_phishing": float(precision_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "recall_phishing": float(recall_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "f1_phishing": float(f1_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro")),
        "roc_auc": float(roc_auc_score(y_true, y_prob_legit)),
        "pr_auc": float(average_precision_score(y_true, y_prob_legit)),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "fpr": fpr,
        "fnr": fnr,
    }


def build_xgb() -> XGBClassifier:
    return XGBClassifier(
        n_estimators=300,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="logloss",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )


def apply_training_dropout(
    X_train: np.ndarray, page_indices: List[int], seed: int = RANDOM_STATE
) -> np.ndarray:
    rng = np.random.RandomState(seed)
    mask = rng.rand(len(X_train)) < PAGE_DROPOUT
    X_aug = X_train.copy()
    X_aug[np.ix_(mask, page_indices)] = 0.0
    return X_aug


def evaluate_model_pair(
    model,
    X_test: np.ndarray,
    y_test: np.ndarray,
    page_indices: List[int],
) -> Dict:
    assert list(model.classes_) == [0, 1], f"Unexpected class order: {model.classes_}"

    pred_full = model.predict(X_test)
    prob_full = model.predict_proba(X_test)[:, 1]
    full_metrics = compute_metrics(y_test, pred_full, prob_full)

    X_zero = X_test.copy()
    X_zero[:, page_indices] = 0.0
    pred_zero = model.predict(X_zero)
    prob_zero = model.predict_proba(X_zero)[:, 1]
    zero_metrics = compute_metrics(y_test, pred_zero, prob_zero)

    return {
        "full_test_set": full_metrics,
        "page_features_zeroed": zero_metrics,
    }


def main():
    t0 = time.time()
    dataset_path = os.path.join(BASE_DIR, "ml", "dataset", "PhiUSIIL_Phishing_URL_Dataset.csv")
    prod_model_path = os.path.join(BASE_DIR, "ml", "models", "xgboost_model.pkl")

    cand_model_path = os.path.join(BASE_DIR, "ml", "models", "candidate_xgboost_48.pkl")
    cand_features_path = os.path.join(BASE_DIR, "ml", "models", "candidate_feature_names_48.json")
    cand_report_path = os.path.join(BASE_DIR, "backend", "reports", "candidate_evaluation_report.json")

    print("=" * 72)
    print("PhishGuard-AI — Approach B Candidate Pipeline (48 Features)")
    print("=" * 72)

    # 1. Load & deduplicate normalized URLs
    print("\n[1/6] Loading and deduplicating dataset...")
    df_raw = pd.read_csv(dataset_path, encoding="utf-8-sig")
    raw_rows = len(df_raw)
    df_raw["norm_url"] = df_raw["URL"].apply(normalize_url)
    df = df_raw.drop_duplicates(subset=["norm_url"], keep="first").reset_index(drop=True)
    dedup_rows = len(df)
    print(f"  Raw rows: {raw_rows:,} -> Deduplicated rows: {dedup_rows:,} (removed {raw_rows - dedup_rows:,})")

    # 2. Recompute URL-string features using live extractor (zero network calls)
    print("\n[2/6] Recomputing 20 URL features (and 2 excluded for baseline) via live extractor...")
    all_url_feats = [f for f in PROD_FEATURE_NAMES if f not in PAGE_FEATS]
    recomputed_rows = []
    reg_domains: List[str] = []

    for i, url in enumerate(df["URL"]):
        try:
            feats = _extract_url_features(str(url))
        except Exception:
            feats = _extract_url_features("http://invalid.local")
        recomputed_rows.append([float(feats[k]) for k in all_url_feats])
        reg_domains.append(str(feats.get("_registered_domain", "unknown")))
        if (i + 1) % 50000 == 0:
            print(f"  Processed {i + 1:,} / {dedup_rows:,} URLs ({time.time() - t0:.1f}s)")

    url_df = pd.DataFrame(recomputed_rows, columns=all_url_feats)
    page_df = df[PAGE_FEATS].astype(np.float32)
    csv_url_df = df[[f for f in PROD_FEATURE_NAMES if f not in PAGE_FEATS]].astype(np.float32)

    # Assemble live-extracted 50-feature matrix (for apples-to-apples baseline eval),
    # CSV 50-feature matrix (for offline CSV baseline eval), and 48-feature candidate matrix.
    X_50_live_df = pd.concat([url_df, page_df], axis=1)[PROD_FEATURE_NAMES].astype(np.float32)
    X_50_csv_df = pd.concat([csv_url_df, page_df], axis=1)[PROD_FEATURE_NAMES].astype(np.float32)
    X_48_cand_df = X_50_live_df[CANDIDATE_FEATURE_NAMES].astype(np.float32)

    X_50_live = X_50_live_df.values
    X_50_csv = X_50_csv_df.values
    X_48_cand = X_48_cand_df.values
    y = df["label"].values.astype(int)
    groups = np.array(reg_domains)

    prod_page_idx = [PROD_FEATURE_NAMES.index(f) for f in PAGE_FEATS]
    cand_page_idx = [CANDIDATE_FEATURE_NAMES.index(f) for f in PAGE_FEATS]

    # Load existing production model (read-only)
    with open(prod_model_path, "rb") as f:
        prod_model = pickle.load(f)
    assert list(prod_model.classes_) == [0, 1], f"Unexpected prod classes: {prod_model.classes_}"

    # 3. Primary split: Domain-disjoint GroupShuffleSplit
    print("\n[3/6] Creating domain-disjoint split (GroupShuffleSplit on reg_domain)...")
    gss = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=RANDOM_STATE)
    dd_train_idx, dd_test_idx = next(gss.split(X_48_cand, y, groups=groups))
    dd_domain_overlap = len(set(groups[dd_train_idx]) & set(groups[dd_test_idx]))
    assert dd_domain_overlap == 0, f"Domain overlap must be 0, got {dd_domain_overlap}"
    print(f"  Train: {len(dd_train_idx):,} | Test: {len(dd_test_idx):,} | Domain overlap: {dd_domain_overlap}")

    # 4. Secondary split: Stratified random split
    print("\n[4/6] Creating secondary stratified random split...")
    indices = np.arange(dedup_rows)
    st_train_idx, st_test_idx = train_test_split(
        indices, test_size=0.20, random_state=RANDOM_STATE, stratify=y
    )
    st_domain_overlap = len(set(groups[st_train_idx]) & set(groups[st_test_idx]))
    print(f"  Train: {len(st_train_idx):,} | Test: {len(st_test_idx):,} | Domain overlap: {st_domain_overlap:,}")

    # 5. Train candidate (48 features) on domain-disjoint training data with page dropout
    print(f"\n[5/6] Training 48-feature candidate on domain-disjoint train (page dropout p={PAGE_DROPOUT})...")
    X_dd_train_aug = apply_training_dropout(X_48_cand[dd_train_idx], cand_page_idx)
    cand_model_dd = build_xgb()
    cand_model_dd.fit(pd.DataFrame(X_dd_train_aug, columns=CANDIDATE_FEATURE_NAMES), y[dd_train_idx])
    assert list(cand_model_dd.classes_) == [0, 1]

    # Secondary benchmark model trained on stratified train split (for fair stratified comparison)
    X_st_train_aug = apply_training_dropout(X_48_cand[st_train_idx], cand_page_idx)
    cand_model_st = build_xgb()
    cand_model_st.fit(pd.DataFrame(X_st_train_aug, columns=CANDIDATE_FEATURE_NAMES), y[st_train_idx])
    assert list(cand_model_st.classes_) == [0, 1]

    # 6. Evaluate Baseline vs Candidate on comparable sets
    print("\n[6/6] Evaluating baseline vs candidate...")
    dd_baseline_live = evaluate_model_pair(prod_model, X_50_live[dd_test_idx], y[dd_test_idx], prod_page_idx)
    dd_baseline_csv = evaluate_model_pair(prod_model, X_50_csv[dd_test_idx], y[dd_test_idx], prod_page_idx)
    dd_candidate = evaluate_model_pair(cand_model_dd, X_48_cand[dd_test_idx], y[dd_test_idx], cand_page_idx)

    st_baseline_live = evaluate_model_pair(prod_model, X_50_live[st_test_idx], y[st_test_idx], prod_page_idx)
    st_baseline_csv = evaluate_model_pair(prod_model, X_50_csv[st_test_idx], y[st_test_idx], prod_page_idx)
    st_candidate = evaluate_model_pair(cand_model_st, X_48_cand[st_test_idx], y[st_test_idx], cand_page_idx)

    # Save candidate artifacts separately
    with open(cand_model_path, "wb") as f:
        pickle.dump(cand_model_dd, f)
    with open(cand_features_path, "w") as f:
        json.dump(
            {
                "feature_count": len(CANDIDATE_FEATURE_NAMES),
                "excluded_features": sorted(EXCLUDED_FEATURES),
                "class_mapping": {"0": "Phishing", "1": "Legitimate"},
                "feature_names": CANDIDATE_FEATURE_NAMES,
            },
            f,
            indent=2,
        )

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "execution_time_seconds": round(time.time() - t0, 1),
        "approach": "Approach B: Remove URLSimilarityIndex & URLCharProb, recompute 20 URL features via live extractor, retain 28 page features",
        "class_mapping": {"0": "Phishing", "1": "Legitimate"},
        "candidate_classes_": [int(c) for c in cand_model_dd.classes_],
        "baseline_classes_": [int(c) for c in prod_model.classes_],
        "candidate_feature_count": len(CANDIDATE_FEATURE_NAMES),
        "excluded_features": sorted(EXCLUDED_FEATURES),
        "candidate_feature_names": CANDIDATE_FEATURE_NAMES,
        "dataset": {
            "raw_rows": raw_rows,
            "deduplicated_rows": dedup_rows,
            "removed_duplicate_urls": raw_rows - dedup_rows,
            "unique_registered_domains": int(len(set(groups))),
            "label_distribution_dedup": {
                "phishing_0": int((y == 0).sum()),
                "legitimate_1": int((y == 1).sum()),
            },
        },
        "training_augmentation": {
            "page_feature_dropout": PAGE_DROPOUT,
            "applied_to": "training_split_only",
        },
        "domain_disjoint_evaluation": {
            "train_samples": int(len(dd_train_idx)),
            "test_samples": int(len(dd_test_idx)),
            "verified_domain_overlap": int(dd_domain_overlap),
            "baseline_50_live_extracted": dd_baseline_live,
            "baseline_50_csv_features": dd_baseline_csv,
            "candidate_48_approach_b": dd_candidate,
        },
        "stratified_secondary_benchmark": {
            "train_samples": int(len(st_train_idx)),
            "test_samples": int(len(st_test_idx)),
            "domain_overlap_count": int(st_domain_overlap),
            "baseline_50_live_extracted": st_baseline_live,
            "baseline_50_csv_features": st_baseline_csv,
            "candidate_48_approach_b": st_candidate,
        },
        "artifacts": {
            "candidate_model": "ml/models/candidate_xgboost_48.pkl",
            "candidate_features": "ml/models/candidate_feature_names_48.json",
            "candidate_report": "backend/reports/candidate_evaluation_report.json",
            "production_model_preserved": "ml/models/xgboost_model.pkl",
        },
    }

    os.makedirs(os.path.dirname(cand_report_path), exist_ok=True)
    with open(cand_report_path, "w") as f:
        json.dump(report, f, indent=2)

    print(f"\nSaved candidate model  -> {cand_model_path}")
    print(f"Saved feature schema   -> {cand_features_path}")
    print(f"Saved evaluation report-> {cand_report_path}")
    print(f"Completed in {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()


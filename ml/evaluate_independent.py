"""
ml/evaluate_independent.py
--------------------------
Offline, URL-only independent evaluation harness comparing:
- Production 50-feature model (ml/models/xgboost_model.pkl)
- Candidate 48-feature model  (ml/models/candidate_xgboost_48.pkl)

Guarantees:
- Never fetches or opens phishing/suspicious URLs (offline _extract_url_features only;
  all 28 page features are set to 0.0).
- Evaluates Benchmark A (unseen-domain, zero PhiUSIIL overlap),
  Benchmark B (known-legitimate-domain diagnostic), and
  Benchmark C (URL-only stress-test across all manifest samples).
- Explicitly documents TLDLegitimateProb as a dataset-derived feature with leakage
  limitation.
- Never fabricates results when the manifest is empty.
"""

import argparse
import json
import os
import pickle
import sys
import time
from typing import Any, Dict, List, Optional, Set, Tuple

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

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from services.feature_schema import FEATURE_NAMES as PROD_FEATURE_NAMES  # noqa: E402
from services.url_feature_extractor import (  # noqa: E402
    _extract_url_features,
    extract_registered_domain,
)

PAGE_FEATS = {
    "LineOfCode", "LargestLineLength", "HasTitle", "DomainTitleMatchScore",
    "URLTitleMatchScore", "HasFavicon", "Robots", "IsResponsive",
    "NoOfURLRedirect", "NoOfSelfRedirect", "HasDescription", "NoOfPopup",
    "NoOfiFrame", "HasExternalFormSubmit", "HasSocialNet", "HasSubmitButton",
    "HasHiddenFields", "HasPasswordField", "Bank", "Pay", "Crypto",
    "HasCopyrightInfo", "NoOfImage", "NoOfCSS", "NoOfJS", "NoOfSelfRef",
    "NoOfEmptyRef", "NoOfExternalRef",
}


def normalize_url(url: str) -> str:
    if not isinstance(url, str):
        return ""
    u = url.strip().lower()
    if u.startswith("https://"):
        u = u[8:]
    elif u.startswith("http://"):
        u = u[7:]
    return u.rstrip("/")


def compute_classification_metrics(
    y_true: np.ndarray, y_pred: np.ndarray, y_prob_legit: np.ndarray
) -> Dict[str, Any]:
    if len(y_true) == 0:
        return {"sample_count": 0, "status": "no_samples"}

    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = cm.ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else None
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else None

    unique_classes = set(np.unique(y_true).tolist())
    both_classes = unique_classes == {0, 1}

    return {
        "sample_count": int(len(y_true)),
        "class_counts": {
            "phishing_0": int((y_true == 0).sum()),
            "legitimate_1": int((y_true == 1).sum()),
        },
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_legit": float(precision_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "recall_legit": float(recall_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "f1_legit": float(f1_score(y_true, y_pred, pos_label=1, zero_division=0)),
        "precision_phishing": float(precision_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "recall_phishing": float(recall_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "f1_phishing": float(f1_score(y_true, y_pred, pos_label=0, zero_division=0)),
        "macro_f1": float(f1_score(y_true, y_pred, average="macro", zero_division=0)),
        "fpr": fpr,
        "fnr": fnr,
        "roc_auc": float(roc_auc_score(y_true, y_prob_legit)) if both_classes else None,
        "pr_auc": float(average_precision_score(y_true, y_prob_legit)) if both_classes else None,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def extract_offline_url_only_matrix(
    urls: List[str], feature_names: List[str]
) -> pd.DataFrame:
    """Extract URL-only features offline (zero network calls; page features = 0.0)."""
    rows = []
    for url in urls:
        feats = _extract_url_features(url)
        row = []
        for k in feature_names:
            row.append(0.0 if k in PAGE_FEATS else float(feats[k]))
        rows.append(row)
    return pd.DataFrame(rows, columns=feature_names, dtype=np.float32)


def score_subset(
    df_sub: pd.DataFrame,
    prod_model,
    cand_model,
    cand_feature_names: List[str],
) -> Dict[str, Any]:
    if len(df_sub) == 0:
        return {"sample_count": 0, "status": "no_samples", "per_slice": {}}

    urls = df_sub["url"].astype(str).tolist()
    y_true = df_sub["label"].astype(int).values

    X_50 = extract_offline_url_only_matrix(urls, PROD_FEATURE_NAMES)
    X_48 = X_50[cand_feature_names]

    prod_pred = prod_model.predict(X_50.values)
    prod_prob = prod_model.predict_proba(X_50.values)[:, 1]

    cand_pred = cand_model.predict(X_48)
    cand_prob = cand_model.predict_proba(X_48)[:, 1]

    per_slice: Dict[str, Any] = {}
    for slice_tag, idx in df_sub.groupby("slice_tag").groups.items():
        pos_idx = [df_sub.index.get_loc(i) for i in idx]
        per_slice[str(slice_tag)] = {
            "production_50": compute_classification_metrics(
                y_true[pos_idx], prod_pred[pos_idx], prod_prob[pos_idx]
            ),
            "candidate_48": compute_classification_metrics(
                y_true[pos_idx], cand_pred[pos_idx], cand_prob[pos_idx]
            ),
        }

    return {
        "sample_count": int(len(df_sub)),
        "production_50": compute_classification_metrics(y_true, prod_pred, prod_prob),
        "candidate_48": compute_classification_metrics(y_true, cand_pred, cand_prob),
        "per_slice": per_slice,
    }


def evaluate_manifest(
    manifest_df: pd.DataFrame,
    prod_model,
    cand_model,
    cand_feature_names: List[str],
    phiusiil_norm_urls: Optional[Set[str]] = None,
    phiusiil_reg_domains: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    assert list(prod_model.classes_) == [0, 1], "Production class mapping must be [0, 1]"
    assert list(cand_model.classes_) == [0, 1], "Candidate class mapping must be [0, 1]"

    benchmark_a_df = manifest_df[
        manifest_df["benchmark_group"] == "unseen_domain_benchmark"
    ].copy()
    benchmark_b_df = manifest_df[
        manifest_df["benchmark_group"] == "known_legitimate_domain_diagnostic"
    ].copy()

    # Verify zero overlap for Benchmark A if PhiUSIIL sets are provided
    overlap_info: Dict[str, Any] = {
        "verified_against_phiusiil": phiusiil_norm_urls is not None and phiusiil_reg_domains is not None,
        "benchmark_a_url_overlap": 0,
        "benchmark_a_domain_overlap": 0,
    }
    if phiusiil_norm_urls is not None and phiusiil_reg_domains is not None and len(benchmark_a_df) > 0:
        a_urls = {normalize_url(u) for u in benchmark_a_df["url"].astype(str)}
        a_domains = {extract_registered_domain(u) for u in benchmark_a_df["url"].astype(str)}
        url_overlap = len(a_urls & phiusiil_norm_urls)
        dom_overlap = len(a_domains & phiusiil_reg_domains)
        overlap_info["benchmark_a_url_overlap"] = url_overlap
        overlap_info["benchmark_a_domain_overlap"] = dom_overlap
        if url_overlap > 0 or dom_overlap > 0:
            raise ValueError(
                f"Benchmark A overlap violation: url_overlap={url_overlap}, domain_overlap={dom_overlap}"
            )

    has_samples = len(manifest_df) > 0
    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "status": "completed" if has_samples else "awaiting_external_snapshots",
        "can_support_generalization_claim": bool(
            has_samples
            and len(benchmark_a_df) > 0
            and overlap_info["benchmark_a_url_overlap"] == 0
            and overlap_info["benchmark_a_domain_overlap"] == 0
        ),
        "missing_data_reason": (
            None
            if has_samples
            else "No verified external labelled snapshots were available locally; manifest is empty and no URLs were fabricated."
        ),
        "evaluation_mode": "offline_url_only_page_features_zeroed",
        "class_mapping": {"0": "Phishing", "1": "Legitimate"},
        "leakage_disclosures": [
            {
                "feature": "TLDLegitimateProb",
                "status": "dataset_derived_feature",
                "detail": (
                    "_TLD_LEGIT_PROB in backend/services/url_feature_extractor.py was derived from "
                    "the full PhiUSIIL dataset label distribution. This introduces dataset-prior "
                    "leakage into PhiUSIIL splits; independent external benchmarks mitigate this "
                    "only for unseen domains, and future training should fit TLD probabilities "
                    "strictly inside training folds or use an unsupervised external prior."
                ),
            }
        ],
        "phiusiil_overlap_verification": overlap_info,
        "benchmarks": {
            "A_unseen_domain_benchmark": score_subset(
                benchmark_a_df, prod_model, cand_model, cand_feature_names
            ),
            "B_known_legitimate_domain_diagnostic": score_subset(
                benchmark_b_df, prod_model, cand_model, cand_feature_names
            ),
            "C_url_only_stress_test": score_subset(
                manifest_df, prod_model, cand_model, cand_feature_names
            ),
        },
    }


def main():
    parser = argparse.ArgumentParser(description="Run offline URL-only independent evaluation.")
    parser.add_argument(
        "--manifest",
        default=os.path.join(BASE_DIR, "ml", "dataset", "independent_eval_manifest.csv"),
    )
    parser.add_argument(
        "--report",
        default=os.path.join(BASE_DIR, "backend", "reports", "independent_evaluation_report.json"),
    )
    args = parser.parse_args()

    prod_model_path = os.path.join(BASE_DIR, "ml", "models", "xgboost_model.pkl")
    cand_model_path = os.path.join(BASE_DIR, "ml", "models", "candidate_xgboost_48.pkl")
    cand_feats_path = os.path.join(BASE_DIR, "ml", "models", "candidate_feature_names_48.json")
    phiusiil_path = os.path.join(BASE_DIR, "ml", "dataset", "PhiUSIIL_Phishing_URL_Dataset.csv")

    with open(prod_model_path, "rb") as f:
        prod_model = pickle.load(f)
    with open(cand_model_path, "rb") as f:
        cand_model = pickle.load(f)
    with open(cand_feats_path, "r", encoding="utf-8") as f:
        cand_feature_names = json.load(f)["feature_names"]

    manifest_df = pd.read_csv(args.manifest, encoding="utf-8")

    phiusiil_urls: Optional[Set[str]] = None
    phiusiil_domains: Optional[Set[str]] = None
    if len(manifest_df) > 0 and os.path.exists(phiusiil_path):
        df_p = pd.read_csv(phiusiil_path, encoding="utf-8-sig", usecols=["URL"])
        phiusiil_urls = {normalize_url(u) for u in df_p["URL"].dropna().astype(str)}
        phiusiil_domains = {extract_registered_domain(u) for u in df_p["URL"].dropna().astype(str)}
    elif os.path.exists(phiusiil_path):
        phiusiil_urls = set()
        phiusiil_domains = set()

    report = evaluate_manifest(
        manifest_df=manifest_df,
        prod_model=prod_model,
        cand_model=cand_model,
        cand_feature_names=cand_feature_names,
        phiusiil_norm_urls=phiusiil_urls,
        phiusiil_reg_domains=phiusiil_domains,
    )

    os.makedirs(os.path.dirname(args.report), exist_ok=True)
    with open(args.report, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"Independent evaluation report written -> {args.report} (status={report['status']})")


if __name__ == "__main__":
    main()


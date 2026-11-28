"""
backend/tests/test_independent_eval.py
--------------------------------------
Tests for the independent evaluation framework:
1. Validation rejects ambiguous/unverified/Tranco-only labels.
2. Overlap guard enforces zero PhiUSIIL URL & domain overlap for Benchmark A,
   and separates known-legitimate overlapping domains into Benchmark B.
3. Frozen manifest protection refuses overwrite without --allow-overwrite.
4. evaluate_manifest() computes confusion matrix, Precision/Recall/F1, Macro-F1,
   FPR, FNR, ROC-AUC, PR-AUC, per-slice metrics, and omits ROC-AUC/PR-AUC on
   single-class slices, using offline URL-only extraction.
5. Generated manifest and report exist, document TLDLegitimateProb leakage, and
   honestly report awaiting_external_snapshots when no snapshots are present.
6. Both production (50) and candidate (48) models remain untouched.
"""

import csv
import json
import os
import pickle
import sys

import pandas as pd
import pytest

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ML_DIR = os.path.join(BASE_DIR, "ml")
if ML_DIR not in sys.path:
    sys.path.insert(0, ML_DIR)

from build_independent_eval_set import (  # noqa: E402
    MANIFEST_COLUMNS,
    build_manifest,
    validate_candidate_row,
)
from evaluate_independent import evaluate_manifest  # noqa: E402

MANIFEST_PATH = os.path.join(BASE_DIR, "ml", "dataset", "independent_eval_manifest.csv")
REPORT_PATH = os.path.join(BASE_DIR, "backend", "reports", "independent_evaluation_report.json")
PROD_MODEL_PATH = os.path.join(BASE_DIR, "ml", "models", "xgboost_model.pkl")
CAND_MODEL_PATH = os.path.join(BASE_DIR, "ml", "models", "candidate_xgboost_48.pkl")
CAND_FEATURES_PATH = os.path.join(BASE_DIR, "ml", "models", "candidate_feature_names_48.json")


class TestIndependentEvalValidation:
    def test_rejects_tranco_popularity_only_and_ambiguous_labels(self):
        bad_rows = [
            {
                "url": "https://example.org",
                "label": "1",
                "slice_tag": "legit_bare_domain",
                "source": "tranco",
                "snapshot_id": "tranco-2026-11-28",
                "verification_date": "2026-11-28",
                "label_verification_method": "tranco_popularity_only",
            },
            {
                "url": "https://ambig.org",
                "label": "2",
                "slice_tag": "legit_bare_domain",
                "source": "manual",
                "snapshot_id": "snap-1",
                "verification_date": "2026-11-28",
                "label_verification_method": "manual_review",
            },
            {
                "url": "https://missing-date.org",
                "label": "0",
                "slice_tag": "phish_https",
                "source": "phishtank",
                "snapshot_id": "pt-1",
                "verification_date": "",
                "label_verification_method": "community_verified",
            },
        ]
        for row in bad_rows:
            ok, _ = validate_candidate_row(row)
            assert ok is False

    def test_overlap_separation_benchmark_a_vs_b(self):
        phiusiil_urls = {"www.google.com"}
        phiusiil_domains = {"google.com"}

        rows = [
            {
                "url": "https://unseen-legit-xyz.org",
                "label": "1",
                "slice_tag": "legit_bare_domain",
                "source": "curated_verified",
                "snapshot_id": "s1",
                "verification_date": "2026-11-28",
                "label_verification_method": "manual_domain_verification",
            },
            {
                "url": "https://mail.google.com",
                "label": "1",
                "slice_tag": "legit_non_www_subdomain",
                "source": "curated_verified",
                "snapshot_id": "s1",
                "verification_date": "2026-11-28",
                "label_verification_method": "manual_domain_verification",
            },
            {
                "url": "https://phish.google.com",
                "label": "0",
                "slice_tag": "phish_https",
                "source": "phishtank",
                "snapshot_id": "pt1",
                "verification_date": "2026-11-28",
                "label_verification_method": "phishtank_verified_valid",
            },
        ]
        accepted, rejected = build_manifest(rows, phiusiil_urls, phiusiil_domains)
        assert len(accepted) == 2
        by_url = {r["url"]: r for r in accepted}
        assert by_url["https://unseen-legit-xyz.org"]["benchmark_group"] == "unseen_domain_benchmark"
        assert by_url["https://mail.google.com"]["benchmark_group"] == "known_legitimate_domain_diagnostic"
        assert len(rejected) == 1
        assert rejected[0]["reason"] == "overlaps_phiusiil_unseen_disallowed"


class TestIndependentEvaluationHarness:
    def test_evaluate_manifest_with_in_memory_fixture(self):
        with open(PROD_MODEL_PATH, "rb") as f:
            prod = pickle.load(f)
        with open(CAND_MODEL_PATH, "rb") as f:
            cand = pickle.load(f)
        with open(CAND_FEATURES_PATH, "r", encoding="utf-8") as f:
            cand_feats = json.load(f)["feature_names"]

        fixture_df = pd.DataFrame(
            [
                {
                    "url": "https://unseen-legit-alpha.example",
                    "label": 1,
                    "benchmark_group": "unseen_domain_benchmark",
                    "slice_tag": "legit_bare_domain",
                    "source": "unit_fixture",
                    "snapshot_id": "fix-1",
                    "verification_date": "2026-11-28",
                    "label_verification_method": "unit_test",
                },
                {
                    "url": "https://login-verify.unseen-phish-beta.example/auth",
                    "label": 0,
                    "benchmark_group": "unseen_domain_benchmark",
                    "slice_tag": "phish_https",
                    "source": "unit_fixture",
                    "snapshot_id": "fix-1",
                    "verification_date": "2026-11-28",
                    "label_verification_method": "unit_test",
                },
                {
                    "url": "https://mail.google.com",
                    "label": 1,
                    "benchmark_group": "known_legitimate_domain_diagnostic",
                    "slice_tag": "legit_non_www_subdomain",
                    "source": "unit_fixture",
                    "snapshot_id": "fix-1",
                    "verification_date": "2026-11-28",
                    "label_verification_method": "unit_test",
                },
            ]
        )

        report = evaluate_manifest(
            manifest_df=fixture_df,
            prod_model=prod,
            cand_model=cand,
            cand_feature_names=cand_feats,
            phiusiil_norm_urls={"www.google.com"},
            phiusiil_reg_domains={"google.com"},
        )
        assert report["status"] == "completed"
        assert report["phiusiil_overlap_verification"]["benchmark_a_domain_overlap"] == 0
        bench_a = report["benchmarks"]["A_unseen_domain_benchmark"]
        assert bench_a["sample_count"] == 2
        assert bench_a["production_50"]["roc_auc"] is not None
        assert bench_a["candidate_48"]["roc_auc"] is not None
        # Single-class slice must omit ROC-AUC/PR-AUC
        assert bench_a["per_slice"]["legit_bare_domain"]["production_50"]["roc_auc"] is None
        assert report["benchmarks"]["B_known_legitimate_domain_diagnostic"]["sample_count"] == 1
        assert report["benchmarks"]["C_url_only_stress_test"]["sample_count"] == 3


class TestGeneratedArtifactsAndPreservation:
    def test_manifest_and_report_files_exist_and_honestly_report_status(self):
        assert os.path.exists(MANIFEST_PATH)
        assert os.path.exists(REPORT_PATH)

        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            assert reader.fieldnames == MANIFEST_COLUMNS
            rows = list(reader)

        with open(REPORT_PATH, "r", encoding="utf-8") as f:
            report = json.load(f)

        disclosures = [d["feature"] for d in report.get("leakage_disclosures", [])]
        assert "TLDLegitimateProb" in disclosures

        if len(rows) == 0:
            assert report["status"] == "awaiting_external_snapshots"
            assert report["can_support_generalization_claim"] is False

    def test_models_remain_untouched(self):
        with open(PROD_MODEL_PATH, "rb") as f:
            prod = pickle.load(f)
        with open(CAND_MODEL_PATH, "rb") as f:
            cand = pickle.load(f)
        assert prod.n_features_in_ == 50
        assert cand.n_features_in_ == 48
        assert list(prod.classes_) == [0, 1]
        assert list(cand.classes_) == [0, 1]

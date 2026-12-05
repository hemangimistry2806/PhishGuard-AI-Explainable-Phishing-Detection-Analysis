"""
backend/tests/test_candidate_approach_b.py
------------------------------------------
Verification tests for the Approach B (48-feature) candidate artifacts and
preservation of the 50-feature production model.
"""

import json
import os
import pickle

import pandas as pd

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PROD_MODEL_PATH = os.path.join(BASE_DIR, "ml", "models", "xgboost_model.pkl")
CAND_MODEL_PATH = os.path.join(BASE_DIR, "ml", "models", "candidate_xgboost_48.pkl")
CAND_FEATURES_PATH = os.path.join(BASE_DIR, "ml", "models", "candidate_feature_names_48.json")
CAND_REPORT_PATH = os.path.join(BASE_DIR, "backend", "reports", "candidate_evaluation_report.json")


class TestCandidateApproachBArtifacts:
    def test_production_model_preserved_50_features(self):
        with open(PROD_MODEL_PATH, "rb") as f:
            prod = pickle.load(f)
        assert list(prod.classes_) == [0, 1]
        assert prod.n_features_in_ == 50

    def test_candidate_model_48_features_and_class_mapping(self):
        with open(CAND_MODEL_PATH, "rb") as f:
            cand = pickle.load(f)
        with open(CAND_FEATURES_PATH, "r") as f:
            schema = json.load(f)

        assert schema["feature_count"] == 48
        assert len(schema["feature_names"]) == 48
        assert "URLSimilarityIndex" not in schema["feature_names"]
        assert "URLCharProb" not in schema["feature_names"]
        assert list(cand.classes_) == [0, 1]
        assert cand.n_features_in_ == 48

        # Smoke prediction on zeroed DataFrame
        X = pd.DataFrame([[0.0] * 48], columns=schema["feature_names"])
        probs = cand.predict_proba(X)[0]
        assert len(probs) == 2
        assert abs(sum(probs) - 1.0) < 1e-5

    def test_candidate_report_domain_disjoint_and_metrics(self):
        with open(CAND_REPORT_PATH, "r") as f:
            report = json.load(f)

        assert report["candidate_feature_count"] == 48
        assert report["candidate_classes_"] == [0, 1]
        assert report["dataset"]["removed_duplicate_urls"] > 0

        dd = report["domain_disjoint_evaluation"]
        assert dd["verified_domain_overlap"] == 0
        for key in ("baseline_50_live_extracted", "candidate_48_approach_b"):
            for regime in ("full_test_set", "page_features_zeroed"):
                m = dd[key][regime]
                for metric in ("macro_f1", "roc_auc", "pr_auc", "fpr", "fnr"):
                    assert metric in m


"""
ml/build_independent_eval_set.py
--------------------------------
Offline builder and validator for the independent evaluation manifest
(ml/dataset/independent_eval_manifest.csv).

Key guarantees:
- Never fetches or opens suspicious/phishing URLs.
- Never fabricates URLs or labels when external snapshots are missing.
- Rejects ambiguous, unverified, or Tranco-popularity-only labels.
- Enforces zero normalized-URL and zero PSL registered-domain overlap against
  PhiUSIIL_Phishing_URL_Dataset.csv for Benchmark A (unseen_domain_benchmark).
- Separates known-legitimate-domain diagnostic URLs into Benchmark B.
- Refuses to overwrite a frozen manifest unless explicitly unlocked.
"""

import argparse
import csv
import os
import sys
from typing import Dict, Iterable, List, Set, Tuple

import pandas as pd

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from services.url_feature_extractor import extract_registered_domain  # noqa: E402

MANIFEST_COLUMNS = [
    "url",
    "label",
    "benchmark_group",
    "slice_tag",
    "source",
    "snapshot_id",
    "verification_date",
    "label_verification_method",
]

REQUIRED_INPUT_COLUMNS = {
    "url",
    "label",
    "slice_tag",
    "source",
    "snapshot_id",
    "verification_date",
    "label_verification_method",
}

REJECTED_VERIFICATION_METHODS = {
    "",
    "none",
    "unknown",
    "unverified",
    "ambiguous",
    "tranco_popularity_only",
    "popularity_only",
    "heuristic_only",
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


def load_phiusiil_reference(dataset_path: str) -> Tuple[Set[str], Set[str]]:
    """Return (normalized_urls, registered_domains) present in PhiUSIIL."""
    df = pd.read_csv(dataset_path, encoding="utf-8-sig", usecols=["URL"])
    norm_urls = {normalize_url(u) for u in df["URL"].dropna().astype(str)}
    reg_domains = {extract_registered_domain(u) for u in df["URL"].dropna().astype(str)}
    return norm_urls, reg_domains


def validate_candidate_row(row: Dict[str, str]) -> Tuple[bool, str]:
    """Validate label, verification metadata, and required provenance fields."""
    url = str(row.get("url", "")).strip()
    if not url or "://" not in url:
        return False, "missing_or_invalid_url_scheme"

    raw_label = str(row.get("label", "")).strip()
    if raw_label not in {"0", "1"}:
        return False, "ambiguous_or_non_binary_label"

    method = str(row.get("label_verification_method", "")).strip().lower()
    if method in REJECTED_VERIFICATION_METHODS:
        return False, f"unverified_label_method:{method or 'empty'}"

    for field in ("slice_tag", "source", "snapshot_id", "verification_date"):
        if not str(row.get(field, "")).strip():
            return False, f"missing_{field}"

    return True, "ok"


def build_manifest(
    input_rows: Iterable[Dict[str, str]],
    phiusiil_norm_urls: Set[str],
    phiusiil_reg_domains: Set[str],
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """
    Filter, validate, and partition rows into Benchmark A (unseen_domain_benchmark)
    and Benchmark B (known_legitimate_domain_diagnostic).
    """
    accepted: List[Dict[str, str]] = []
    rejected: List[Dict[str, str]] = []
    seen_norm_urls: Set[str] = set()

    for row in input_rows:
        ok, reason = validate_candidate_row(row)
        if not ok:
            rejected.append({"url": str(row.get("url", "")), "reason": reason})
            continue

        url = str(row["url"]).strip()
        norm_u = normalize_url(url)
        if norm_u in seen_norm_urls:
            rejected.append({"url": url, "reason": "duplicate_in_eval_set"})
            continue

        reg_dom = extract_registered_domain(url)
        label = str(row["label"]).strip()
        requested_group = str(row.get("benchmark_group", "")).strip()

        url_in_phiusiil = norm_u in phiusiil_norm_urls
        dom_in_phiusiil = reg_dom in phiusiil_reg_domains

        if requested_group == "known_legitimate_domain_diagnostic" or (
            label == "1" and (url_in_phiusiil or dom_in_phiusiil)
        ):
            if label != "1":
                rejected.append({"url": url, "reason": "phishing_overlaps_phiusiil"})
                continue
            group = "known_legitimate_domain_diagnostic"
        else:
            if url_in_phiusiil or dom_in_phiusiil:
                rejected.append({"url": url, "reason": "overlaps_phiusiil_unseen_disallowed"})
                continue
            group = "unseen_domain_benchmark"

        seen_norm_urls.add(norm_u)
        accepted.append(
            {
                "url": url,
                "label": label,
                "benchmark_group": group,
                "slice_tag": str(row["slice_tag"]).strip(),
                "source": str(row["source"]).strip(),
                "snapshot_id": str(row["snapshot_id"]).strip(),
                "verification_date": str(row["verification_date"]).strip(),
                "label_verification_method": str(row["label_verification_method"]).strip(),
            }
        )

    return accepted, rejected


def main():
    parser = argparse.ArgumentParser(description="Build PhiUSIIL-disjoint independent eval manifest.")
    parser.add_argument(
        "--snapshot-dir",
        default=os.path.join(BASE_DIR, "ml", "dataset", "external_snapshots"),
        help="Directory containing verified external labelled CSV snapshots.",
    )
    parser.add_argument(
        "--manifest",
        default=os.path.join(BASE_DIR, "ml", "dataset", "independent_eval_manifest.csv"),
        help="Output manifest CSV path.",
    )
    parser.add_argument(
        "--allow-overwrite",
        action="store_true",
        help="Allow overwriting an existing non-empty manifest.",
    )
    args = parser.parse_args()

    if os.path.exists(args.manifest) and not args.allow_overwrite:
        with open(args.manifest, "r", encoding="utf-8") as f:
            existing_rows = list(csv.DictReader(f))
        if len(existing_rows) > 0:
            raise RuntimeError(
                f"Manifest {args.manifest} already contains {len(existing_rows)} frozen rows. "
                "Refusing to modify a frozen manifest without --allow-overwrite."
            )

    input_rows: List[Dict[str, str]] = []
    if os.path.isdir(args.snapshot_dir):
        for fname in sorted(os.listdir(args.snapshot_dir)):
            if not fname.endswith(".csv"):
                continue
            fpath = os.path.join(args.snapshot_dir, fname)
            with open(fpath, "r", encoding="utf-8-sig") as f:
                reader = csv.DictReader(f)
                if not REQUIRED_INPUT_COLUMNS.issubset(set(reader.fieldnames or [])):
                    print(f"[SKIP] {fname}: missing required columns {REQUIRED_INPUT_COLUMNS}")
                    continue
                input_rows.extend(reader)

    if not input_rows:
        os.makedirs(os.path.dirname(args.manifest), exist_ok=True)
        with open(args.manifest, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=MANIFEST_COLUMNS)
            writer.writeheader()
        print(
            f"[INFO] No verified external snapshots found in {args.snapshot_dir}. "
            f"Wrote empty header-only manifest -> {args.manifest} (no URLs fabricated)."
        )
        return

    phiusiil_path = os.path.join(BASE_DIR, "ml", "dataset", "PhiUSIIL_Phishing_URL_Dataset.csv")
    phiusiil_urls, phiusiil_domains = load_phiusiil_reference(phiusiil_path)
    accepted, rejected = build_manifest(input_rows, phiusiil_urls, phiusiil_domains)

    os.makedirs(os.path.dirname(args.manifest), exist_ok=True)
    with open(args.manifest, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=MANIFEST_COLUMNS)
        writer.writeheader()
        writer.writerows(accepted)

    print(f"Manifest written -> {args.manifest}: {len(accepted)} accepted, {len(rejected)} rejected.")


if __name__ == "__main__":
    main()


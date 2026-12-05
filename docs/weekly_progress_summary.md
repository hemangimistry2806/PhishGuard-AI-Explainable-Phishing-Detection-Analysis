# PhishGuard-AI: Weekly Progress Mapping & Academic Timeline Report

**Subject:** AIUP301 — 5th Semester Final Project  
**Project Title:** PhishGuard-AI: Explainable Phishing Detection and Analysis  
**Student Name:** Mistry Hemangi Kaushik  
**Roll Number:** 24AIML076  
**Institution:** Chandubhai S. Patel Institute of Technology (CSPIT), CHARUSAT  
**Internal Guide & HOD:** Dr. Nirav Bhatt  
**Academic Term:** 5th Semester, 2026  
**Report Preparation Date:** October 24, 2026  

---

## 1. Methodology & Verification Standard

This report establishes the weekly progress mapping for the 5th-semester project course AIUP301 based on **strict independent evidence**:
1. Commit evidence from the local and remote Git repository (`git log`, timestamps, author dates, and code diffs).
2. Jupyter Notebook execution outputs and markdown notes saved in `ml/notebooks/`.
3. Standalone reports such as `backend/reports/model_evaluation_report.json`.

> **Academic Integrity Statement:**  
> In accordance with strict evaluation guidelines, weekly development work is mapped **only where verifiable artifact evidence exists**. Timeline phases are not artificially fabricated, and commits made within batch working sessions are accurately distinguished from earlier weekly milestones.

---

## 2. Weekly Progress Mapping (Weeks 1 through 8)

### Week 1 (July 20, 2026 – July 26, 2026): Problem Formulation & Initial Setup
* **Verified Git Evidence:**
  - `b46e35f` (2026-07-20 13:10:17 IST): Initial commit.
  - `f77b8d5` (2026-07-20 13:11:25 IST): Project repository initialization and baseline `README.md`.
* **Verified Technical Activities:**
  - Definition of project scope: explainable phishing URL detection using the PhiUSIIL benchmark dataset (235,795 instances, 54 raw features).
  - Repository establishment under version control with standard `.gitignore` rules for virtual environments and Python cache files.
* **Evidence Source:** Git commits `b46e35f`, `f77b8d5`.

---

### Week 2 (July 27, 2026 – August 2, 2026): Dataset Ingestion & Exploratory Data Analysis (EDA)
* **Verified Git Evidence:**
  - `f1a58ab` (2026-07-27 13:03:54 IST): `Project basic articture and EDA Preprocessing data`.
* **Verified Technical Activities:**
  - Integration of `PhiUSIIL_Phishing_URL_Dataset.csv` into `ml/dataset/`.
  - Development of `ml/notebooks/01_EDA.ipynb`:
    - Analysis of class balance (134,850 legitimate [57.19%], 100,945 phishing [42.81%]).
    - Univariate and bivariate statistical distribution analysis across numerical and boolean features.
    - Identification of missing values, duplicate entries, and categorical attributes requiring encoding.
* **Evidence Source:** Commit `f1a58ab`, notebook `ml/notebooks/01_EDA.ipynb`.

---

### Week 3 (August 3, 2026 – August 9, 2026): Data Preprocessing & Baseline Model Training
* **Verified Git Evidence:**
  - `fd1e7e3` (2026-08-03 13:16:44 IST): `Basic file structure With Some ML model training prepration`.
  - `4ccf661` (2026-08-03 13:44:42 IST): `Add Random Forest and XGBoost model training`.
* **Verified Technical Activities:**
  - Feature selection: exclusion of non-generalizable metadata (`FILENAME`, `URL`, `Domain`, `TLD`, `Title`).
  - Preprocessing pipeline in `ml/notebooks/02_Data_Preprocessing.ipynb`: handling missing values, label encoding, scaling, and outputting `cleaned_dataset.csv`.
  - Model training in `ml/notebooks/03_Model_Training.ipynb`:
    - Training of Random Forest and XGBoost classifiers on 50 numerical features.
    - Evaluation of initial training performance, confusion matrices, and ROC-AUC curves.
* **Evidence Source:** Commits `fd1e7e3`, `4ccf661`, notebooks `02_Data_Preprocessing.ipynb`, `03_Model_Training.ipynb`.

---

### Week 4 (August 10, 2026 – August 16, 2026): Explainable AI (SHAP) & LLM Reasoning Prototyping
* **Verified Git Evidence:**
  - `55db01f` (2026-08-15 14:15:46 IST): `The Devlopment Of SHAP analysis with LLM integration where i use Open Router and Gemini Ai Apis`.
* **Verified Technical Activities:**
  - Implementation of TreeExplainer SHAP explainability in `ml/notebooks/04_SHAP_Explainability.ipynb`.
  - Extraction of local feature attribution vectors (+ values pushing toward phishing, - values pushing toward legitimate).
  - Prototyping LLM narrative generation via OpenRouter and Gemini API in `ml/notebooks/05_API_Integration.ipynb`.
  - Preservation of baseline SHAP/LLM evaluation results in `ml/models/shap_llm_evidence.json`.
* **Evidence Source:** Commit `55db01f`, notebooks `04_SHAP_Explainability.ipynb`, `05_API_Integration.ipynb`, artifact `ml/models/shap_llm_evidence.json`.

---

### Week 5 (August 17, 2026 – August 23, 2026): Architecture Refactoring & Backend Structure
* **Verified Git Evidence:**
  - `005c976` (2026-08-17 13:12:12 IST): `Modificaiton Of Conclusions in notebooks`.
  - `3ba235d` (2026-08-17 13:34:05 IST): `New Folder Structure`.
  - `ee88adb` (2026-08-17 13:49:34 IST): `Adding well Backend Folder structre`.
* **Verified Technical Activities:**
  - Refined conclusions and documented limitations across all five research notebooks.
  - Reorganized project repository into modular directories: `backend/`, `ml/`, and `src/`.
  - Established initial module scaffolds for backend routes (`explanation_routes.py`, `prediction_routes.py`, `feedback_routes.py`) and services (`prediction_service.py`, `shap_service.py`, `llm_service.py`).
* **Evidence Source:** Commits `005c976`, `3ba235d`, `ee88adb`.

---

### Week 6 (August 24, 2026 – August 30, 2026): Core FastAPI Backend Implementation
* **Verified Git Evidence:**
  - `e3540e7` (2026-08-26 15:05:25 IST): `Devlopment of backned With Python Language`.
* **Verified Technical Activities:**
  - Implementation of production FastAPI application in `backend/app.py`.
  - Development of core API routes:
    - `POST /predict/`: Model inference from pre-extracted 50-feature vector.
    - `POST /explain/`: TreeExplainer SHAP attribution generation.
    - `POST /feedback/`: Feedback submission endpoint (initially JSON-backed).
  - Implementation of dependency injection in `backend/services/dependencies.py` to cache model and explainer instances in memory.
  - Automated smoke test suite in `backend/test_api.py`.
* **Evidence Source:** Commit `e3540e7`, `backend/app.py`, `backend/test_api.py`.

---

### Week 7 (October 5, 2026 – October 12, 2026): Frontend Application & Live URL Feature Extraction
* **Verified Git Evidence:**
  - `3b2923c` (2026-10-12 11:11:30 IST): Initial React 19 + Vite frontend implementation.
  - `df28a8e` (2026-10-12 12:21:27 IST): Live URL feature extraction engine and `POST /analyze/` endpoint.
  - `031df29` (2026-10-12 13:05:23 IST): Model inversion fix (aligning index 0 = Phishing, index 1 = Legitimate).
  - `ea60e5a` (2026-10-12 13:37:29 IST): Streamlined analysis workflow, collapsible SHAP views, and telemetry graphs.
* **Verified Technical Activities:**
  - Frontend development with React, Vite, and custom CSS design system.
  - Live feature extractor (`backend/services/url_feature_extractor.py`) computing all 50 features from raw URLs via lexical analysis and page scraping.
  - ML defect resolution: corrected label inversion bug, validated with 7 tests in `backend/tests/test_label_mapping.py`.
  - Unit test suite: 30 tests in `backend/tests/test_url_feature_extractor.py`.
* **Evidence Source:** Commits `3b2923c`, `df28a8e`, `031df29`, `ea60e5a`.

---

### Week 8 (October 18, 2026 – October 24, 2026): System Hardening, Evaluation Pipeline & Single-Page Slider
* **Verified Git Evidence:**
  - `4794d16` (2026-10-24 11:02:47 IST): Full-stack Docker containerization and Compose orchestration.
  - `c1f72e1` (2026-10-24 11:03:18 IST): SQLite persistence with SQLAlchemy, SSRF protection, and 5-model ablation study.
  - `30ded31` (2026-10-24 11:03:45 IST): Single-page horizontal slider UI with keyboard navigation and telemetry analytics.
  - `13686e7` (2026-10-24 11:03:58 IST): System documentation, architecture diagrams, and review guide.
* **Verified Technical Activities:**
  - SSRF security: blocked loopback/private IP ranges and enforced HTTP/HTTPS validation.
  - SQLite database migration: replaced JSON files with SQLite (`phishguard.db`) and implemented query sanitization.
  - Scientific evaluation: created `ml/evaluate_model.py` generating `backend/reports/model_evaluation_report.json` (99.88% accuracy on standard split; 97.46% accuracy under strict domain-disjoint split).
  - UI transformation: unified application into a 4-slide horizontal interface with state preservation.
  - Docker deployment: created multi-stage Nginx and Python Dockerfiles with persistent named volumes.
  - Test suite expansion: 52 automated tests in `backend/tests/` passing cleanly.
* **Evidence Source:** Commits `4794d16`, `c1f72e1`, `30ded31`, `13686e7`, report `backend/reports/model_evaluation_report.json`.

---

## 3. Discrepancy & Verification Audit

| Topic / Phase | Verified State | Audit Finding |
| :--- | :--- | :--- |
| **Separation of Weekly Submissions** | Weeks 1–6 have distinct August commits; Weeks 7 & 8 contain concentrated development sessions on Oct 12 and Oct 24. | Development on complex features was concentrated into intensive working sprints (e.g. Oct 12 and Oct 24). The commit dates accurately reflect these sessions rather than being backdated. |
| **Independent Weekly Report Files** | No separate `week1.docx` or `week_report.pdf` files exist inside the Git repository. | Formal academic submissions are maintained outside the code repository by the student. This summary reconciles codebase history with the 8-week curriculum. |
| **Label Inversion Rectification** | Present in commit `031df29`. | Model training output originally mapped 0 as Phishing, but initial backend code inverted this mapping. Commit `031df29` definitively corrected this and added automated test verification. |
| **URL Similarity Index Limitations** | Present in code & disclosures. | `URLSimilarityIndex` cannot be computed against an unverified brand database during live inference. Clear scientific disclosures were added to the UI and API response warnings. |
| **Database Persistence Transition** | Replaced JSON file with SQLite in commit `c1f72e1`. | The initial prototype used `ml/models/feedback.json`. This was upgraded to an ACID-compliant SQLite database with URL query parameter redaction for user privacy. |

---

## 4. Academic Submission Verification

This document, together with [evidence_and_verification.md](file:///d:/5thSemProject/PhishGuard-AI-Explainable-Phishing-Detection-Analysis/docs/evidence_and_verification.md), serves as official technical evidence for the AIUP301 final project evaluation.

**Student Signature:** Mistry Hemangi Kaushik (24AIML076)  
**Internal Guide & HOD:** Dr. Nirav Bhatt  
**Date:** October 24, 2026

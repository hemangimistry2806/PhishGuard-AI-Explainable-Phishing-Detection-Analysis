"""Quick regression test for the retrained model."""
import sys, os, pickle, numpy as np
sys.path.append('backend')
from services.url_feature_extractor import _extract_url_features
from services.feature_schema import FEATURE_NAMES

model = pickle.load(open('ml/models/xgboost_model.pkl', 'rb'))

URLS = [
    ('LEGIT', 'https://www.google.com'),
    ('LEGIT', 'https://github.com'),
    ('LEGIT', 'https://www.microsoft.com'),
    ('LEGIT', 'https://www.wikipedia.org'),
    ('LEGIT', 'https://www.openai.com'),
    ('SUSP',  'https://google.com.evil-example.com'),
    ('SUSP',  'https://evil-example.com/?redirect=google.com'),
    ('SUSP',  'https://g00gle-example.com'),
    ('SUSP',  'https://google-login.example.com'),
]

def predict_url(url):
    feats = _extract_url_features(url)
    hostname   = feats.pop('_hostname', '')
    reg_domain = feats.pop('_registered_domain', '')
    feats.pop('_tld', None)
    feats.pop('_scheme', None)
    sim = feats['URLSimilarityIndex']
    vec = [float(feats.get(n, 0.0)) for n in FEATURE_NAMES]
    arr = np.array(vec).reshape(1, -1)
    pp   = model.predict_proba(arr)[0]
    pred = model.predict(arr)[0]
    label = 'Legitimate' if pred == 1 else 'Phishing'
    return hostname, reg_domain, sim, label, pp[0], pp[1]

header = "{:<6} {:<52} {:<30} {:<25} {:>8}  {:<12} {:>10} {:>10}".format(
    "Cat", "URL", "Hostname", "RegDomain", "URLSim", "Prediction", "PhishProb", "LegitProb")
print(header)
print("-" * 165)
for cat, url in URLS:
    host, rd, sim, label, pp, lp = predict_url(url)
    row = "{:<6} {:<52} {:<30} {:<25} {:>8.2f}  {:<12} {:>10.6f} {:>10.6f}".format(
        cat, url[:52], host[:30], rd[:25], sim, label, pp, lp)
    print(row)


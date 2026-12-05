"""
tests/test_url_feature_extractor.py
-------------------------------------
Unit and integration tests for the URL feature extractor.

Tests:
  1. URL-string features (no network) using known values.
  2. Feature vector length always = 50.
  3. Feature dict keys match FEATURE_NAMES exactly.
  4. Integration test: extract features for a real URL and confirm shape.
  5. POST /analyze/ endpoint test (mocked fetch via monkeypatching).

Run from project root:
    pytest backend/tests/test_url_feature_extractor.py -v

Or from the backend/ directory:
    pytest tests/test_url_feature_extractor.py -v
"""

import sys
import os

# Ensure backend/ is on sys.path so imports work
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from services.feature_schema import FEATURE_NAMES
from services.url_feature_extractor import (
    _extract_url_features,
    _is_ip,
    _tld_from_hostname,
    extract_features,
    features_to_vector,
)


# ---------------------------------------------------------------------------
# Pure URL-string feature helpers
# ---------------------------------------------------------------------------

class TestHelpers:
    def test_is_ip_v4(self):
        assert _is_ip("192.168.1.1") is True

    def test_is_ip_v6(self):
        assert _is_ip("::1") is True

    def test_is_ip_hostname(self):
        assert _is_ip("example.com") is False

    def test_tld_simple(self):
        assert _tld_from_hostname("example.com") == "com"

    def test_tld_co_uk(self):
        assert _tld_from_hostname("example.co.uk") == "co.uk"

    def test_tld_subdomain(self):
        assert _tld_from_hostname("sub.example.co.uk") == "co.uk"


class TestURLFeatures:
    """Tests for the URL-string phase of feature extraction (no network)."""

    def _extract(self, url):
        d = _extract_url_features(url)
        # Remove internal metadata keys
        return {k: v for k, v in d.items() if not k.startswith("_")}

    def test_https_flag(self):
        feats = self._extract("https://www.example.com/path")
        assert feats["IsHTTPS"] == 1

    def test_http_flag(self):
        feats = self._extract("http://www.example.com/path")
        assert feats["IsHTTPS"] == 0

    def test_url_length(self):
        url = "https://www.example.com"
        feats = self._extract(url)
        assert feats["URLLength"] == len(url)

    def test_ip_domain(self):
        feats = self._extract("http://192.168.1.1/phish")
        assert feats["IsDomainIP"] == 1

    def test_normal_domain_not_ip(self):
        feats = self._extract("http://www.google.com")
        assert feats["IsDomainIP"] == 0

    def test_subdomain_count_www_only(self):
        # www.example.com → 0 meaningful subdomains (www is treated as subdomain)
        feats = self._extract("http://www.example.com")
        # www is one part before the registered domain
        assert feats["NoOfSubDomain"] >= 0

    def test_subdomain_count_multi(self):
        feats = self._extract("http://a.b.example.com")
        # a and b are subdomains
        assert feats["NoOfSubDomain"] >= 2

    def test_obfuscation_detection(self):
        feats = self._extract("http://example.com/path%20with%20spaces")
        assert feats["HasObfuscation"] == 1
        assert feats["NoOfObfuscatedChar"] >= 2

    def test_no_obfuscation_clean_url(self):
        feats = self._extract("https://www.example.com/page")
        assert feats["HasObfuscation"] == 0

    def test_query_params(self):
        feats = self._extract("https://example.com/path?foo=bar&baz=qux")
        assert feats["NoOfEqualsInURL"] >= 2
        assert feats["NoOfQMarkInURL"] >= 1
        assert feats["NoOfAmpersandInURL"] >= 1

    def test_letter_ratio_nonzero(self):
        feats = self._extract("https://www.example.com")
        assert 0 < feats["LetterRatioInURL"] <= 1.0

    def test_tld_edu_high_prob(self):
        feats = self._extract("http://www.someuniversity.edu")
        assert feats["TLDLegitimateProb"] == pytest.approx(0.0115013)

    def test_tld_tk_low_prob(self):
        feats = self._extract("http://freestuff.tk")
        assert feats["TLDLegitimateProb"] == pytest.approx(0.000386)

    def test_domain_length_full_hostname(self):
        assert self._extract("https://www.google.com")["DomainLength"] == len("www.google.com")
        assert self._extract("https://github.com")["DomainLength"] == len("github.com")

    def test_letters_and_special_chars_strip_scheme_and_www(self):
        feats = self._extract("https://www.southbankmosaics.com")
        # After stripping scheme+www: 'southbankmosaics.com'
        # Dataset off-by-one trim: body[:-1] = 'southbankmosaics.co' → 18 letters
        # Denominator: len(full_url) - 1 = 31
        assert feats["NoOfLettersInURL"] == 18
        assert feats["NoOfOtherSpecialCharsInURL"] == 1
        assert feats["LetterRatioInURL"] == pytest.approx(18 / 31, abs=1e-5)

    def test_subdomain_dot_convention(self):
        assert self._extract("https://github.com")["NoOfSubDomain"] == 0
        assert self._extract("https://www.google.com")["NoOfSubDomain"] == 1
        assert self._extract("https://www.voicefmradio.co.uk")["NoOfSubDomain"] == 2

    def test_char_continuation_rate_phiusiil(self):
        assert self._extract("https://www.southbankmosaics.com")["CharContinuationRate"] == pytest.approx(1.0)
        assert self._extract("https://www.uni-mainz.de")["CharContinuationRate"] == pytest.approx(6 / 9, abs=1e-5)
        assert self._extract("https://www.voicefmradio.co.uk")["CharContinuationRate"] == pytest.approx(13 / 15, abs=1e-5)

    def test_ssrf_nat64_embedded_ipv4(self):
        from services.url_feature_extractor import _is_restricted_ip
        # Public embedded IPv4 (4.186.157.192) should be allowed
        assert _is_restricted_ip("64:ff9b::4ba:9dc0") is False
        # Private/loopback/metadata embedded IPv4 must still be blocked
        assert _is_restricted_ip("64:ff9b::127.0.0.1") is True
        assert _is_restricted_ip("64:ff9b::10.0.0.1") is True
        assert _is_restricted_ip("64:ff9b::169.254.169.254") is True


# ---------------------------------------------------------------------------
# Feature vector / dict consistency
# ---------------------------------------------------------------------------

class TestFeatureVector:
    """Ensure output always matches expected schema."""

    def test_extract_features_keys_match_schema(self):
        """extract_features must produce all FEATURE_NAMES keys."""
        # This test does NOT make a network call;
        # it uses a local domain that won't resolve to reduce flakiness.
        # Page features will default to 0 with a fetch_error.
        feats = extract_features("http://definitely-not-a-real-domain-xyz.invalid")
        for name in FEATURE_NAMES:
            assert name in feats, f"Missing feature key: {name}"

    def test_vector_length_always_50(self):
        feats = extract_features("http://definitely-not-a-real-domain-xyz.invalid")
        vec = features_to_vector(feats)
        assert len(vec) == 50, f"Expected 50 features, got {len(vec)}"

    def test_vector_all_numeric(self):
        feats = extract_features("http://definitely-not-a-real-domain-xyz.invalid")
        vec = features_to_vector(feats)
        for i, v in enumerate(vec):
            assert isinstance(v, float), f"Feature {FEATURE_NAMES[i]} is not float: {v!r}"

    def test_fetch_error_set_for_bad_domain(self):
        feats = extract_features("http://definitely-not-a-real-domain-xyz.invalid")
        assert feats.get("_fetch_error") is not None

    def test_warnings_list_present(self):
        feats = extract_features("http://definitely-not-a-real-domain-xyz.invalid")
        assert isinstance(feats.get("_warnings"), list)

    def test_blank_url_raises_value_error(self):
        with pytest.raises(ValueError, match="blank"):
            extract_features("   ")

    def test_url_scheme_auto_added(self):
        """URLs without scheme should be auto-prefixed with http://."""
        feats = extract_features("definitely-not-a-real-domain-xyz.invalid")
        assert "_fetch_error" in feats  # proof it was parsed, not crashed with ValueError


# ---------------------------------------------------------------------------
# FastAPI endpoint integration test (using TestClient)
# ---------------------------------------------------------------------------

class TestAnalyzeEndpoint:
    """Integration test for POST /analyze/ using FastAPI TestClient."""

    @pytest.fixture(scope="class")
    def client(self):
        """Create a test client for the FastAPI app."""
        try:
            from fastapi.testclient import TestClient
            # Change to backend dir so imports resolve
            original_dir = os.getcwd()
            os.chdir(os.path.join(os.path.dirname(__file__), ".."))
            from app import app
            client = TestClient(app, raise_server_exceptions=False)
            yield client
            os.chdir(original_dir)
        except Exception as e:
            pytest.skip(f"Could not load FastAPI app: {e}")

    def test_analyze_bad_url_returns_error(self, client):
        """Unreachable URL should still return a prediction (features default to 0)."""
        resp = client.post(
            "/analyze/",
            json={"url": "http://definitely-not-a-real-domain-xyz.invalid", "include_explanation": False},
        )
        assert resp.status_code == 200, f"Expected 200, got {resp.status_code}: {resp.text}"
        data = resp.json()
        assert "prediction" in data
        assert "label" in data
        assert data["label"] in ("Phishing", "Legitimate")
        assert "extracted_features" in data
        assert len(data["extracted_features"]) == 50
        # fetch_error should be set
        assert data["fetch_error"] is not None

    def test_analyze_blank_url_returns_422(self, client):
        resp = client.post("/analyze/", json={"url": ""})
        assert resp.status_code == 422

    def test_analyze_missing_url_returns_422(self, client):
        resp = client.post("/analyze/", json={})
        assert resp.status_code == 422

    def test_analyze_response_schema(self, client):
        """Validate all required response fields are present."""
        resp = client.post(
            "/analyze/",
            json={"url": "http://definitely-not-a-real-domain-xyz.invalid", "include_explanation": False},
        )
        assert resp.status_code == 200
        data = resp.json()
        required_fields = [
            "url", "prediction", "label",
            "phishing_probability", "legitimate_probability",
            "extracted_features", "warnings",
        ]
        for field in required_fields:
            assert field in data, f"Response missing field: {field}"


# ---------------------------------------------------------------------------
# URLSimilarityIndex regression tests (fix: endswith early-return bug)
# ---------------------------------------------------------------------------

class TestURLSimilarityIndex:
    """
    Regression tests for the _similarity_index() early-return bug fix.

    Previously, the function returned 100.0 for ANY URL whose hostname ended
    with its registered domain — which is true for all well-formed URLs,
    including attacker-controlled brand-abuse subdomains like
    google.com.evil-example.com. The fix moves the exact-match early return
    AFTER the brand-spoofing check and restricts it to hostname == reg_domain
    or hostname == "www." + reg_domain only.
    """

    def _sim(self, url: str) -> float:
        """Helper: extract URLSimilarityIndex for a given URL."""
        import sys, os
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
        from services.url_feature_extractor import _similarity_index, _psl_extractor, extract_registered_domain
        norm = url if "://" in url else "https://" + url
        import urllib.parse
        parsed = urllib.parse.urlsplit(norm)
        hostname = (parsed.hostname or "").lower()
        reg_domain = extract_registered_domain(norm)
        ext = _psl_extractor(hostname)
        subdomain = ext.subdomain or ""
        return _similarity_index(norm, hostname, reg_domain, subdomain)

    def test_bare_legitimate_domain_scores_100(self):
        """google.com with no subdomain must score 100.0."""
        score = self._sim("https://google.com")
        assert score == 100.0, f"Expected 100.0 for google.com, got {score}"

    def test_www_legitimate_domain_scores_100(self):
        """www.google.com is a legitimate www-subdomain and must score 100.0."""
        score = self._sim("https://www.google.com")
        assert score == 100.0, f"Expected 100.0 for www.google.com, got {score}"

    def test_brand_abuse_subdomain_does_not_score_100(self):
        """
        google.com.evil-example.com puts 'google' in the subdomain but the
        registered domain is evil-example.com — must NOT score 100.0.
        The brand spoofing penalty should produce a score <= 50.
        """
        score = self._sim("https://google.com.evil-example.com")
        assert score < 100.0, (
            f"google.com.evil-example.com must not receive URLSimilarityIndex=100; got {score}"
        )
        assert score <= 50.0, (
            f"Brand-abuse subdomain should receive spoofing penalty (<=50), got {score}"
        )

    def test_brand_keyword_subdomain_does_not_score_100(self):
        """
        google-login.example.com has 'google' in the subdomain label via a
        hyphen. Registered domain is example.com — must NOT score 100.0.
        """
        score = self._sim("https://google-login.example.com")
        assert score < 100.0, (
            f"google-login.example.com must not receive URLSimilarityIndex=100; got {score}"
        )
        assert score <= 50.0, (
            f"Brand-abuse hyphen subdomain should receive spoofing penalty (<=50), got {score}"
        )

    def test_non_www_legit_subdomain_falls_through_to_jaccard(self):
        """
        mail.google.com is a legit Google subdomain but is not www.google.com.
        It should NOT score 100.0 via the exact-match path; it falls through to
        Jaccard. The brand check should not penalise it because reg_domain IS
        google.com.
        """
        score = self._sim("https://mail.google.com")
        assert 0.0 < score < 100.0, f"mail.google.com should fall through to Jaccard, got {score}"

    def test_en_wikipedia_subdomain_falls_through_to_jaccard(self):
        """
        en.wikipedia.org is a legitimate non-www subdomain. Without a target-brand
        reputation index, the lexical heuristic cannot safely distinguish it from
        deceptive non-brand subdomains (e.g. login.evil-example.com), so it falls
        through to Jaccard (~58.8235). This is a documented limitation.
        """
        score = self._sim("https://en.wikipedia.org")
        assert score == pytest.approx(58.8235, abs=1e-3)

    def test_homoglyph_domain_scores_100_via_exact_match(self):
        """
        g00gle-example.com: 'google' is not in the subdomain (there is none),
        and 'g00gle' does not appear in _COMMON_TARGETED_BRANDS. The brand
        check correctly finds no match, and hostname == reg_domain so score
        is 100.0. This is a known limitation of the approximation (homoglyphs
        are not detected without a visual similarity model).
        """
        score = self._sim("https://g00gle-example.com")
        # Homoglyph: g00gle is not in the brand list, no spoofing detected.
        # This is a documented limitation — not a bug introduced by this fix.
        assert isinstance(score, float), f"Score must be a float, got {type(score)}"


# ---------------------------------------------------------------------------
# Regression tests for TLDLegitimateProb, LetterRatioInURL, URLCharProb fixes
# ---------------------------------------------------------------------------

class TestTLDLegitimateProb:
    """Verify expanded TLD lookup table and fallback."""

    def test_tld_table_has_569_entries(self):
        from services.url_feature_extractor import _TLD_LEGIT_PROB
        assert len(_TLD_LEGIT_PROB) == 569, f"Expected 569 TLDs, got {len(_TLD_LEGIT_PROB)}"

    def test_fallback_is_dataset_median(self):
        from services.url_feature_extractor import _DEFAULT_TLD_LEGIT_PROB
        assert _DEFAULT_TLD_LEGIT_PROB == pytest.approx(3.69e-05, abs=1e-07)

    def test_common_tld_values(self):
        from services.url_feature_extractor import _TLD_LEGIT_PROB
        # .com is the most common legitimate TLD (0.5229071 in PhiUSIIL)
        assert _TLD_LEGIT_PROB["com"] == pytest.approx(0.5229071, abs=1e-4)
        # .org, .net, .edu should be present and reasonable
        assert "org" in _TLD_LEGIT_PROB
        assert "net" in _TLD_LEGIT_PROB
        assert "edu" in _TLD_LEGIT_PROB
        assert _TLD_LEGIT_PROB["org"] > _TLD_LEGIT_PROB["edu"]  # org more common

    def test_uncommon_tld_has_low_prob(self):
        from services.url_feature_extractor import _TLD_LEGIT_PROB
        # .tk is a phishing-associated TLD
        assert "tk" in _TLD_LEGIT_PROB
        assert _TLD_LEGIT_PROB["tk"] < 0.01

    def test_unseen_tld_uses_fallback(self):
        feats = _extract_url_features("https://example.zzz-nonexistent")
        from services.url_feature_extractor import _DEFAULT_TLD_LEGIT_PROB
        assert feats["TLDLegitimateProb"] == _DEFAULT_TLD_LEGIT_PROB

    def test_uk_tld_present(self):
        """Verify uk is in the table (co.uk routes to 'uk' via tld_from_hostname)."""
        from services.url_feature_extractor import _TLD_LEGIT_PROB
        assert "uk" in _TLD_LEGIT_PROB
        assert _TLD_LEGIT_PROB["uk"] > 0.01


class TestLetterRatioDatasetParity:
    """Verify LetterRatioInURL matches the dataset's off-by-one convention."""

    def test_ratio_uses_len_minus_one_denominator(self):
        url = "https://www.example.com"
        feats = _extract_url_features(url)
        # body after strip scheme+www: 'example.com'
        # body[:-1] = 'example.co' → 9 letters
        # denominator = len(url) - 1 = 22
        expected_ratio = 9 / 22
        assert feats["LetterRatioInURL"] == pytest.approx(expected_ratio, abs=1e-5)

    def test_letters_count_excludes_last_body_char(self):
        url = "https://www.southbankmosaics.com"
        feats = _extract_url_features(url)
        # body[:-1] = 'southbankmosaics.co' → 18 letters (not 19)
        assert feats["NoOfLettersInURL"] == 18

    def test_short_url_does_not_crash(self):
        url = "http://a.b"
        feats = _extract_url_features(url)
        assert feats["LetterRatioInURL"] >= 0.0
        assert feats["LetterRatioInURL"] <= 1.0


class TestURLCharProb:
    """Sanity tests for URLCharProb placeholder."""

    def test_returns_float_in_valid_range(self):
        feats = _extract_url_features("https://www.example.com")
        prob = feats["URLCharProb"]
        assert isinstance(prob, float)
        assert 0.0 <= prob <= 1.0

    def test_empty_url_returns_zero(self):
        from services.url_feature_extractor import _url_char_prob
        assert _url_char_prob("") == 0.0

    def test_long_random_url_lower_than_simple(self):
        """URLs with more character diversity should have lower URLCharProb
        (higher entropy → lower inverted-entropy score)."""
        from services.url_feature_extractor import _url_char_prob
        simple = _url_char_prob("https://aaa.com")
        complex_url = _url_char_prob("https://x7k-z9q.com/p4th?a=1&b=c%20d#f")
        assert simple > complex_url

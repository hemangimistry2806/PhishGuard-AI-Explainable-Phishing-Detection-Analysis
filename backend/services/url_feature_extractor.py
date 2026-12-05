"""
services/url_feature_extractor.py
----------------------------------
Extracts the 50 features expected by the XGBoost phishing-detection model
from a raw URL string using the Public Suffix List (PSL) and SSRF-safe page fetching.

Feature extraction is done in two phases:
  1. URL-string analysis   – purely lexical, using PSL for domain parsing.
  2. Page-content analysis – SSRF-safe page HTML fetch (with a short timeout),
     parsing with BeautifulSoup, and counting HTML security features.

LIMITATIONS & DISCLOSURES:
  - URLSimilarityIndex: In the PhiUSIIL dataset, this was computed against the
    legitimate target brand's domain (often Alexa top rank). In live inference,
    we approximate this using brand-spoofing penalties and lexical Jaccard
    consistency against the registered domain.
  - TLDLegitimateProb / URLCharProb: Evaluated using curated frequency distributions.
  - Page-content features: If a domain is private/unreachable or blocks automated
    crawlers, HTML features safely default to 0 and a disclosure warning is attached.
"""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple
import logging
import tldextract

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Public Suffix List Extractor & Brand Knowledge
# ---------------------------------------------------------------------------
_psl_extractor = tldextract.TLDExtract()

_COMMON_TARGETED_BRANDS = {
    "google", "microsoft", "apple", "amazon", "facebook", "paypal", "netflix",
    "chase", "wellsfargo", "bankofamerica", "citi", "yahoo", "instagram",
    "whatsapp", "linkedin", "dropbox", "ebay", "adobe", "walmart", "twitter",
    "binance", "coinbase", "metamask", "steam", "roblox", "outlook", "office365",
    "icloud", "bofa", "usps", "dhl", "fedex", "ups", "irs", "gov", "bank",
}

# ---------------------------------------------------------------------------
# TLD legitimate-probability table: all 569 valid TLDs from PhiUSIIL dataset.
# Each value is the exact TLDLegitimateProb from the dataset CSV.
# 126 noise entries (IP octets like '123', port-suffixed like 'com:443')
# were filtered out. Fallback for unseen TLDs uses the dataset median.
# ---------------------------------------------------------------------------
_TLD_LEGIT_PROB: Dict[str, float] = {
    'com': 0.5229071, 'org': 0.0799628, 'net': 0.0384199, 'de': 0.0326503, 'uk': 0.028555, 'jp': 0.0230451,
    'ru': 0.0180132, 'fr': 0.0141483, 'io': 0.0129268, 'it': 0.012178, 'edu': 0.0115013, 'ca': 0.0101825,
    'au': 0.0100856, 'br': 0.0094423, 'nl': 0.0082003, 'info': 0.0075051, 'pl': 0.0069695, 'es': 0.0064109,
    'co': 0.0059772, 'eu': 0.0056158, 'in': 0.0050842, 'ch': 0.0049832, 'us': 0.0045585, 'se': 0.0040185,
    'at': 0.0038776, 'me': 0.0036375, 'cz': 0.0036307, 'gov': 0.0033282, 'cn': 0.0033218, 'be': 0.0033189,
    'fi': 0.0027596, 'no': 0.0023289, 'ua': 0.0023239, 'dk': 0.0022943, 'kr': 0.0022733, 'hu': 0.0022172,
    'tw': 0.0021745, 'ar': 0.0020445, 'nz': 0.0019933, 'tv': 0.0019696, 'za': 0.0018398, 'biz': 0.0017975,
    'site': 0.0017656, 'xyz': 0.0017496, 'mx': 0.0017218, 'gr': 0.0016589, 'ie': 0.0015878, 'pt': 0.0015361,
    'ro': 0.001523, 'app': 0.001502, 'id': 0.0014653, 'vn': 0.0013635, 'il': 0.0013543, 'ir': 0.0012232,
    'cl': 0.0012193, 'tr': 0.0011882, 'cc': 0.0010349, 'blog': 0.0009889, 'sk': 0.0009815, 'dev': 0.0009613,
    'to': 0.0008962, 'sg': 0.0008953, 'online': 0.0008457, 'hk': 0.0008316, 'cat': 0.0008079, 'ai': 0.0007675,
    'my': 0.0007497, 'club': 0.0006227, 'hr': 0.0005731, 'pro': 0.0005555, 'lt': 0.0005524, 'is': 0.0005417,
    'ee': 0.0005336, 'by': 0.0005302, 'th': 0.0005097, 'tech': 0.0005052, 'si': 0.0004946, 'ph': 0.0004928,
    'fm': 0.0004846, 'nu': 0.0004584, 'rs': 0.0004547, 'lv': 0.0004411, 'pe': 0.0004282, 'ae': 0.0004267,
    'shop': 0.0004041, 'su': 0.000402, 'bg': 0.0003954, 'tk': 0.000386, 'live': 0.0003718, 'pk': 0.0003682,
    'quest': 0.0003635, 'kz': 0.0003608, 'ws': 0.0003477, 'monster': 0.0003333, 'link': 0.0003306, 'ng': 0.0003306,
    'store': 0.0003212, 'space': 0.0003175, 'design': 0.0003109, 'sh': 0.0003027, 'mil': 0.0002984, 'name': 0.0002949,
    'news': 0.0002943, 'art': 0.0002861, 'network': 0.0002818, 'lu': 0.0002773, 'top': 0.0002752, 'studio': 0.0002622,
    'finance': 0.0002611, 'mobi': 0.0002559, 'life': 0.0002548, 'work': 0.0002358, 'am': 0.0002356, 'asia': 0.0002355,
    'ec': 0.0002328, 'uy': 0.0002285, 'world': 0.0002282, 'ga': 0.0002256, 'digital': 0.0002235, 'nyc': 0.0002125,
    'media': 0.00021, 'tokyo': 0.0002081, 'one': 0.0002052, 'ke': 0.0002005, 'agency': 0.0001999, 'la': 0.0001919,
    'ge': 0.0001883, 'cf': 0.0001858, 'cloud': 0.0001819, 'st': 0.0001786, 'gg': 0.0001777, 'sa': 0.0001729,
    've': 0.0001718, 'website': 0.0001704, 'ma': 0.0001699, 'az': 0.0001673, 'vc': 0.0001673, 'pw': 0.0001665,
    'coop': 0.0001617, 'md': 0.0001612, 'today': 0.0001604, 'int': 0.0001586, 'so': 0.0001583, 'im': 0.0001564,
    'ba': 0.0001532, 'global': 0.0001516, 'tl': 0.0001516, 'lk': 0.0001507, 'page': 0.0001446, 'np': 0.0001439,
    'mk': 0.0001423, 'ly': 0.0001384, 'bd': 0.000138, 'rocks': 0.0001346, 'ml': 0.0001306, 'uz': 0.0001245,
    'py': 0.0001223, 'do': 0.0001217, 'cx': 0.00012, 'fun': 0.0001194, 'li': 0.0001166, 'travel': 0.0001144,
    'mn': 0.0001127, 'al': 0.0001088, 'eus': 0.0001069, 'vip': 0.0001067, 'eg': 0.000106, 'games': 0.0001048,
    'cr': 0.0001025, 'tn': 9.91e-05, 'bz': 9.67e-05, 'guru': 9.54e-05, 'berlin': 9.4e-05, 're': 9.39e-05,
    'london': 9.29e-05, 'goog': 9.25e-05, 'cy': 9.16e-05, 'social': 9.09e-05, 'scot': 9.07e-05, 'wiki': 8.97e-05,
    'aero': 8.81e-05, 'cu': 8.36e-05, 'pm': 8.34e-05, 'group': 8.24e-05, 'bo': 8.21e-05, 'works': 8.09e-05,
    'win': 8e-05, 'solutions': 7.61e-05, 'tz': 7.47e-05, 'ninja': 7.36e-05, 'kg': 7.31e-05, 'bio': 7.27e-05,
    'community': 7.27e-05, 'mt': 7.26e-05, 'ps': 7.19e-05, 'codes': 7.13e-05, 'ug': 7.06e-05, 'gt': 6.82e-05,
    'ag': 6.76e-05, 'earth': 6.75e-05, 'church': 6.74e-05, 'city': 6.72e-05, 'photography': 6.7e-05, 'academy': 6.69e-05,
    'events': 6.48e-05, 'ms': 6.38e-05, 'vu': 6.3e-05, 'zone': 6.26e-05, 'paris': 6.18e-05, 'team': 6.09e-05,
    'qa': 6.08e-05, 'pub': 6.03e-05, 'jo': 5.94e-05, 'ac': 5.74e-05, 'exchange': 5.72e-05, 'gh': 5.67e-05,
    'press': 5.63e-05, 'health': 5.57e-05, 'gl': 5.57e-05, 'gal': 5.52e-05, 'education': 5.41e-05, 'dz': 5.4e-05,
    'foundation': 5.4e-05, 'as': 5.33e-05, 'company': 5.32e-05, 'gq': 5.3e-05, 'guide': 5.3e-05, 'click': 5.27e-05,
    'wtf': 5.25e-05, 'sv': 5.21e-05, 'land': 5.19e-05, 'cash': 5.17e-05, 'moe': 5.16e-05, 'chat': 5.16e-05,
    'wales': 5.14e-05, 'africa': 5.14e-05, 'mu': 5.03e-05, 'gd': 5.02e-05, 'plus': 5.01e-05, 'care': 4.96e-05,
    'run': 4.91e-05, 'love': 4.89e-05, 'capital': 4.83e-05, 'tools': 4.81e-05, 'lb': 4.8e-05, 'center': 4.78e-05,
    'video': 4.78e-05, 'coffee': 4.77e-05, 'ink': 4.67e-05, 'zw': 4.64e-05, 'tc': 4.64e-05, 'hn': 4.63e-05,
    'band': 4.62e-05, 'cm': 4.61e-05, 'services': 4.57e-05, 'host': 4.47e-05, 'om': 4.4e-05, 'help': 4.39e-05,
    'marketing': 4.38e-05, 'jobs': 4.31e-05, 'systems': 4.3e-05, 'money': 4.27e-05, 'show': 4.21e-05, 'cyou': 4.18e-05,
    'pa': 4.06e-05, 'af': 4.06e-05, 'gallery': 4.06e-05, 'gs': 4.04e-05, 'science': 4.03e-05, 'icu': 3.98e-05,
    'kh': 3.95e-05, 'farm': 3.94e-05, 'beer': 3.89e-05, 'ci': 3.88e-05, 'bar': 3.83e-05, 'ovh': 3.81e-05,
    'ni': 3.79e-05, 'sc': 3.79e-05, 'cool': 3.77e-05, 'red': 3.76e-05, 'mo': 3.75e-05, 'technology': 3.74e-05,
    'ltd': 3.71e-05, 'best': 3.7e-05, 'cafe': 3.69e-05, 'ventures': 3.67e-05, 'bike': 3.66e-05, 'photo': 3.64e-05,
    'rw': 3.64e-05, 'market': 3.64e-05, 'bet': 3.63e-05, 'software': 3.63e-05, 'sn': 3.61e-05, 'fund': 3.57e-05,
    'movie': 3.57e-05, 'mz': 3.55e-05, 'na': 3.52e-05, 'law': 3.46e-05, 'fyi': 3.46e-05, 'film': 3.44e-05,
    'buzz': 3.43e-05, 'school': 3.42e-05, 'email': 3.38e-05, 'ao': 3.36e-05, 'tj': 3.36e-05, 'fo': 3.36e-05,
    'iq': 3.35e-05, 'lol': 3.33e-05, 'eco': 3.29e-05, 'fit': 3.26e-05, 'game': 3.23e-05, 'energy': 3.21e-05,
    'tips': 3.21e-05, 'tt': 3.18e-05, 'xn--6frz82g': 3.13e-05, 'bank': 3.1e-05, 'party': 3.1e-05, 'mm': 3.09e-05,
    'house': 3.06e-05, 'kw': 3.04e-05, 'moscow': 3.04e-05, 'consulting': 3.02e-05, 'cd': 2.91e-05, 'cymru': 2.91e-05,
    'swiss': 2.84e-05, 'photos': 2.83e-05, 'institute': 2.8e-05, 'et': 2.8e-05, 'international': 2.79e-05, 'mg': 2.78e-05,
    'bh': 2.77e-05, 'nc': 2.73e-05, 'audio': 2.68e-05, 'expert': 2.65e-05, 'nr': 2.62e-05, 'nrw': 2.57e-05,
    'museum': 2.54e-05, 'ht': 2.47e-05, 'trade': 2.46e-05, 'watch': 2.45e-05, 'je': 2.38e-05, 'ad': 2.37e-05,
    'tm': 2.37e-05, 'gy': 2.36e-05, 'va': 2.32e-05, 'bw': 2.31e-05, 'bm': 2.3e-05, 'ngo': 2.29e-05,
    'taipei': 2.29e-05, 'support': 2.29e-05, 'mv': 2.28e-05, 'report': 2.25e-05, 'amsterdam': 2.24e-05, 'fj': 2.22e-05,
    'ax': 2.21e-05, 'uno': 2.18e-05, 'zm': 2.16e-05, 'jm': 2.11e-05, 'wine': 2.1e-05, 'stream': 2.08e-05,
    'reviews': 2.07e-05, 'camp': 2.04e-05, 'ooo': 2.03e-05, 'coach': 2.02e-05, 'ky': 2.01e-05, 'rest': 2.01e-05,
    'hamburg': 2.01e-05, 'cv': 2e-05, 'bt': 1.99e-05, 'dog': 1.99e-05, 'tf': 1.98e-05, 'legal': 1.96e-05,
    'dj': 1.95e-05, 'mc': 1.93e-05, 'bn': 1.91e-05, 'business': 1.91e-05, 'sy': 1.89e-05, 'town': 1.87e-05,
    'training': 1.87e-05, 'boutique': 1.86e-05, 'build': 1.85e-05, 'sm': 1.85e-05, 'vg': 1.84e-05, 'download': 1.79e-05,
    'pf': 1.77e-05, 'review': 1.71e-05, 'gi': 1.69e-05, 'ne': 1.67e-05, 'yoga': 1.65e-05, 'golf': 1.64e-05,
    'family': 1.63e-05, 'bf': 1.62e-05, 'kitchen': 1.61e-05, 'mw': 1.6e-05, 'radio': 1.59e-05, 'cards': 1.58e-05,
    'domains': 1.58e-05, 'bi': 1.57e-05, 'cam': 1.56e-05, 'pics': 1.51e-05, 'nf': 1.5e-05, 'pg': 1.5e-05,
    'place': 1.49e-05, 'vote': 1.46e-05, 'bid': 1.44e-05, 'engineering': 1.43e-05, 'sd': 1.41e-05, 'green': 1.39e-05,
    'computer': 1.33e-05, 'barcelona': 1.27e-05, 'sexy': 1.26e-05, 'sr': 1.25e-05, 'bayern': 1.23e-05, 'pet': 1.22e-05,
    'casa': 1.21e-05, 'fitness': 1.2e-05, 'xn--p1ai': 1.19e-05, 'gold': 1.19e-05, 'careers': 1.18e-05, 'lc': 1.16e-05,
    'tel': 1.14e-05, 'kim': 1.13e-05, 'cfd': 1.12e-05, 'bb': 1.11e-05, 'koeln': 1.09e-05, 'bj': 1.09e-05,
    'garden': 1.09e-05, 'archi': 1.09e-05, 'delivery': 1.08e-05, 'mp': 1.08e-05, 'tours': 1.07e-05, 'direct': 1.07e-05,
    'kiwi': 1.07e-05, 'black': 1.07e-05, 'mr': 1.06e-05, 'lat': 1.04e-05, 'menu': 1.04e-05, 'ski': 1.04e-05,
    'pn': 1.02e-05, 'tg': 1.01e-05, 'vegas': 1e-05, 'ls': 9.8e-06, 'dm': 9.8e-06, 'date': 9.8e-06,
    'lgbt': 9.7e-06, 'google': 9.6e-06, 'bs': 9.6e-06, 'sx': 9.5e-06, 'fashion': 9.4e-06, 'ist': 9.4e-06,
    'tax': 9.3e-06, 'pink': 9.1e-06, 'rip': 9.1e-06, 'taxi': 8.9e-06, 'miami': 8.9e-06, 'istanbul': 8.8e-06,
    'yt': 8.7e-06, 'gay': 8.6e-06, 'ruhr': 8.5e-06, 'vet': 8.5e-06, 'camera': 8.5e-06, 'nagoya': 8.4e-06,
    'ki': 8.2e-06, 'gmbh': 8.2e-06, 'express': 8.2e-06, 'ck': 8.1e-06, 'sb': 8e-06, 'tirol': 8e-06,
    'supply': 7.9e-06, 'sport': 7.7e-06, 'sz': 7.4e-06, 'lr': 7.3e-06, 'clothing': 7.3e-06, 'krd': 7.2e-06,
    'industries': 7e-06, 'recipes': 6.6e-06, 'corsica': 6.5e-06, 'toys': 6.3e-06, 'healthcare': 6.3e-06, 'gp': 6e-06,
    'vi': 6e-06, 'repair': 5.9e-06, 'immo': 5.6e-06, 'hosting': 5.6e-06, 'ye': 5.4e-06, 'sbs': 5.2e-06,
    'post': 5.2e-06, 'kn': 5e-06, 'gift': 4.9e-06, 'study': 4.9e-06, 'markets': 4.9e-06, 'college': 4.9e-06,
    'management': 4.8e-06, 'dental': 4.8e-06, 'shoes': 4.8e-06, 'builders': 4.7e-06, 'aq': 4.7e-06, 'faith': 4.6e-06,
    'wf': 4.6e-06, 'promo': 4.6e-06, 'salon': 4.4e-06, 'schule': 4.4e-06, 'cab': 4.3e-06, 'mom': 4.3e-06,
    'aw': 4.1e-06, 'lighting': 4e-06, 'rentals': 4e-06, 'investments': 3.9e-06, 'basketball': 3.9e-06, 'vlaanderen': 3.8e-06,
    'tattoo': 3.8e-06, 'rugby': 3.7e-06, 'auto': 3.7e-06, 'limo': 3.6e-06, 'holdings': 3.4e-06, 'cern': 3.4e-06,
    'gifts': 3.4e-06, 'holiday': 3.4e-06, 'racing': 3.4e-06, 'parts': 3.4e-06, 'beauty': 3.3e-06, 'limited': 3.3e-06,
    'diamonds': 3.2e-06, 'mba': 3.1e-06, 'gives': 3.1e-06, 'soy': 3e-06, 'homes': 3e-06, 'gdn': 2.9e-06,
    'fk': 2.6e-06, 'associates': 2.6e-06, 'loan': 2.5e-06, 'bond': 2.5e-06, 'theater': 2.5e-06, 'madrid': 2.4e-06,
    'xn--mk1bu44c': 2.3e-06, 'weber': 2.2e-06, 'kred': 2.1e-06, 'cars': 2.1e-06, 'mq': 2.1e-06, 'tatar': 1.9e-06,
    'car': 1.9e-06, 'gf': 1.8e-06, 'flights': 1.8e-06, 'ss': 1.7e-06, 'furniture': 1.7e-06, 'sharp': 1.6e-06,
    'neustar': 1.6e-06, 'ntt': 1.6e-06, 'skin': 1.5e-06, 'cleaning': 1.3e-06, 'trading': 1.3e-06, 'youtube': 1.1e-06,
    'autos': 9e-07, 'yachts': 9e-07, 'crs': 9e-07, 'hair': 8e-07, 'maison': 8e-07, 'mortgage': 8e-07,
    'guitars': 8e-07, 'citic': 7e-07, 'makeup': 7e-07, 'mma': 6e-07, 'gle': 5e-07, 'navy': 5e-07,
    'condos': 3e-07, 'lundbeck': 2e-07, 'xn--90ais': 2e-07, 'xn--c1avg': 1e-07, 'xn--p1acf': 1e-07,
}
# Fallback: dataset median of all 569 valid TLD probabilities = 3.69e-05
_DEFAULT_TLD_LEGIT_PROB = 3.69e-05

_SOCIAL_KEYWORDS = {
    "facebook", "twitter", "instagram", "linkedin", "youtube",
    "tiktok", "pinterest", "snapchat", "reddit", "whatsapp",
    "telegram", "discord",
}

_OBFUSCATION_RE = re.compile(r'%[0-9a-fA-F]{2}|0x[0-9a-fA-F]+')
_NAT64_WKP_NETWORK = ipaddress.IPv6Network("64:ff9b::/96")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_ip(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 address."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def extract_registered_domain(url_or_host: str) -> str:
    """
    Extract the registered domain (e.g. example.co.uk) using the Public Suffix List.
    Handles subdomains, multi-part suffixes, punycode, and IP addresses.
    """
    if not url_or_host:
        return "unknown"
    try:
        norm = url_or_host.strip()
        if "://" not in norm:
            norm = "http://" + norm
        parsed = urllib.parse.urlsplit(norm)
        hostname = (parsed.hostname or "").strip().lower()
        if not hostname:
            return "unknown"
        if _is_ip(hostname):
            return hostname
        ext = _psl_extractor(hostname)
        reg_domain = getattr(ext, "top_domain_under_public_suffix", None) or ext.registered_domain
        if reg_domain:
            return reg_domain.lower()
        if ext.domain:
            return f"{ext.domain}.{ext.suffix}".strip(".").lower()
        return hostname
    except Exception:
        return "unparseable"


def _tld_from_hostname(hostname: str) -> str:
    """Extract TLD or multi-part public suffix from hostname."""
    if not hostname:
        return ""
    h = hostname.strip().lower()
    ext = _psl_extractor(h)
    if ext.suffix:
        return ext.suffix.lower()
    parts = h.rstrip(".").split(".")
    return parts[-1] if len(parts) > 1 else h



def _char_continuation_rate(hostname: str, tld: str = "") -> float:
    """
    PhiUSIIL CharContinuationRate:
    Strip leading 'www.' and trailing '.{tld}' from hostname, then compute
    (max_alpha_run + max_digit_run + max_special_run) / len(stripped_domain).
    """
    s = (hostname or "").lower()
    if s.startswith("www."):
        s = s[4:]
    if tld and s.endswith("." + tld.lower()):
        s = s[:-(len(tld) + 1)]
    if not s:
        return 0.0
    max_a = max((len(m.group(0)) for m in re.finditer(r"[a-zA-Z]+", s)), default=0)
    max_d = max((len(m.group(0)) for m in re.finditer(r"[0-9]+", s)), default=0)
    max_s = max((len(m.group(0)) for m in re.finditer(r"[^a-zA-Z0-9]+", s)), default=0)
    return (max_a + max_d + max_s) / len(s)


def _url_char_prob(url: str) -> float:
    """
    APPROXIMATION ONLY — the original PhiUSIIL URLCharProb formula is not
    recoverable.

    Dataset values fall in the range 0.001–0.082 and are most consistent with
    a character-level n-gram language model probability (per-character average
    log-likelihood under a model trained on legitimate URLs). The original
    n-gram model weights are not included in the dataset or repository, so
    exact reproduction is impossible.

    This implementation uses a scaled inverse Shannon entropy as a placeholder.
    It produces values in a DIFFERENT range (≈0.14–0.55) and has 0% correlation
    with the dataset values, so the XGBoost model's learned splits on this
    feature cannot be meaningfully applied to live predictions. This is a known
    limitation documented in the project verification report.

    The formula is retained (rather than zeroed) because:
    1. The model expects 50 features; removing one breaks the schema.
    2. The entropy approximation still provides weak relative ordering
       (simpler URLs → higher values) even though the absolute scale is wrong.
    """
    if not url:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in url:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(url)
    entropy = -sum((c / n) * math.log2(c / n) for c in freq.values() if c > 0)
    normalized = min(entropy / 5.0, 1.0)
    return round(1.0 - normalized, 6)


def _similarity_index(url: str, hostname: str, reg_domain: str, subdomain_str: str) -> float:
    """
    Live approximation of URLSimilarityIndex.
    PhiUSIIL benchmark computed similarity against the true target brand.
    In live inference:
    - Brand-spoofing check runs FIRST: if a known brand appears in subdomains or
      path while the registered domain is NOT that brand, similarity is penalised.
    - Only after confirming no spoofing is detected does an exact-match check
      grant a perfect score of 100.0.
    - Otherwise, returns character Jaccard consistency between domain and URL.

    FIX (2026-11-27): The previous implementation checked
    ``hostname_clean.endswith('.' + reg_domain)`` BEFORE the brand-spoofing
    check. Because every well-formed URL's hostname ends with its registered
    domain, this caused the function to return 100.0 immediately for ALL URLs —
    including attacker-controlled subdomains such as
    ``google.com.evil-example.com`` — without ever evaluating the spoofing
    logic. The fix moves the exact-match early-return AFTER spoofing detection.
    Dead code (duplicate unreachable block) was also removed.
    """
    url_lower = url.lower()
    if not reg_domain or reg_domain in ("unknown", "unparseable"):
        return 0.0

    reg_domain_lc = reg_domain.lower()
    hostname_clean = hostname.lower().rstrip('.')
    sub_lower = (subdomain_str or "").lower()

    # ------------------------------------------------------------------ #
    # Step 1 — Brand-spoofing check (must run before the exact-match      #
    # early return so that google.com.evil-example.com is not granted      #
    # a perfect score simply because its hostname ends with reg_domain).   #
    # ------------------------------------------------------------------ #
    spoofed_brand = None
    for brand in _COMMON_TARGETED_BRANDS:
        if (brand in sub_lower) or (f"/{brand}" in url_lower) or (f"-{brand}" in sub_lower):
            # Allow it only when the *registered* domain actually belongs to the brand.
            if not reg_domain_lc.startswith(brand + ".") and reg_domain_lc != f"{brand}.com":
                spoofed_brand = brand
                break

    if spoofed_brand:
        common_chars = set(reg_domain_lc.replace('.', '')) & set(spoofed_brand)
        ratio = len(common_chars) / max(len(set(spoofed_brand)), 1) * 100.0
        return round(min(ratio, 50.0), 4)

    # ------------------------------------------------------------------ #
    # Step 2 — Exact registered-domain match grants perfect score.         #
    # Only reached when no brand spoofing was detected above.              #
    # Allowed patterns:                                                    #
    #   • hostname == reg_domain          (e.g. google.com)                #
    #   • hostname == "www." + reg_domain (e.g. www.google.com)            #
    # The endswith check is intentionally restricted to the single         #
    # legitimate subdomain "www" to prevent google.com.evil.com from       #
    # matching via endswith('.evil.com').                                  #
    # ------------------------------------------------------------------ #
    if hostname_clean == reg_domain_lc or hostname_clean == "www." + reg_domain_lc:
        return 100.0

    # ------------------------------------------------------------------ #
    # Step 3 — General Jaccard character consistency (all other cases).    #
    # ------------------------------------------------------------------ #
    reg_clean = reg_domain_lc.replace(".", "")
    url_chars = set(url_lower)
    domain_chars = set(reg_clean)
    if not domain_chars or not url_chars:
        return 0.0
    jaccard = len(url_chars & domain_chars) / len(url_chars | domain_chars) * 100.0
    return round(jaccard, 4)


# ---------------------------------------------------------------------------
# SSRF Protection
# ---------------------------------------------------------------------------

def _is_restricted_ip(ip_str: str) -> bool:
    """
    Return True if IP is private, loopback, link-local, multicast, or metadata.
    For RFC 6052 NAT64 well-known prefix (64:ff9b::/96) and IPv4-mapped IPv6
    (::ffff:0:0/96), validate the embedded IPv4 address instead of rejecting
    the entire NAT64 translation prefix.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.version == 6:
            if ip.ipv4_mapped is not None:
                return _is_restricted_ip(str(ip.ipv4_mapped))
            if ip in _NAT64_WKP_NETWORK:
                embedded_v4 = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
                return _is_restricted_ip(str(embedded_v4))
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _check_ssrf(hostname: str) -> Tuple[bool, str]:
    """Validate that hostname does not resolve to internal or restricted IP ranges."""
    if not hostname:
        return True, "Empty hostname"
    h_clean = hostname.strip("[]").lower()
    if h_clean in ("localhost", "127.0.0.1", "::1", "metadata.google.internal"):
        return True, f"Hostname '{hostname}' refers to local or cloud metadata."
    if _is_ip(h_clean) and _is_restricted_ip(h_clean):
        return True, f"IP '{hostname}' is within a private or restricted network range."

    try:
        addr_info = socket.getaddrinfo(h_clean, None)
        for _, _, _, _, sockaddr in addr_info:
            ip_val = sockaddr[0]
            if _is_restricted_ip(ip_val):
                return True, f"Hostname '{hostname}' resolves to private IP {ip_val}."
    except socket.gaierror:
        # Domain name does not resolve
        pass
    except Exception:
        pass

    return False, ""


# ---------------------------------------------------------------------------
# URL-string feature extraction
# ---------------------------------------------------------------------------

def _extract_url_features(url: str) -> Dict[str, Any]:
    norm = url if "://" in url else "http://" + url
    parsed = urllib.parse.urlsplit(norm)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower()
    full_url = url

    is_ip = _is_ip(hostname)

    # PSL extraction
    ext = _psl_extractor(hostname)
    reg_domain = getattr(ext, "top_domain_under_public_suffix", None) or ext.registered_domain
    if not reg_domain:
        reg_domain = hostname if is_ip else (f"{ext.domain}.{ext.suffix}".strip(".") if ext.suffix else hostname)

    # PhiUSIIL TLD is the last dot-separated label (e.g. 'uk' for 'co.uk')
    tld = hostname.rsplit(".", 1)[-1] if "." in hostname else ""
    domain_length = len(hostname)

    subdomain_str = ext.subdomain
    n_subdomains = max(hostname.count(".") - 1, 0)

    # Obfuscation
    obfuscated_matches = _OBFUSCATION_RE.findall(full_url)
    n_obfuscated = len(obfuscated_matches)
    has_obfuscation = 1 if n_obfuscated > 0 else 0
    obfuscation_ratio = round(n_obfuscated / len(full_url), 6) if full_url else 0.0

    # PhiUSIIL counts letters and other special chars after stripping scheme:// and leading www.
    # The dataset also uses URLLength = len(url) - 1 (systematic off-by-one vs Python len).
    # Investigation found that body[:-1] with denominator (len-1) matches 97%+ of https:// rows.
    url_body = full_url.split("://", 1)[1] if "://" in full_url else full_url
    if url_body.lower().startswith("www."):
        url_body = url_body[4:]

    # Trim last char from body to match the dataset's off-by-one URL length convention.
    _url_body_trimmed = url_body[:-1] if len(url_body) > 1 else url_body
    letters_in_url = sum(1 for c in _url_body_trimmed if c.isalpha())
    _effective_url_len = max(len(full_url) - 1, 1)
    letter_ratio = round(letters_in_url / _effective_url_len, 6) if full_url else 0.0

    digits_in_url = sum(1 for c in full_url if c.isdigit())
    digit_ratio = round(digits_in_url / len(full_url), 6) if full_url else 0.0

    n_equals = full_url.count("=")
    n_qmark = full_url.count("?")
    n_ampersand = full_url.count("&")

    n_special = sum(1 for c in url_body if not c.isalnum() and c not in "=?&")
    special_ratio = round(n_special / len(full_url), 6) if full_url else 0.0

    tld_legit_prob = _TLD_LEGIT_PROB.get(tld.lower(), _DEFAULT_TLD_LEGIT_PROB)
    sim_index = _similarity_index(full_url, hostname, reg_domain, subdomain_str)

    return {
        "URLLength": len(full_url),
        "DomainLength": domain_length,
        "IsDomainIP": 1 if is_ip else 0,
        "URLSimilarityIndex": sim_index,
        "CharContinuationRate": round(_char_continuation_rate(hostname, tld), 6),
        "TLDLegitimateProb": tld_legit_prob,
        "URLCharProb": _url_char_prob(full_url),
        "TLDLength": len(tld),
        "NoOfSubDomain": n_subdomains,
        "HasObfuscation": has_obfuscation,
        "NoOfObfuscatedChar": n_obfuscated,
        "ObfuscationRatio": obfuscation_ratio,
        "NoOfLettersInURL": letters_in_url,
        "LetterRatioInURL": letter_ratio,
        "NoOfDegitsInURL": digits_in_url,
        "DegitRatioInURL": digit_ratio,
        "NoOfEqualsInURL": n_equals,
        "NoOfQMarkInURL": n_qmark,
        "NoOfAmpersandInURL": n_ampersand,
        "NoOfOtherSpecialCharsInURL": n_special,
        "SpacialCharRatioInURL": special_ratio,
        "IsHTTPS": 1 if scheme == "https" else 0,
        # Page feature defaults (0 values)
        "LineOfCode": 0,
        "LargestLineLength": 0,
        "HasTitle": 0,
        "DomainTitleMatchScore": 0.0,
        "URLTitleMatchScore": 0.0,
        "HasFavicon": 0,
        "Robots": 0,
        "IsResponsive": 0,
        "NoOfURLRedirect": 0,
        "NoOfSelfRedirect": 0,
        "HasDescription": 0,
        "NoOfPopup": 0,
        "NoOfiFrame": 0,
        "HasExternalFormSubmit": 0,
        "HasSocialNet": 0,
        "HasSubmitButton": 0,
        "HasHiddenFields": 0,
        "HasPasswordField": 0,
        "Bank": 0,
        "Pay": 0,
        "Crypto": 0,
        "HasCopyrightInfo": 0,
        "NoOfImage": 0,
        "NoOfCSS": 0,
        "NoOfJS": 0,
        "NoOfSelfRef": 0,
        "NoOfEmptyRef": 0,
        "NoOfExternalRef": 0,
        # Internal metadata
        "_hostname": hostname,
        "_registered_domain": reg_domain,
        "_tld": tld,
        "_scheme": scheme,
    }


# ---------------------------------------------------------------------------
# Page-content feature extraction (SSRF-protected)
# ---------------------------------------------------------------------------

def _extract_page_features(
    url: str,
    hostname: str,
    scheme: str,
    timeout: float = 8.0,
) -> Tuple[Dict[str, Any], Optional[str]]:
    """
    SSRF-safe HTML fetch and content feature extraction.
    """
    feats: Dict[str, Any] = {}

    # SSRF verification
    is_ssrf, ssrf_reason = _check_ssrf(hostname)
    if is_ssrf:
        return {}, f"Blocked by SSRF security policy: {ssrf_reason}"

    try:
        import requests
        from bs4 import BeautifulSoup
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36 PhishGuard-Scanner/1.1"
            ),
            "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        }

        session = requests.Session()
        resp = session.get(
            url,
            headers=headers,
            timeout=timeout,
            allow_redirects=True,
            verify=False,
        )

        redirect_history = resp.history
        n_url_redirect = len(redirect_history)
        n_self_redirect = sum(
            1 for r in redirect_history
            if urllib.parse.urlsplit(r.headers.get("Location", "")).hostname == hostname
        )

        robots_ok = 0
        try:
            base = f"{scheme}://{hostname}"
            r2 = session.get(f"{base}/robots.txt", headers=headers, timeout=3, verify=False)
            robots_ok = 1 if r2.status_code == 200 else 0
        except Exception:
            robots_ok = 0

        html = resp.text
        lines = html.splitlines()
        line_of_code = len(lines)
        largest_line_length = max((len(l) for l in lines), default=0)

        soup = BeautifulSoup(html, "html.parser")

        title_tag = soup.find("title")
        title_text = title_tag.get_text(strip=True).lower() if title_tag else ""
        has_title = 1 if title_text else 0

        domain_clean = hostname.replace("www.", "").split(".")[0]
        domain_title_match = (
            100.0 if domain_clean in title_text else
            round(sum(1 for c in domain_clean if c in title_text) / len(domain_clean) * 100, 2)
            if domain_clean else 0.0
        )
        url_lower = url.lower()
        url_title_match = (
            100.0 if domain_clean in title_text else
            round(sum(1 for c in domain_clean if c in url_lower) / len(domain_clean) * 100, 2)
            if domain_clean else 0.0
        )

        favicon_tags = soup.find_all("link", rel=lambda r: r and "icon" in " ".join(r).lower())
        has_favicon = 1 if favicon_tags else 0

        viewport = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "viewport"})
        is_responsive = 1 if viewport else 0

        desc_meta = soup.find("meta", attrs={"name": lambda v: v and v.lower() == "description"})
        has_description = 1 if desc_meta else 0

        scripts = soup.find_all("script")
        script_text = " ".join(s.get_text() for s in scripts).lower()
        n_popup = script_text.count("window.open")

        iframes = soup.find_all("iframe")
        n_iframe = len(iframes)

        forms = soup.find_all("form")
        n_external_form = 0
        for form in forms:
            action = form.get("action", "")
            if action and action.startswith("http"):
                action_host = urllib.parse.urlsplit(action).hostname or ""
                if action_host and action_host != hostname:
                    n_external_form += 1
        has_external_form_submit = 1 if n_external_form > 0 else 0

        all_links_text = " ".join(
            str(a.get("href", "")) for a in soup.find_all("a", href=True)
        ).lower()
        has_social_net = 1 if any(kw in all_links_text for kw in _SOCIAL_KEYWORDS) else 0

        submit_btns = soup.find_all(
            lambda tag: (
                (tag.name == "input" and tag.get("type", "").lower() == "submit") or
                (tag.name == "button" and tag.get("type", "submit") is not None)
            )
        )
        has_submit_button = 1 if submit_btns else 0

        hidden_fields = soup.find_all("input", attrs={"type": "hidden"})
        has_hidden_fields = 1 if hidden_fields else 0

        password_fields = soup.find_all("input", attrs={"type": "password"})
        has_password_field = 1 if password_fields else 0

        full_text_lower = soup.get_text().lower() + html.lower()
        bank_kws = {"bank", "banking", "account", "transfer", "wire"}
        pay_kws = {"payment", "paypal", "pay", "checkout", "billing", "invoice"}
        crypto_kws = {"bitcoin", "crypto", "ethereum", "wallet", "blockchain", "nft"}
        copyright_kws = {"©", "copyright", "all rights reserved"}
        has_bank = 1 if any(k in full_text_lower for k in bank_kws) else 0
        has_pay = 1 if any(k in full_text_lower for k in pay_kws) else 0
        has_crypto = 1 if any(k in full_text_lower for k in crypto_kws) else 0
        has_copyright = 1 if any(k in full_text_lower for k in copyright_kws) else 0

        n_images = len(soup.find_all("img"))
        n_css = len(soup.find_all("link", rel=lambda r: r and "stylesheet" in " ".join(r).lower()))
        n_js = len(soup.find_all("script", src=True))

        anchors = soup.find_all("a", href=True)
        n_self_ref = 0
        n_empty_ref = 0
        n_external_ref = 0
        for a in anchors:
            href = a.get("href", "").strip()
            if not href or href in ("#", "javascript:void(0)", "javascript:;", ""):
                n_empty_ref += 1
            elif href.startswith("http"):
                ref_host = urllib.parse.urlsplit(href).hostname or ""
                if ref_host == hostname:
                    n_self_ref += 1
                else:
                    n_external_ref += 1
            else:
                n_self_ref += 1

        feats = {
            "LineOfCode": line_of_code,
            "LargestLineLength": largest_line_length,
            "HasTitle": has_title,
            "DomainTitleMatchScore": domain_title_match,
            "URLTitleMatchScore": url_title_match,
            "HasFavicon": has_favicon,
            "Robots": robots_ok,
            "IsResponsive": is_responsive,
            "NoOfURLRedirect": n_url_redirect,
            "NoOfSelfRedirect": n_self_redirect,
            "HasDescription": has_description,
            "NoOfPopup": n_popup,
            "NoOfiFrame": n_iframe,
            "HasExternalFormSubmit": has_external_form_submit,
            "HasSocialNet": has_social_net,
            "HasSubmitButton": has_submit_button,
            "HasHiddenFields": has_hidden_fields,
            "HasPasswordField": has_password_field,
            "Bank": has_bank,
            "Pay": has_pay,
            "Crypto": has_crypto,
            "HasCopyrightInfo": has_copyright,
            "NoOfImage": n_images,
            "NoOfCSS": n_css,
            "NoOfJS": n_js,
            "NoOfSelfRef": n_self_ref,
            "NoOfEmptyRef": n_empty_ref,
            "NoOfExternalRef": n_external_ref,
        }
        return feats, None
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {str(exc)[:180]}"
        return {}, err_msg


# ---------------------------------------------------------------------------
# Public Extraction Interface
# ---------------------------------------------------------------------------

def extract_features(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """
    Extract all 50 features expected by the model from a URL.
    Validates URL scheme, applies SSRF prevention, uses Public Suffix List,
    and returns feature values plus operational metadata.
    """
    if not url or not url.strip():
        raise ValueError("URL must not be blank")

    url = url.strip()

    # Reject non-HTTP schemes
    if "://" in url:
        scheme_prefix = url.split("://")[0].lower()
        if scheme_prefix not in ("http", "https"):
            raise ValueError(
                f"Unsupported URL scheme '{scheme_prefix}://'. Only HTTP and HTTPS URLs are accepted."
            )
    else:
        url = "http://" + url

    warnings: List[str] = []

    # Phase 1: URL lexical analysis
    url_feats = _extract_url_features(url)
    hostname: str = url_feats.pop("_hostname")
    reg_domain: str = url_feats.pop("_registered_domain")
    tld: str = url_feats.pop("_tld")
    scheme: str = url_feats.pop("_scheme")

    warnings.append(
        "Notice: URLSimilarityIndex is approximated in live analysis. Offline PhiUSIIL benchmark computed "
        "similarity against the true targeted brand, which is unverified during real-time inference."
    )
    if url_feats["IsDomainIP"]:
        warnings.append("Hostname is an IP address; TLD features are approximated.")
    if url_feats["TLDLegitimateProb"] == _DEFAULT_TLD_LEGIT_PROB:
        warnings.append(f"TLD '{tld}' not in local probability table; using default {_DEFAULT_TLD_LEGIT_PROB}.")

    # Phase 2: SSRF-protected page content fetch
    page_feats, fetch_error = _extract_page_features(url, hostname, scheme, timeout=timeout)
    if fetch_error:
        warnings.append(f"Page fetch notice: {fetch_error}. HTML features defaulted to 0.")

    url_feats.update(page_feats)
    url_feats["_hostname"] = hostname
    url_feats["_registered_domain"] = reg_domain
    url_feats["_fetch_error"] = fetch_error
    url_feats["_warnings"] = warnings

    return url_feats


def features_to_vector(feature_dict: Dict[str, Any]) -> List[float]:
    """Convert feature dict to exact ordered 50-element float list."""
    from services.feature_schema import FEATURE_NAMES

    vector: List[float] = []
    for name in FEATURE_NAMES:
        val = feature_dict.get(name, 0.0)
        try:
            vector.append(float(val))
        except (TypeError, ValueError):
            vector.append(0.0)
    return vector

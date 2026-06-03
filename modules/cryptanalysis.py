"""
Cryptanalysis utilities: frequency analysis, IoC, entropy, bigrams, etc.
"""
import numpy as np
import string
from collections import Counter
import math


ENGLISH_FREQ = {
    'E': 12.70, 'T': 9.06, 'A': 8.17, 'O': 7.51, 'I': 6.97, 'N': 6.75,
    'S': 6.33, 'H': 6.09, 'R': 5.99, 'D': 4.25, 'L': 4.03, 'C': 2.78,
    'U': 2.76, 'M': 2.41, 'W': 2.36, 'F': 2.23, 'G': 2.02, 'Y': 1.97,
    'P': 1.93, 'B': 1.49, 'V': 0.98, 'K': 0.77, 'J': 0.15, 'X': 0.15,
    'Q': 0.10, 'Z': 0.07
}

ENGLISH_BIGRAMS = [
    'TH', 'HE', 'IN', 'ER', 'AN', 'RE', 'ND', 'AT', 'ON', 'NT',
    'HA', 'ES', 'ST', 'EN', 'ED', 'TO', 'IT', 'OU', 'EA', 'HI',
    'IS', 'OR', 'TI', 'AS', 'TE', 'ET', 'NG', 'OF', 'AL', 'DE'
]


def clean_text(text: str) -> str:
    return ''.join(c.upper() for c in text if c.isalpha())


def letter_frequency(text: str) -> dict:
    text = clean_text(text)
    n = max(len(text), 1)
    counts = Counter(text)
    return {ch: counts.get(ch, 0) / n * 100 for ch in string.ascii_uppercase}


def index_of_coincidence(text: str) -> float:
    text = clean_text(text)
    n = len(text)
    if n < 2:
        return 0.0
    counts = Counter(text)
    return sum(c * (c - 1) for c in counts.values()) / (n * (n - 1))


def entropy(text: str) -> float:
    text = clean_text(text)
    n = len(text)
    if n == 0:
        return 0.0
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values() if c > 0)


def chi_squared_english(text: str) -> float:
    text = clean_text(text)
    n = len(text)
    if n == 0:
        return 0.0
    counts = Counter(text)
    total = 0.0
    for ch in string.ascii_uppercase:
        obs = counts.get(ch, 0)
        exp = ENGLISH_FREQ[ch] / 100 * n
        if exp > 0:
            total += (obs - exp) ** 2 / exp
    return total


def bigram_frequency(text: str) -> dict:
    text = clean_text(text)
    bigrams = [text[i:i+2] for i in range(len(text) - 1)]
    total = max(len(bigrams), 1)
    counts = Counter(bigrams)
    return {bg: counts.get(bg, 0) / total * 100 for bg in ENGLISH_BIGRAMS}


def top_bigrams(text: str, n=10) -> list:
    text = clean_text(text)
    bigrams = [text[i:i+2] for i in range(len(text) - 1)]
    return Counter(bigrams).most_common(n)


def kasiski_distances(text: str, min_len: int = 3) -> list:
    """Find repeated substrings and their spacing (Kasiski test)."""
    text = clean_text(text)
    distances = []
    seen = {}
    for i in range(len(text) - min_len):
        trig = text[i:i + min_len]
        if trig in seen:
            dist = i - seen[trig]
            distances.append(dist)
        seen[trig] = i
    return distances


def probable_key_lengths(distances: list, max_len: int = 20) -> list:
    if not distances:
        return []
    gcd_counts = Counter()
    for d in distances:
        for k in range(2, max_len + 1):
            if d % k == 0:
                gcd_counts[k] += 1
    total = sum(gcd_counts.values()) or 1
    return [(k, c / total) for k, c in sorted(gcd_counts.items(), key=lambda x: -x[1])[:5]]


def friedman_key_length(text: str, max_len: int = 20) -> int:
    text = clean_text(text)
    ioc = index_of_coincidence(text)
    # Theoretical formula: k ≈ 0.0265 * n / ((n-1)*ioc - 0.0385*n + 0.0650)
    n = len(text)
    if n < 2:
        return 1
    denom = (n - 1) * ioc - 0.0385 * n + 0.0650
    if abs(denom) < 1e-9:
        return 1
    k = 0.0265 * n / denom
    return max(1, min(max_len, round(k)))


def analyze_text(text: str) -> dict:
    """Full cryptanalysis summary."""
    clean = clean_text(text)
    freq = letter_frequency(text)
    ioc = index_of_coincidence(text)
    ent = entropy(text)
    chi = chi_squared_english(text)
    top_bg = top_bigrams(text, 10)
    dists = kasiski_distances(text)
    key_lens = probable_key_lengths(dists)
    friedman_kl = friedman_key_length(text)

    # Plaintext score: high IoC (~0.065) + low chi + low entropy
    ioc_score = min(100, ioc / 0.065 * 80)
    chi_score = max(0, 100 - min(chi / 10, 100))
    entropy_score = max(0, 100 - (ent / 4.7) * 40)
    plaintext_likeness = (ioc_score * 0.4 + chi_score * 0.4 + entropy_score * 0.2)

    return {
        'length': len(clean),
        'frequency': freq,
        'ioc': round(ioc, 5),
        'entropy': round(ent, 4),
        'chi_squared': round(chi, 2),
        'top_bigrams': top_bg,
        'probable_key_lengths': key_lens,
        'friedman_key_length': friedman_kl,
        'plaintext_likeness': round(plaintext_likeness, 1),
        'ioc_english': 0.0667,
        'ioc_random': 0.0385,
    }

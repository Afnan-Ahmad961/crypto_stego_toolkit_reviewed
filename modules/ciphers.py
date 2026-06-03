"""
Classical Ciphers: Vigenere, Playfair, Hill
"""
import numpy as np
import string
from collections import Counter


# ─────────────────────────── helpers ────────────────────────────

def clean_text(text: str, keep_spaces=False) -> str:
    text = text.upper()
    if keep_spaces:
        return ''.join(c for c in text if c.isalpha() or c == ' ')
    return ''.join(c for c in text if c.isalpha())


def frequency_analysis(text: str) -> dict:
    text = clean_text(text)
    total = len(text)
    if total == 0:
        return {}
    counts = Counter(text)
    return {ch: counts.get(ch, 0) / total * 100 for ch in string.ascii_uppercase}


ENGLISH_FREQ = {
    'E': 12.70, 'T': 9.06, 'A': 8.17, 'O': 7.51, 'I': 6.97, 'N': 6.75,
    'S': 6.33, 'H': 6.09, 'R': 5.99, 'D': 4.25, 'L': 4.03, 'C': 2.78,
    'U': 2.76, 'M': 2.41, 'W': 2.36, 'F': 2.23, 'G': 2.02, 'Y': 1.97,
    'P': 1.93, 'B': 1.49, 'V': 0.98, 'K': 0.77, 'J': 0.15, 'X': 0.15,
    'Q': 0.10, 'Z': 0.07
}


def index_of_coincidence(text: str) -> float:
    text = clean_text(text)
    n = len(text)
    if n < 2:
        return 0.0
    counts = Counter(text)
    num = sum(c * (c - 1) for c in counts.values())
    denom = n * (n - 1)
    return num / denom


def chi_squared(text: str) -> float:
    text = clean_text(text)
    n = len(text)
    if n == 0:
        return 0.0
    counts = Counter(text)
    score = 0.0
    for ch in string.ascii_uppercase:
        observed = counts.get(ch, 0)
        expected = ENGLISH_FREQ[ch] / 100 * n
        if expected > 0:
            score += (observed - expected) ** 2 / expected
    return score


# ─────────────────────────── Vigenère ────────────────────────────

class VigenereCipher:
    name = "Vigenère"

    @staticmethod
    def encrypt(plaintext: str, key: str) -> str:
        key = clean_text(key)
        if not key:
            return plaintext
        ct = []
        ki = 0
        for ch in plaintext:
            if ch.isalpha():
                shift = ord(key[ki % len(key)]) - 65
                base = 65 if ch.isupper() else 97
                ct.append(chr((ord(ch.upper()) - 65 + shift) % 26 + base))
                ki += 1
            else:
                ct.append(ch)
        return ''.join(ct)

    @staticmethod
    def decrypt(ciphertext: str, key: str) -> str:
        key = clean_text(key)
        if not key:
            return ciphertext
        pt = []
        ki = 0
        for ch in ciphertext:
            if ch.isalpha():
                shift = ord(key[ki % len(key)]) - 65
                base = 65 if ch.isupper() else 97
                pt.append(chr((ord(ch.upper()) - 65 - shift) % 26 + base))
                ki += 1
            else:
                pt.append(ch)
        return ''.join(pt)

    @staticmethod
    def kasiski_key_length(ciphertext: str, max_key_len: int = 20) -> list:
        """Estimate key length via Kasiski test + IoC."""
        ct = clean_text(ciphertext)
        results = []
        for kl in range(1, max_key_len + 1):
            iocs = []
            for start in range(kl):
                sub = ct[start::kl]
                iocs.append(index_of_coincidence(sub))
            avg_ioc = np.mean(iocs)
            results.append({'key_len': kl, 'avg_ioc': avg_ioc})
        return sorted(results, key=lambda x: -x['avg_ioc'])[:5]

    @staticmethod
    def suggest_key(ciphertext: str, key_len: int) -> str:
        ct = clean_text(ciphertext)
        key = []
        for i in range(key_len):
            sub = ct[i::key_len]
            freq = Counter(sub)
            # Most frequent letter likely maps to E
            most_common = freq.most_common(1)[0][0]
            shift = (ord(most_common) - ord('E')) % 26
            key.append(chr(shift + 65))
        return ''.join(key)


# ─────────────────────────── Playfair ────────────────────────────

class PlayfairCipher:
    name = "Playfair"

    @staticmethod
    def _build_matrix(key: str) -> list:
        key = clean_text(key).replace('J', 'I')
        seen = []
        for ch in key + string.ascii_uppercase:
            ch = ch.replace('J', 'I')
            if ch not in seen:
                seen.append(ch)
        return [seen[i*5:(i+1)*5] for i in range(5)]

    @staticmethod
    def _find(matrix, ch) -> tuple:
        ch = 'I' if ch == 'J' else ch
        for r, row in enumerate(matrix):
            if ch in row:
                return r, row.index(ch)
        return 0, 0

    @classmethod
    def _prepare(cls, text: str) -> str:
        text = clean_text(text).replace('J', 'I')
        pairs = []
        i = 0
        while i < len(text):
            a = text[i]
            if i + 1 >= len(text):
                pairs.append(a + 'X')
                i += 1
            elif text[i] == text[i+1]:
                pairs.append(a + 'X')
                i += 1
            else:
                pairs.append(a + text[i+1])
                i += 2
        return ''.join(pairs)

    @classmethod
    def encrypt(cls, plaintext: str, key: str) -> str:
        matrix = cls._build_matrix(key)
        prepared = cls._prepare(plaintext)
        ct = []
        for i in range(0, len(prepared), 2):
            a, b = prepared[i], prepared[i+1]
            ra, ca = cls._find(matrix, a)
            rb, cb = cls._find(matrix, b)
            if ra == rb:
                ct += [matrix[ra][(ca+1)%5], matrix[rb][(cb+1)%5]]
            elif ca == cb:
                ct += [matrix[(ra+1)%5][ca], matrix[(rb+1)%5][cb]]
            else:
                ct += [matrix[ra][cb], matrix[rb][ca]]
        return ''.join(ct)

    @classmethod
    def decrypt(cls, ciphertext: str, key: str) -> str:
        matrix = cls._build_matrix(key)
        ct = clean_text(ciphertext)
        if len(ct) % 2 != 0:
            ct += 'X'
        pt = []
        for i in range(0, len(ct), 2):
            a, b = ct[i], ct[i+1]
            ra, ca = cls._find(matrix, a)
            rb, cb = cls._find(matrix, b)
            if ra == rb:
                pt += [matrix[ra][(ca-1)%5], matrix[rb][(cb-1)%5]]
            elif ca == cb:
                pt += [matrix[(ra-1)%5][ca], matrix[(rb-1)%5][cb]]
            else:
                pt += [matrix[ra][cb], matrix[rb][ca]]
        result=''.join(pt)
        cleaned=[]
        i=0
        while i < len(result):
            if i>0 and i < len(result)-1 and result[i]=='X' and result[i-1]==result[i+1]:
                i+=1
                continue
            cleaned.append(result[i]); i+=1
        result=''.join(cleaned)
        if result.endswith('X'):
            result=result[:-1]
        return result

    @classmethod
    def get_matrix(cls, key: str) -> list:
        return cls._build_matrix(key)


# ─────────────────────────── Hill ────────────────────────────────

class HillCipher:
    name = "Hill"

    @staticmethod
    def _mod_inverse(a, m=26):
        for x in range(1, m):
            if (a * x) % m == 1:
                return x
        return None

    @staticmethod
    def _matrix_mod_inverse(matrix, mod=26):
        mat = np.array(matrix, dtype=int)
        det = int(round(np.linalg.det(mat))) % mod
        det = det % mod
        det_inv = HillCipher._mod_inverse(det, mod)
        if det_inv is None:
            raise ValueError("Matrix is not invertible mod 26. Choose a different key matrix.")
        n = mat.shape[0]
        if n == 2:
            adj = np.array([[mat[1,1], -mat[0,1]], [-mat[1,0], mat[0,0]]], dtype=int)
        else:
            cofactors = np.zeros_like(mat)
            for r in range(n):
                for c in range(n):
                    minor = np.delete(np.delete(mat, r, axis=0), c, axis=1)
                    cofactors[r,c] = ((-1)**(r+c)) * int(round(np.linalg.det(minor)))
            adj = cofactors.T
        return (det_inv * adj) % mod

    @classmethod
    def encrypt(cls, plaintext: str, key_matrix: list) -> str:
        pt = clean_text(plaintext)
        n = len(key_matrix)
        # Pad
        while len(pt) % n != 0:
            pt += 'X'
        mat = np.array(key_matrix, dtype=int)
        ct = []
        for i in range(0, len(pt), n):
            vec = np.array([ord(c) - 65 for c in pt[i:i+n]])
            res = (mat @ vec) % 26
            ct.extend([chr(int(x) + 65) for x in res])
        return ''.join(ct)

    @classmethod
    def decrypt(cls, ciphertext: str, key_matrix: list) -> str:
        ct = clean_text(ciphertext)
        n = len(key_matrix)
        inv = cls._matrix_mod_inverse(key_matrix)
        pt = []
        for i in range(0, len(ct), n):
            if i + n > len(ct):
                break
            vec = np.array([ord(c) - 65 for c in ct[i:i+n]])
            res = (inv @ vec) % 26
            pt.extend([chr(int(x) + 65) for x in res])
        return ''.join(pt)

    @staticmethod
    def default_key_2x2() -> list:
        # det = 3*5 - 7*2 = 15-14 = 1  → invertible mod 26
        return [[3, 7], [2, 5]]

    @staticmethod
    def default_key_3x3() -> list:
        # det = 1  → invertible mod 26
        return [[1, 2, 3], [0, 1, 4], [5, 6, 0]]

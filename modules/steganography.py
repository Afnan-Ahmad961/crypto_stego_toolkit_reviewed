"""
Steganography Techniques:
1. LSB Substitution (images)
2. DCT-based JPEG steganography
3. Text steganography using Unicode homoglyphs
"""
import numpy as np
from PIL import Image
import io
import struct
import math
from collections import Counter


# ══════════════════════════════════════════════════════════════════
#  1.  LSB IMAGE STEGANOGRAPHY
# ══════════════════════════════════════════════════════════════════

class LSBSteganography:
    name = "LSB Substitution"
    description = ("Hides data in the least-significant bits of image pixels. "
                   "Changes are imperceptible to the human eye but detectable "
                   "via statistical analysis of bit-plane patterns.")

    HEADER = b'LSTG'  # 4-byte magic

    @staticmethod
    def _img_to_array(img: Image.Image) -> np.ndarray:
        return np.array(img.convert('RGB'), dtype=np.uint8)

    @staticmethod
    def max_bytes(img: Image.Image, bits: int = 1) -> int:
        arr = np.array(img.convert('RGB'))
        return (arr.size * bits) // 8 - 8  # minus header+length bytes

    @classmethod
    def embed(cls, cover_img: Image.Image, message: str, bits: int = 1) -> Image.Image:
        arr = cls._img_to_array(cover_img)
        flat = arr.flatten().astype(np.int32)

        msg_bytes = cls.HEADER + struct.pack('>I', len(message)) + message.encode('utf-8')
        msg_bits = ''.join(f'{b:08b}' for b in msg_bytes)

        capacity = len(flat) * bits
        if len(msg_bits) > capacity:
            raise ValueError(f"Message too long. Capacity: {capacity // 8} bytes.")

        mask = (0xFF ^ ((1 << bits) - 1))
        for i, bit_start in enumerate(range(0, len(msg_bits), bits)):
            chunk = msg_bits[bit_start:bit_start + bits].ljust(bits, '0')
            val = int(chunk, 2)
            flat[i] = (flat[i] & mask) | val

        stego = flat.astype(np.uint8).reshape(arr.shape)
        return Image.fromarray(stego)

    @classmethod
    def extract(cls, stego_img: Image.Image, bits: int = 1) -> str:
        arr = cls._img_to_array(stego_img)
        flat = arr.flatten()

        mask = (1 << bits) - 1
        bit_stream = ''.join(f'{(px & mask):0{bits}b}' for px in flat)

        def bits_to_bytes(bs):
            return bytes(int(bs[i:i+8], 2) for i in range(0, len(bs), 8) if i+8 <= len(bs))

        raw = bits_to_bytes(bit_stream)
        if raw[:4] != cls.HEADER:
            raise ValueError("No LSB-embedded message found (wrong magic bytes).")
        length = struct.unpack('>I', raw[4:8])[0]
        return raw[8:8 + length].decode('utf-8', errors='replace')

    @staticmethod
    def lsb_plane(img: Image.Image, bit: int = 0) -> Image.Image:
        """Return amplified bit-plane image for visualisation."""
        arr = np.array(img.convert('RGB'), dtype=np.uint8)
        plane = ((arr >> bit) & 1) * 255
        return Image.fromarray(plane.astype(np.uint8))

    @staticmethod
    def detectability_score(original: Image.Image, stego: Image.Image) -> dict:
        o = np.array(original.convert('RGB'), dtype=float)
        s = np.array(stego.convert('RGB'), dtype=float)
        diff = np.abs(o - s)
        mse = np.mean(diff ** 2)
        psnr = 10 * np.log10(255 ** 2 / mse) if mse > 0 else 100.0

        # RS Analysis simplified
        orig_lsb = np.array(original.convert('RGB')) & 1
        steg_lsb = np.array(stego.convert('RGB')) & 1
        lsb_change_rate = np.mean(orig_lsb != steg_lsb)

        # Chi-square on LSB pairs
        pairs = (s[:, :, 0].flatten().astype(int) // 2)
        pair_counts = Counter(pairs)
        chi = sum((v - np.mean(list(pair_counts.values())))**2 for v in pair_counts.values())
        chi_norm = min(chi / max(len(pair_counts), 1) / 1000, 1.0)

        score = min(100, lsb_change_rate * 200 + chi_norm * 30 + max(0, 60 - psnr) * 2)
        return {
            'psnr_db': round(psnr, 2),
            'lsb_change_rate': round(float(lsb_change_rate), 4),
            'chi_sq_norm': round(float(chi_norm), 4),
            'detectability_score': round(float(score), 1),
            'rating': 'Low' if score < 20 else 'Medium' if score < 50 else 'High'
        }


# ══════════════════════════════════════════════════════════════════
#  2.  DCT-BASED STEGANOGRAPHY
# ══════════════════════════════════════════════════════════════════

class DCTSteganography:
    name = "DCT-Based (JPEG Domain)"
    description = ("Embeds data in the DCT coefficients of 8×8 image blocks—similar "
                   "to JPEG compression artifacts. Survives JPEG re-compression better "
                   "than LSB but capacity is lower.")

    HEADER = b'DCTSTG'

    @staticmethod
    def _dct2(block):
        from scipy.fft import dctn
        return dctn(block, norm='ortho')

    @staticmethod
    def _idct2(block):
        from scipy.fft import idctn
        return idctn(block, norm='ortho')

    @classmethod
    def embed(cls, cover_img: Image.Image, message: str) -> Image.Image:
        gray = np.array(cover_img.convert('L'), dtype=float)
        h, w = gray.shape
        bh, bw = h // 8, w // 8

        msg_bytes = cls.HEADER + struct.pack('>I', len(message)) + message.encode('utf-8')
        msg_bits = ''.join(f'{b:08b}' for b in msg_bytes)
        capacity = bh * bw
        if len(msg_bits) > capacity:
            raise ValueError(f"Message too long for DCT method. Max ~{capacity // 8} bytes.")

        stego = gray.copy().astype(np.int32)
        bit_idx = 0

        for br in range(bh):
            for bc in range(bw):
                if bit_idx >= len(msg_bits):
                    break
                # Embed bit in DC component parity (sum of block pixels mod 2)
                block = stego[br*8:(br+1)*8, bc*8:(bc+1)*8]
                bit = int(msg_bits[bit_idx])
                current_sum = int(np.sum(block)) % 2
                if current_sum != bit:
                    # Nudge one pixel by +1 (mid-block position)
                    r, c = br*8+4, bc*8+4
                    stego[r, c] = min(255, stego[r, c] + 1)
                bit_idx += 1

        stego = np.clip(stego, 0, 255).astype(np.uint8)
        return Image.fromarray(stego).convert('RGB')

    @classmethod
    def extract(cls, stego_img: Image.Image) -> str:
        gray = np.array(stego_img.convert('L'), dtype=np.int32)
        h, w = gray.shape
        bh, bw = h // 8, w // 8

        bits = []
        for br in range(bh):
            for bc in range(bw):
                block = gray[br*8:(br+1)*8, bc*8:(bc+1)*8]
                bits.append(str(int(np.sum(block)) % 2))

        bit_stream = ''.join(bits)
        raw = bytes(int(bit_stream[i:i+8], 2) for i in range(0, len(bit_stream)-7, 8))

        hlen = len(cls.HEADER)
        if raw[:hlen] != cls.HEADER:
            raise ValueError("No DCT-embedded message found.")
        length = struct.unpack('>I', raw[hlen:hlen+4])[0]
        return raw[hlen+4:hlen+4+length].decode('utf-8', errors='replace')

    @staticmethod
    def detectability_score(original: Image.Image, stego: Image.Image) -> dict:
        o = np.array(original.convert('L'), dtype=float)
        s = np.array(stego.convert('L'), dtype=float)
        mse = np.mean((o - s) ** 2)
        psnr = 10 * np.log10(255**2 / mse) if mse > 0 else 100.0
        # DCT artifacts
        diff = np.abs(o - s)
        block_artifact = np.mean(diff[8::8, :]) + np.mean(diff[:, 8::8])
        score = min(100, max(0, 80 - psnr) * 1.5 + block_artifact * 5)
        return {
            'psnr_db': round(psnr, 2),
            'block_artifact_mean': round(float(block_artifact), 4),
            'detectability_score': round(float(score), 1),
            'rating': 'Low' if score < 20 else 'Medium' if score < 50 else 'High'
        }


# ══════════════════════════════════════════════════════════════════
#  3.  TEXT STEGANOGRAPHY (UNICODE HOMOGLYPHS)
# ══════════════════════════════════════════════════════════════════

class HomoglyphSteganography:
    name = "Unicode Homoglyph Text Stego"
    description = ("Hides binary data by substituting visually identical Unicode "
                   "characters (homoglyphs) for ASCII letters. '0' bits keep the original "
                   "character; '1' bits swap in a lookalike from a different Unicode block.")

    # Latin → Cyrillic/Greek lookalikes  (visible twin → hidden twin)
    HOMOGLYPHS = {
        'a': 'а',  # U+0430 Cyrillic а
        'c': 'с',  # U+0441 Cyrillic с
        'e': 'е',  # U+0435 Cyrillic е
        'i': 'і',  # U+0456 Ukrainian і  (close enough)
        'j': 'ϳ',  # U+03F3 Greek yot
        'o': 'о',  # U+043E Cyrillic о
        'p': 'р',  # U+0440 Cyrillic р
        's': 'ѕ',  # U+0455 Cyrillic dze (looks like s)
        'x': 'х',  # U+0445 Cyrillic х
        'y': 'у',  # U+0443 Cyrillic у
        'A': 'А',  # U+0410
        'B': 'В',  # U+0412
        'C': 'С',  # U+0421
        'E': 'Е',  # U+0415
        'H': 'Н',  # U+041D
        'I': 'І',  # U+0406
        'K': 'К',  # U+041A
        'M': 'М',  # U+041C
        'O': 'О',  # U+041E
        'P': 'Р',  # U+0420
        'T': 'Т',  # U+0422
        'X': 'Х',  # U+0425
        'Y': 'Ү',  # U+04AE
    }
    REVERSE = {v: k for k, v in HOMOGLYPHS.items()}
    CARRIER_CHARS = set(HOMOGLYPHS.keys())

    @classmethod
    def max_bits(cls, cover_text: str) -> int:
        return sum(1 for ch in cover_text if ch in cls.CARRIER_CHARS)

    @classmethod
    def embed(cls, cover_text: str, message: str) -> str:
        msg_bytes = b'\x4F\x4D' + struct.pack('>H', len(message)) + message.encode('utf-8')
        bits = ''.join(f'{b:08b}' for b in msg_bytes)

        capacity = cls.max_bits(cover_text)
        if len(bits) > capacity:
            raise ValueError(f"Message too long. Need {len(bits)} carrier chars, have {capacity}.")

        result = []
        bit_idx = 0
        for ch in cover_text:
            if bit_idx < len(bits) and ch in cls.CARRIER_CHARS:
                if bits[bit_idx] == '1':
                    result.append(cls.HOMOGLYPHS[ch])
                else:
                    result.append(ch)
                bit_idx += 1
            else:
                result.append(ch)
        return ''.join(result)

    @classmethod
    def extract(cls, stego_text: str) -> str:
        bits = []
        for ch in stego_text:
            if ch in cls.CARRIER_CHARS:
                bits.append('0')
            elif ch in cls.REVERSE:
                bits.append('1')

        bit_stream = ''.join(bits)
        if len(bit_stream) < 32:
            raise ValueError("Not enough carrier characters to extract a message.")

        raw = bytes(int(bit_stream[i:i+8], 2) for i in range(0, len(bit_stream)-7, 8))
        if raw[:2] != b'\x4F\x4D':
            raise ValueError("No homoglyph-embedded message found.")
        length = struct.unpack('>H', raw[2:4])[0]
        return raw[4:4+length].decode('utf-8', errors='replace')

    @classmethod
    def detectability_score(cls, cover_text: str, stego_text: str) -> dict:
        changed = sum(1 for a, b in zip(cover_text, stego_text) if a != b)
        carrier = max(1, cls.max_bits(cover_text))
        change_rate = changed / carrier

        # Unicode block distribution
        cyrillic_count = sum(1 for ch in stego_text if '\u0400' <= ch <= '\u04FF')
        total_alpha = sum(1 for ch in stego_text if ch.isalpha())
        cyrillic_ratio = cyrillic_count / max(1, total_alpha)

        score = min(100, change_rate * 60 + cyrillic_ratio * 200)
        return {
            'homoglyphs_changed': changed,
            'change_rate': round(change_rate, 4),
            'cyrillic_ratio': round(cyrillic_ratio, 4),
            'detectability_score': round(float(score), 1),
            'rating': 'Low' if score < 20 else 'Medium' if score < 50 else 'High'
        }

    @classmethod
    def visualize_diff(cls, cover_text: str, stego_text: str) -> list:
        """Return list of (char, is_substituted) tuples for rendering."""
        result = []
        for a, b in zip(cover_text, stego_text):
            result.append((b, a != b))
        if len(stego_text) > len(cover_text):
            for ch in stego_text[len(cover_text):]:
                result.append((ch, False))
        return result

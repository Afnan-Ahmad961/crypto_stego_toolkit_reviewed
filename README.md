# Visual Cryptography & Steganography Toolkit

A comprehensive interactive dashboard demonstrating **6 techniques** — three classical ciphers and three steganography methods — with real-time cryptanalysis, automated frequency analysis, and statistical detectability scoring.

---

## Features

### 🔑 Classical Ciphers
| Cipher | Method | Key Type |
|--------|--------|----------|
| **Vigenère** | Polyalphabetic substitution | Keyword string |
| **Playfair** | Digraph substitution on 5×5 matrix | Keyword string |
| **Hill** | Matrix multiplication mod 26 | 2×2 or 3×3 integer matrix |

### 🖼️ Image Steganography
| Technique | Domain | Capacity |
|-----------|--------|----------|
| **LSB Substitution** | Spatial (pixel LSBs) | High (~capacity/8 bytes) |
| **DCT-Based** | Frequency (block parity) | Medium (~W×H/64 bytes) |

### 📝 Text Steganography
| Technique | Method |
|-----------|--------|
| **Unicode Homoglyphs** | Substitutes ASCII letters with Cyrillic lookalikes |

### 🔬 Cryptanalysis Lab
- **Frequency analysis** — letter distributions vs. English baseline
- **Index of Coincidence** — distinguishes mono vs polyalphabetic ciphers
- **Chi-squared test** — quantifies deviation from English
- **Bigram heatmap** — 26×26 digraph frequency visualisation
- **Kasiski test** — estimates Vigenère key length via repeated substrings
- **Friedman test** — algebraic key-length estimation
- **Detectability score** — PSNR, LSB change rate, χ² steganalysis for images; Cyrillic-ratio detection for text

---

## Quick Start

```bash
# Option 1: launch script (creates venv automatically)
bash run.sh

# Option 2: manual
pip install -r requirements.txt
streamlit run app.py
```

Open **http://localhost:8501** in your browser.

---

## Project Structure

```
crypto_stego_toolkit/
├── app.py                   # Streamlit dashboard (main entry)
├── run.sh                   # One-click launcher
├── requirements.txt
└── modules/
    ├── ciphers.py           # Vigenère, Playfair, Hill
    ├── steganography.py     # LSB, DCT, Homoglyph
    ├── cryptanalysis.py     # IoC, chi², entropy, Kasiski, Friedman
    └── visualizations.py   # Plotly chart builders
```

---

## Tech Stack
- **Python 3.9+**
- **Streamlit** — dashboard framework
- **Pillow / PIL** — image I/O and manipulation
- **NumPy** — numerical operations, matrix math
- **SciPy** — DCT/IDCT transforms
- **Plotly** — interactive charts (frequency bars, IoC gauge, bigram heatmap, radar)

---

## Usage Tips

### Cipher Workflow
1. Go to **Classical Ciphers** → pick a tab
2. Enter plaintext and key → click **Run**
3. Copy ciphertext → paste into **Cryptanalysis Lab** Text B
4. Click **Analyse Both Texts** for side-by-side statistics

### Image Steganography Workflow
1. Go to **Image Steganography** → LSB or DCT tab
2. Upload a cover image (or use the generated gradient)
3. Type your secret message → click **Embed**
4. Download the stego PNG
5. Re-upload under **Extract** to verify recovery

### Text Steganography Workflow
1. Go to **Text Steganography**
2. Paste your cover text (longer text = more capacity)
3. Type secret message → click **Embed Homoglyphs**
4. Copy the stego text (looks identical visually)
5. Switch to **Extract** tab → paste stego text → **Extract**
6. Use **Visualise Diff** to see substituted characters highlighted

---

## Detectability Scoring

| Metric | Image (LSB) | Image (DCT) | Text (Homoglyph) |
|--------|------------|-------------|-----------------|
| PSNR | ✓ | ✓ | — |
| LSB change rate | ✓ | — | — |
| Chi-squared | ✓ | — | — |
| Block artifact | — | ✓ | — |
| Cyrillic ratio | — | — | ✓ |
| Change rate | — | — | ✓ |

Score 0–100: **Low** (<20) · **Medium** (20–50) · **High** (>50)

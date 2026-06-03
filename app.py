"""
Visual Cryptography & Steganography Toolkit
Streamlit Dashboard  —  main entry point
"""
import streamlit as st
import numpy as np
from PIL import Image
import io, base64, textwrap, sys, os

sys.path.insert(0, os.path.dirname(__file__))

from modules.ciphers import VigenereCipher, PlayfairCipher, HillCipher, frequency_analysis, index_of_coincidence, chi_squared
from modules.steganography import LSBSteganography, DCTSteganography, HomoglyphSteganography
from modules.cryptanalysis import analyze_text, letter_frequency
from modules.visualizations import (
    frequency_comparison_chart, ioc_gauge, bigram_heatmap,
    lsb_bitplane_chart, detectability_radar, key_length_bar, pixel_histogram
)

# ─────────────────────────── page config ─────────────────────────
st.set_page_config(
    page_title="Visual Cryptography & Steganography Toolkit",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─────────────────────────── CSS ─────────────────────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;600;700&family=Syne:wght@400;700;800&display=swap');

:root {
  --bg: #0D0B14;
  --surface: #13101F;
  --surface2: #1C1730;
  --border: rgba(167,139,250,0.18);
  --accent1: #A78BFA;
  --accent2: #34D399;
  --accent3: #FB7185;
  --accent4: #FBBF24;
  --text: #E8E0F0;
  --muted: #7C6FA0;
}

html, body, [data-testid="stAppViewContainer"] {
    background: var(--bg) !important;
    color: var(--text);
    font-family: 'JetBrains Mono', monospace;
}

[data-testid="stSidebar"] {
    background: var(--surface) !important;
    border-right: 1px solid var(--border);
}

[data-testid="stSidebar"] * { color: var(--text) !important; }

h1, h2, h3 { font-family: 'Syne', sans-serif !important; letter-spacing: -0.02em; }

.stTabs [data-baseweb="tab-list"] {
    background: var(--surface2);
    border-radius: 12px;
    padding: 4px;
    gap: 4px;
}
.stTabs [data-baseweb="tab"] {
    background: transparent;
    color: var(--muted) !important;
    border-radius: 8px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
    padding: 8px 18px;
    border: none;
}
.stTabs [aria-selected="true"] {
    background: var(--accent1) !important;
    color: #0D0B14 !important;
    font-weight: 700;
}

.stButton > button {
    background: linear-gradient(135deg, var(--accent1), #7C3AED) !important;
    color: white !important;
    border: none !important;
    border-radius: 10px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-weight: 600;
    padding: 0.5rem 1.2rem;
    transition: all 0.2s;
}
.stButton > button:hover {
    transform: translateY(-1px);
    box-shadow: 0 6px 20px rgba(167,139,250,0.4) !important;
}

.stTextInput > div > div, .stTextArea > div > textarea, .stSelectbox > div > div {
    background: var(--surface2) !important;
    border: 1px solid var(--border) !important;
    color: var(--text) !important;
    border-radius: 10px !important;
    font-family: 'JetBrains Mono', monospace;
}

.metric-card {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px 22px;
    margin: 6px 0;
    position: relative;
    overflow: hidden;
}
.metric-card::before {
    content: '';
    position: absolute;
    top: 0; left: 0;
    width: 4px; height: 100%;
    background: var(--accent1);
    border-radius: 4px 0 0 4px;
}
.metric-card.green::before { background: var(--accent2); }
.metric-card.red::before { background: var(--accent3); }
.metric-card.yellow::before { background: var(--accent4); }
.metric-label { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.1em; }
.metric-value { color: var(--text); font-size: 22px; font-weight: 700; margin: 4px 0 0; }

.cipher-output {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 16px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 13px;
    color: var(--accent2);
    word-break: break-all;
    line-height: 1.7;
    margin: 8px 0;
}

.stego-output {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 14px;
    font-size: 13px;
    line-height: 1.8;
    margin: 8px 0;
}

.section-header {
    display: flex;
    align-items: center;
    gap: 10px;
    margin: 24px 0 12px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
}

.badge {
    display: inline-block;
    padding: 3px 10px;
    border-radius: 20px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.08em;
}
.badge-low { background: rgba(52,211,153,0.2); color: var(--accent2); border: 1px solid rgba(52,211,153,0.3); }
.badge-medium { background: rgba(251,191,36,0.2); color: var(--accent4); border: 1px solid rgba(251,191,36,0.3); }
.badge-high { background: rgba(251,113,133,0.2); color: var(--accent3); border: 1px solid rgba(251,113,133,0.3); }

.playfair-matrix {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 4px;
    max-width: 200px;
    margin: 8px 0;
}
.playfair-cell {
    background: var(--surface2);
    border: 1px solid var(--border);
    color: var(--accent1);
    text-align: center;
    padding: 8px;
    border-radius: 6px;
    font-weight: 700;
    font-size: 15px;
}

.stSlider > div { color: var(--text) !important; }
[data-testid="stMetric"] { background: var(--surface2); border-radius: 10px; padding: 10px; }
[data-testid="stMetricValue"] { color: var(--accent1) !important; }

.hero-banner {
    background: linear-gradient(135deg, rgba(167,139,250,0.1) 0%, rgba(52,211,153,0.05) 100%);
    border: 1px solid var(--border);
    border-radius: 18px;
    padding: 28px 32px;
    margin-bottom: 24px;
    position: relative;
    overflow: hidden;
}
.hero-banner::after {
    content: '🔐';
    position: absolute;
    right: 24px; top: 50%;
    transform: translateY(-50%);
    font-size: 64px;
    opacity: 0.15;
}

div[data-testid="stExpander"] {
    background: var(--surface2) !important;
    border: 1px solid var(--border) !important;
    border-radius: 12px !important;
}

.stAlert { border-radius: 10px !important; }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────── helpers ─────────────────────────────

def metric_card(label, value, color='default'):
    cls = {'green': 'green', 'red': 'red', 'yellow': 'yellow'}.get(color, '')
    st.markdown(f"""
    <div class="metric-card {cls}">
      <div class="metric-label">{label}</div>
      <div class="metric-value">{value}</div>
    </div>""", unsafe_allow_html=True)


def rating_badge(rating: str):
    cls = {'Low': 'badge-low', 'Medium': 'badge-medium', 'High': 'badge-high'}.get(rating, 'badge-medium')
    return f'<span class="badge {cls}">{rating}</span>'


def img_to_bytes(img: Image.Image, fmt='PNG') -> bytes:
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def sample_image(w=256, h=256) -> Image.Image:
    """Generate a colourful gradient as a default cover image."""
    arr = np.zeros((h, w, 3), dtype=np.uint8)
    for i in range(h):
        for j in range(w):
            arr[i, j] = [(i * 255 // h), (j * 255 // w), ((i + j) * 128 // (h + w))]
    return Image.fromarray(arr)


SAMPLE_TEXT = (
    "The quick brown fox jumps over the lazy dog. "
    "Cryptography has been used for thousands of years to protect secret messages. "
    "The art and science of hiding information within other data is called steganography. "
    "Together they form the backbone of modern information security. "
    "From Caesar's simple substitution cipher to today's AES encryption, "
    "the battle between code-makers and code-breakers continues to shape history."
)

COVER_TEXT = (
    "The project proposal has been reviewed by the committee. "
    "All team members are expected to submit their reports by Friday afternoon. "
    "Please coordinate with your respective managers regarding the timeline. "
    "Resources will be allocated based on priority assessments completed this week. "
    "The annual conference is scheduled for next month in the main auditorium."
)


# ─────────────────────────── sidebar ─────────────────────────────

with st.sidebar:
    st.markdown("""
    <div style='text-align:center; padding: 16px 0 8px;'>
      <div style='font-family:Syne,sans-serif; font-size:20px; font-weight:800; 
                  background: linear-gradient(135deg,#A78BFA,#34D399); 
                  -webkit-background-clip:text; -webkit-text-fill-color:transparent;'>
        VCST
      </div>
      <div style='color:#7C6FA0; font-size:11px; letter-spacing:0.15em; margin-top:2px;'>
        VISUAL CRYPTO &amp; STEGO
      </div>
    </div>
    """, unsafe_allow_html=True)

    st.divider()
    section = st.radio(
        "Module",
        ["🏠 Overview", "🔑 Classical Ciphers", "🖼️ Image Steganography",
         "📝 Text Steganography", "🔬 Cryptanalysis Lab"],
        label_visibility='collapsed'
    )
    st.divider()
    st.markdown("<div style='color:#7C6FA0; font-size:11px; text-align:center;'>Powered by Python · Pillow · NumPy · Streamlit</div>", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════
#  OVERVIEW
# ══════════════════════════════════════════════════════════════════
if section == "🏠 Overview":
    st.markdown("""
    <div class='hero-banner'>
      <div style='font-family:Syne,sans-serif; font-size:32px; font-weight:800; 
                  background: linear-gradient(135deg,#A78BFA 30%,#34D399); 
                  -webkit-background-clip:text; -webkit-text-fill-color:transparent; line-height:1.2;'>
        Visual Cryptography &<br>Steganography Toolkit
      </div>
      <div style='color:#7C6FA0; margin-top:10px; max-width:520px; line-height:1.6; font-size:14px;'>
        Six techniques unified — three classical ciphers and three steganography methods —
        with real-time cryptanalysis, frequency analysis, and statistical detectability scoring.
      </div>
    </div>
    """, unsafe_allow_html=True)

    col1, col2, col3 = st.columns(3)

    with col1:
        st.markdown("### 🔑 Classical Ciphers")
        for name, desc in [
            ("Vigenère", "Polyalphabetic substitution with keyword; broken by Kasiski test"),
            ("Playfair", "Digraph substitution on 5×5 Polybius square; used in WWI"),
            ("Hill", "Linear algebra over Z₂₆; first cipher using matrix theory"),
        ]:
            st.markdown(f"""
            <div class='metric-card'>
              <div style='color:#A78BFA; font-weight:700; font-size:14px;'>{name}</div>
              <div style='color:#7C6FA0; font-size:12px; margin-top:4px; line-height:1.5;'>{desc}</div>
            </div>""", unsafe_allow_html=True)

    with col2:
        st.markdown("### 🖼️ Steganography")
        for name, desc in [
            ("LSB Substitution", "Hides bits in pixel LSBs; high capacity, low visual distortion"),
            ("DCT-Based", "Embeds in JPEG frequency domain; survives compression"),
            ("Unicode Homoglyphs", "Swaps ASCII chars for Cyrillic lookalikes in plain text"),
        ]:
            st.markdown(f"""
            <div class='metric-card green'>
              <div style='color:#34D399; font-weight:700; font-size:14px;'>{name}</div>
              <div style='color:#7C6FA0; font-size:12px; margin-top:4px; line-height:1.5;'>{desc}</div>
            </div>""", unsafe_allow_html=True)

    with col3:
        st.markdown("### 🔬 Analysis Tools")
        for name, desc in [
            ("Frequency Analysis", "Letter/bigram distribution vs. English baseline"),
            ("Index of Coincidence", "Distinguishes mono- vs polyalphabetic ciphers"),
            ("Detectability Score", "Multi-metric steganalysis: PSNR, χ², RS analysis"),
        ]:
            st.markdown(f"""
            <div class='metric-card yellow'>
              <div style='color:#FBBF24; font-weight:700; font-size:14px;'>{name}</div>
              <div style='color:#7C6FA0; font-size:12px; margin-top:4px; line-height:1.5;'>{desc}</div>
            </div>""", unsafe_allow_html=True)

    st.divider()
    st.markdown("### Quick-start Cheat Sheet")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("""
        **Cipher Workflow**
        1. Go to **Classical Ciphers**
        2. Pick Vigenère / Playfair / Hill
        3. Enter plaintext + key
        4. Encrypt → view ciphertext
        5. Switch to **Cryptanalysis Lab** for side-by-side analysis
        """)
    with c2:
        st.markdown("""
        **Steganography Workflow**
        1. Go to **Image / Text Steganography**
        2. Upload a cover image **or** paste cover text
        3. Type your secret message
        4. Embed → download stego output
        5. Re-upload to **Extract** and verify
        """)


# ══════════════════════════════════════════════════════════════════
#  CLASSICAL CIPHERS
# ══════════════════════════════════════════════════════════════════
elif section == "🔑 Classical Ciphers":
    st.title("Classical Ciphers")

    tab_vig, tab_play, tab_hill = st.tabs(["Vigenère", "Playfair", "Hill"])

    # ── Vigenère ──────────────────────────────────────────────────
    with tab_vig:
        st.markdown("#### Vigenère Cipher — Polyalphabetic Substitution")
        st.markdown("<div style='color:#7C6FA0; font-size:13px;'>Each letter is shifted by the corresponding letter of a repeating keyword. Key: <code>CRYPTO</code> → shifts 2,17,24,15,19,14</div>", unsafe_allow_html=True)

        col_in, col_out = st.columns(2)
        with col_in:
            mode_v = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True, key='vig_mode')
            pt_v = st.text_area("Input text", value=SAMPLE_TEXT[:120], height=130, key='vig_pt')
            key_v = st.text_input("Keyword", value="CRYPTO", key='vig_key')

            if st.button("⚡ Run Vigenère", key='vig_run'):
                if mode_v == "Encrypt":
                    result_v = VigenereCipher.encrypt(pt_v, key_v)
                else:
                    result_v = VigenereCipher.decrypt(pt_v, key_v)
                st.session_state['vig_result'] = result_v
                st.session_state['vig_input'] = pt_v

        with col_out:
            result_v = st.session_state.get('vig_result', '')
            st.markdown("**Output**")
            st.markdown(f"<div class='cipher-output'>{result_v or '— run cipher to see output —'}</div>", unsafe_allow_html=True)

            if result_v:
                inp = st.session_state.get('vig_input', pt_v)
                f_in = letter_frequency(inp)
                f_out = letter_frequency(result_v)
                fig = frequency_comparison_chart(f_in, f_out, 'Plaintext vs Ciphertext Frequency')
                st.plotly_chart(fig, use_container_width=True)

                c1, c2, c3 = st.columns(3)
                ioc_in = index_of_coincidence(inp)
                ioc_out = index_of_coincidence(result_v)
                c1.metric("IoC (input)", f"{ioc_in:.4f}")
                c2.metric("IoC (output)", f"{ioc_out:.4f}")
                c3.metric("χ² (output)", f"{chi_squared(result_v):.1f}")

        if result_v and mode_v == "Encrypt":
            with st.expander("🔍 Kasiski Analysis — Key Length Estimation"):
                klen = VigenereCipher.kasiski_key_length(result_v)
                st.markdown(f"**Top probable key lengths** (by IoC of substrings):")
                for item in klen:
                    bar = "█" * int(item['avg_ioc'] * 800)
                    st.markdown(f"`Key {item['key_len']:>2}:` {bar} `IoC={item['avg_ioc']:.4f}`")
                suggested = VigenereCipher.suggest_key(result_v, klen[0]['key_len'])
                st.markdown(f"**Suggested key** (freq attack, length {klen[0]['key_len']}): `{suggested}`")

    # ── Playfair ───────────────────────────────────────────────────
    with tab_play:
        st.markdown("#### Playfair Cipher — Digraph Substitution")
        st.markdown("<div style='color:#7C6FA0; font-size:13px;'>Encrypts pairs of letters using a 5×5 key square (I=J). Each digraph is transformed by row, column, or rectangle rules.</div>", unsafe_allow_html=True)

        col_in, col_out = st.columns(2)
        with col_in:
            mode_p = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True, key='play_mode')
            pt_p = st.text_area("Input text", value="HIDE THE GOLD IN THE TREE STUMP", height=130, key='play_pt')
            key_p = st.text_input("Keyword", value="MONARCHY", key='play_key')

            if st.button("⚡ Run Playfair", key='play_run'):
                try:
                    if mode_p == "Encrypt":
                        result_p = PlayfairCipher.encrypt(pt_p, key_p)
                    else:
                        result_p = PlayfairCipher.decrypt(pt_p, key_p)
                    st.session_state['play_result'] = result_p
                    st.session_state['play_input'] = pt_p
                    st.session_state['play_key_saved'] = key_p
                except Exception as e:
                    st.error(str(e))

            # Show matrix
            try:
                matrix = PlayfairCipher.get_matrix(key_p)
                st.markdown("**5×5 Key Matrix:**")
                cells = ''.join(f"<div class='playfair-cell'>{c}</div>" for row in matrix for c in row)
                st.markdown(f"<div class='playfair-matrix'>{cells}</div>", unsafe_allow_html=True)
            except:
                pass

        with col_out:
            result_p = st.session_state.get('play_result', '')
            st.markdown("**Output**")
            st.markdown(f"<div class='cipher-output'>{result_p or '— run cipher to see output —'}</div>", unsafe_allow_html=True)

            if result_p:
                inp = st.session_state.get('play_input', pt_p)
                f_in = letter_frequency(inp)
                f_out = letter_frequency(result_p)
                fig = frequency_comparison_chart(f_in, f_out, 'Frequency: Playfair')
                st.plotly_chart(fig, use_container_width=True)

                c1, c2 = st.columns(2)
                c1.metric("IoC (output)", f"{index_of_coincidence(result_p):.4f}")
                c2.metric("χ² (output)", f"{chi_squared(result_p):.1f}")

    # ── Hill ───────────────────────────────────────────────────────
    with tab_hill:
        st.markdown("#### Hill Cipher — Linear Algebra Encryption")
        st.markdown("<div style='color:#7C6FA0; font-size:13px;'>Encrypts n-letter blocks via matrix multiplication mod 26. Key = invertible matrix over Z₂₆.</div>", unsafe_allow_html=True)

        col_in, col_out = st.columns(2)
        with col_in:
            mode_h = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True, key='hill_mode')
            pt_h = st.text_area("Input text", value="ATTACK AT DAWN", height=100, key='hill_pt')
            matrix_size = st.selectbox("Matrix size", [2, 3], key='hill_msize')

            if matrix_size == 2:
                default_mat = HillCipher.default_key_2x2()
            else:
                default_mat = HillCipher.default_key_3x3()

            st.markdown("**Key Matrix** (row-by-row):")
            hill_matrix = []
            for r in range(matrix_size):
                row_cols = st.columns(matrix_size)
                row = []
                for c in range(matrix_size):
                    val = row_cols[c].number_input(f"[{r},{c}]", value=default_mat[r][c],
                                                   min_value=0, max_value=25, key=f'hm_{r}_{c}')
                    row.append(int(val))
                hill_matrix.append(row)

            if st.button("⚡ Run Hill", key='hill_run'):
                try:
                    if mode_h == "Encrypt":
                        result_h = HillCipher.encrypt(pt_h, hill_matrix)
                    else:
                        result_h = HillCipher.decrypt(pt_h, hill_matrix)
                    st.session_state['hill_result'] = result_h
                    st.session_state['hill_input'] = pt_h
                except Exception as e:
                    st.error(str(e))

            # Display det
            try:
                det = int(round(np.linalg.det(np.array(hill_matrix)))) % 26
                inv_exists = HillCipher._mod_inverse(det) is not None
                color = "var(--accent2)" if inv_exists else "var(--accent3)"
                st.markdown(f"<div style='color:{color}; font-size:12px; margin-top:8px;'>det(K) mod 26 = {det} {'✓ invertible' if inv_exists else '✗ not invertible'}</div>", unsafe_allow_html=True)
            except:
                pass

        with col_out:
            result_h = st.session_state.get('hill_result', '')
            st.markdown("**Output**")
            st.markdown(f"<div class='cipher-output'>{result_h or '— run cipher to see output —'}</div>", unsafe_allow_html=True)

            if result_h:
                inp = st.session_state.get('hill_input', pt_h)
                f_in = letter_frequency(inp)
                f_out = letter_frequency(result_h)
                fig = frequency_comparison_chart(f_in, f_out, 'Frequency: Hill')
                st.plotly_chart(fig, use_container_width=True)
                c1, c2 = st.columns(2)
                c1.metric("IoC (output)", f"{index_of_coincidence(result_h):.4f}")
                c2.metric("χ² (output)", f"{chi_squared(result_h):.1f}")


# ══════════════════════════════════════════════════════════════════
#  IMAGE STEGANOGRAPHY
# ══════════════════════════════════════════════════════════════════
elif section == "🖼️ Image Steganography":
    st.title("Image Steganography")

    tab_lsb, tab_dct = st.tabs(["LSB Substitution", "DCT-Based"])

    # ── LSB ────────────────────────────────────────────────────────
    with tab_lsb:
        st.markdown("#### LSB Substitution")
        st.markdown("<div style='color:#7C6FA0; font-size:13px;'>Each pixel's least-significant bit is replaced with a message bit. Changes are invisible (~0.4% intensity change per bit) but detectable via χ² or RS analysis.</div>", unsafe_allow_html=True)

        col_embed, col_extract = st.columns(2)

        with col_embed:
            st.markdown("##### 📥 Embed")
            uploaded_cover = st.file_uploader("Cover image (PNG/BMP)", type=['png', 'bmp', 'jpg', 'jpeg'], key='lsb_cover')
            cover_img = Image.open(uploaded_cover) if uploaded_cover else sample_image(300, 300)
            st.image(cover_img, caption="Cover Image", use_column_width=True)

            bits = st.slider("LSB bits to use", 1, 4, 1, key='lsb_bits')
            secret_lsb = st.text_area("Secret message", value="Top secret: Operation Neptune begins at 0300.", height=80, key='lsb_msg')
            max_b = LSBSteganography.max_bytes(cover_img, bits)
            st.caption(f"Capacity: {max_b} bytes | Message: {len(secret_lsb.encode())} bytes")

            if st.button("🔏 Embed LSB", key='lsb_embed_btn'):
                try:
                    stego = LSBSteganography.embed(cover_img, secret_lsb, bits)
                    st.session_state['lsb_stego'] = stego
                    st.session_state['lsb_cover_ref'] = cover_img.copy()
                    st.success("Embedded successfully!")
                except Exception as e:
                    st.error(str(e))

        with col_extract:
            st.markdown("##### 📤 Extract / Analyse")
            stego_img = st.session_state.get('lsb_stego')

            up_stego = st.file_uploader("Or upload stego image", type=['png', 'bmp'], key='lsb_stego_up')
            if up_stego:
                stego_img = Image.open(up_stego)

            if stego_img:
                st.image(stego_img, caption="Stego Image", use_column_width=True)
                buf = io.BytesIO()
                stego_img.save(buf, format='PNG')
                st.download_button("⬇️ Download stego PNG", buf.getvalue(), "stego_lsb.png", "image/png")

                if st.button("🔓 Extract Message", key='lsb_extract_btn'):
                    try:
                        msg = LSBSteganography.extract(stego_img, bits)
                        st.success(f"Extracted: **{msg}**")
                    except Exception as e:
                        st.error(str(e))

                cover_ref = st.session_state.get('lsb_cover_ref', cover_img)
                scores = LSBSteganography.detectability_score(cover_ref, stego_img)

                st.markdown("**Detectability Analysis**")
                c1, c2, c3 = st.columns(3)
                c1.metric("PSNR", f"{scores['psnr_db']} dB")
                c2.metric("LSB change rate", f"{scores['lsb_change_rate']:.3f}")
                c3.metric("Detect. score", f"{scores['detectability_score']}/100")
                st.markdown(f"Rating: {rating_badge(scores['rating'])}", unsafe_allow_html=True)

                # Bit plane visual
                st.markdown("**LSB Bit Plane (amplified)**")
                plane = LSBSteganography.lsb_plane(stego_img, 0)
                st.image(plane, caption="LSB plane (white=1, black=0)", use_column_width=True)

                arr = np.array(stego_img)
                fig = lsb_bitplane_chart(arr, 'Bit Distribution per Plane')
                st.plotly_chart(fig, use_container_width=True)

                fig2 = pixel_histogram(arr, 'Pixel Value Histogram (Stego)')
                st.plotly_chart(fig2, use_container_width=True)

    # ── DCT ─────────────────────────────────────────────────────────
    with tab_dct:
        st.markdown("#### DCT-Based Steganography")
        st.markdown("<div style='color:#7C6FA0; font-size:13px;'>Message bits are hidden in mid-frequency DCT coefficients of 8×8 pixel blocks — the same domain JPEG compression operates in.</div>", unsafe_allow_html=True)

        col_embed, col_extract = st.columns(2)
        with col_embed:
            st.markdown("##### 📥 Embed")
            up_dct = st.file_uploader("Cover image (PNG)", type=['png', 'bmp'], key='dct_cover')
            dct_cover = Image.open(up_dct) if up_dct else sample_image(256, 256)
            st.image(dct_cover, caption="Cover (grayscale used)", use_column_width=True)

            secret_dct = st.text_area("Secret message", value="Rendezvous at midnight — bring the package.", height=80, key='dct_msg')
            bh, bw = np.array(dct_cover.convert('L')).shape[0]//8, np.array(dct_cover.convert('L')).shape[1]//8
            st.caption(f"DCT capacity: ~{bh*bw//8} bytes")

            if st.button("🔏 Embed DCT", key='dct_embed_btn'):
                try:
                    stego_dct = DCTSteganography.embed(dct_cover, secret_dct)
                    st.session_state['dct_stego'] = stego_dct
                    st.session_state['dct_cover_ref'] = dct_cover.copy()
                    st.success("DCT embed successful!")
                except Exception as e:
                    st.error(str(e))

        with col_extract:
            st.markdown("##### 📤 Extract / Analyse")
            dct_stego = st.session_state.get('dct_stego')

            up_dct_s = st.file_uploader("Or upload DCT stego image", type=['png'], key='dct_stego_up')
            if up_dct_s:
                dct_stego = Image.open(up_dct_s)

            if dct_stego:
                st.image(dct_stego, caption="Stego Image", use_column_width=True)
                buf = io.BytesIO()
                dct_stego.save(buf, format='PNG')
                st.download_button("⬇️ Download DCT stego", buf.getvalue(), "stego_dct.png", "image/png")

                if st.button("🔓 Extract DCT Message", key='dct_extract_btn'):
                    try:
                        msg = DCTSteganography.extract(dct_stego)
                        st.success(f"Extracted: **{msg}**")
                    except Exception as e:
                        st.error(str(e))

                cover_ref = st.session_state.get('dct_cover_ref', dct_cover)
                scores = DCTSteganography.detectability_score(cover_ref, dct_stego)
                st.markdown("**Detectability Analysis**")
                c1, c2 = st.columns(2)
                c1.metric("PSNR", f"{scores['psnr_db']} dB")
                c2.metric("Detect. score", f"{scores['detectability_score']}/100")
                st.markdown(f"Rating: {rating_badge(scores['rating'])}", unsafe_allow_html=True)

                arr_s = np.array(dct_stego.convert('L'))
                fig = pixel_histogram(arr_s, 'Pixel Histogram — DCT Stego')
                st.plotly_chart(fig, use_container_width=True)


# ══════════════════════════════════════════════════════════════════
#  TEXT STEGANOGRAPHY
# ══════════════════════════════════════════════════════════════════
elif section == "📝 Text Steganography":
    st.title("Text Steganography — Unicode Homoglyphs")
    st.markdown(f"""
    <div style='background:var(--surface2); border:1px solid var(--border); border-radius:12px; padding:14px; margin-bottom:16px;'>
      <div style='color:#7C6FA0; font-size:13px; line-height:1.7;'>
        {HomoglyphSteganography.description}<br>
        <b style='color:#A78BFA;'>Homoglyph pairs used:</b>  
        Latin <code>o</code> → Cyrillic <code>о</code> (U+043E), 
        Latin <code>a</code> → Cyrillic <code>а</code> (U+0430),
        Latin <code>e</code> → Cyrillic <code>е</code> (U+0435), …
      </div>
    </div>
    """, unsafe_allow_html=True)

    tab_embed, tab_extract, tab_vis = st.tabs(["Embed", "Extract", "Visualise Diff"])

    with tab_embed:
        col_l, col_r = st.columns(2)
        with col_l:
            cover_txt = st.text_area("Cover text (carrier)", value=COVER_TEXT, height=180, key='homo_cover')
            capacity = HomoglyphSteganography.max_bits(cover_txt)
            st.caption(f"Carrier characters: {capacity} bits ≈ {capacity//8} bytes max")

            secret_homo = st.text_area("Secret message", value="MEET AT DUSK", height=70, key='homo_msg')
            st.caption(f"Message size: {len(secret_homo.encode() )*8 + 32} bits needed")

            if st.button("🔏 Embed Homoglyphs", key='homo_embed'):
                try:
                    stego_txt = HomoglyphSteganography.embed(cover_txt, secret_homo)
                    st.session_state['homo_stego'] = stego_txt
                    st.session_state['homo_cover_ref'] = cover_txt
                    st.success("Embedded!")
                except Exception as e:
                    st.error(str(e))

        with col_r:
            stego_txt = st.session_state.get('homo_stego', '')
            st.markdown("**Stego Text Output**")
            st.markdown(f"<div class='stego-output'>{stego_txt or '— embed to see output —'}</div>", unsafe_allow_html=True)

            if stego_txt:
                st.text_area("Copy stego text", value=stego_txt, height=100, key='homo_stego_copy')
                cover_ref = st.session_state.get('homo_cover_ref', cover_txt)
                scores = HomoglyphSteganography.detectability_score(cover_ref, stego_txt)
                st.markdown("**Detectability Score**")
                c1, c2, c3 = st.columns(3)
                c1.metric("Changed chars", scores['homoglyphs_changed'])
                c2.metric("Change rate", f"{scores['change_rate']:.3f}")
                c3.metric("Score", f"{scores['detectability_score']}/100")
                st.markdown(f"Rating: {rating_badge(scores['rating'])}", unsafe_allow_html=True)

    with tab_extract:
        stego_input = st.text_area("Paste stego text here", value=st.session_state.get('homo_stego', ''), height=180, key='homo_extract_input')
        if st.button("🔓 Extract Hidden Message", key='homo_extract_btn'):
            try:
                msg = HomoglyphSteganography.extract(stego_input)
                st.success(f"Extracted message: **{msg}**")
            except Exception as e:
                st.error(str(e))

    with tab_vis:
        st.markdown("Substituted characters are highlighted in **purple**.")
        cover_ref = st.session_state.get('homo_cover_ref', cover_txt)
        stego_ref = st.session_state.get('homo_stego', '')
        if stego_ref:
            diff_pairs = HomoglyphSteganography.visualize_diff(cover_ref, stego_ref)
            html_parts = []
            for ch, is_sub in diff_pairs:
                if is_sub:
                    html_parts.append(f"<span style='color:#A78BFA; background:rgba(167,139,250,0.2); border-radius:3px; padding:0 2px;' title='homoglyph substitution'>{ch}</span>")
                else:
                    html_parts.append(ch)
            rendered = ''.join(html_parts)
            st.markdown(f"<div class='stego-output' style='color:var(--text);'>{rendered}</div>", unsafe_allow_html=True)
            st.caption(f"Purple = substituted homoglyph character | {sum(1 for _, s in diff_pairs if s)} substitutions total")
        else:
            st.info("Embed a message first to visualise the diff.")

        st.markdown("**Homoglyph Reference Table**")
        pairs = list(HomoglyphSteganography.HOMOGLYPHS.items())[:12]
        cols = st.columns(6)
        for i, (orig, sub) in enumerate(pairs):
            with cols[i % 6]:
                st.markdown(f"""
                <div style='background:var(--surface2); border:1px solid var(--border); border-radius:8px; padding:10px; text-align:center; margin:3px;'>
                  <div style='color:#7C6FA0; font-size:11px;'>ASCII</div>
                  <div style='font-size:20px; font-weight:700;'>{orig}</div>
                  <div style='color:#A78BFA; font-size:18px;'>↓</div>
                  <div style='font-size:20px; font-weight:700; color:#A78BFA;'>{sub}</div>
                  <div style='color:#7C6FA0; font-size:10px;'>U+{ord(sub):04X}</div>
                </div>""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════
#  CRYPTANALYSIS LAB
# ══════════════════════════════════════════════════════════════════
elif section == "🔬 Cryptanalysis Lab":
    st.title("Cryptanalysis Lab")
    st.markdown("<div style='color:#7C6FA0; font-size:13px; margin-bottom:16px;'>Side-by-side statistical analysis — compare plaintext and ciphertext, run automated frequency analysis, and assess cipher strength.</div>", unsafe_allow_html=True)

    col_a, col_b = st.columns(2)
    with col_a:
        st.markdown("##### Text A (Plaintext / Reference)")
        text_a = st.text_area("", value=SAMPLE_TEXT, height=150, key='ca_text_a')

    with col_b:
        st.markdown("##### Text B (Ciphertext / Encrypted)")
        text_b = st.text_area("", value=VigenereCipher.encrypt(SAMPLE_TEXT, "CRYPTO"), height=150, key='ca_text_b')

    if st.button("🔬 Analyse Both Texts", type="primary", key='ca_run'):
        st.session_state['ca_a'] = analyze_text(text_a)
        st.session_state['ca_b'] = analyze_text(text_b)
        st.session_state['ca_ta'] = text_a
        st.session_state['ca_tb'] = text_b

    stats_a = st.session_state.get('ca_a')
    stats_b = st.session_state.get('ca_b')

    if stats_a and stats_b:
        ta = st.session_state.get('ca_ta', text_a)
        tb = st.session_state.get('ca_tb', text_b)

        st.divider()
        st.markdown("### 📊 Side-by-Side Statistics")

        h1, h2, h3, h4 = st.columns(4)
        def delta_color(a, b, higher_better=True):
            if (b > a) == higher_better:
                return "normal"
            return "inverse"

        h1.metric("IoC — Text A", f"{stats_a['ioc']:.5f}", help="English ≈ 0.0667 | Random ≈ 0.0385")
        h2.metric("IoC — Text B", f"{stats_b['ioc']:.5f}", delta=f"{stats_b['ioc']-stats_a['ioc']:+.5f}")
        h3.metric("Entropy A", f"{stats_a['entropy']:.4f} bits")
        h4.metric("Entropy B", f"{stats_b['entropy']:.4f} bits", delta=f"{stats_b['entropy']-stats_a['entropy']:+.4f}")

        r1, r2, r3, r4 = st.columns(4)
        r1.metric("χ² — Text A", f"{stats_a['chi_squared']:.1f}", help="Lower = more English-like")
        r2.metric("χ² — Text B", f"{stats_b['chi_squared']:.1f}", delta=f"{stats_b['chi_squared']-stats_a['chi_squared']:+.1f}", delta_color="inverse")
        r3.metric("Plaintext Score A", f"{stats_a['plaintext_likeness']:.1f}/100")
        r4.metric("Plaintext Score B", f"{stats_b['plaintext_likeness']:.1f}/100")

        st.markdown("### 📈 Frequency Analysis")
        fa = stats_a['frequency']
        fb = stats_b['frequency']
        fig = frequency_comparison_chart(fa, fb, 'Letter Frequency: Text A vs Text B')
        st.plotly_chart(fig, use_container_width=True)

        col_ioc_a, col_ioc_b = st.columns(2)
        with col_ioc_a:
            fig_g = ioc_gauge(stats_a['ioc'], 'IoC — Text A')
            st.plotly_chart(fig_g, use_container_width=True)
        with col_ioc_b:
            fig_g2 = ioc_gauge(stats_b['ioc'], 'IoC — Text B')
            st.plotly_chart(fig_g2, use_container_width=True)

        st.markdown("### 🔢 Bigram Heatmaps")
        col_bg1, col_bg2 = st.columns(2)
        with col_bg1:
            st.plotly_chart(bigram_heatmap(ta, 'Bigrams — Text A'), use_container_width=True)
        with col_bg2:
            st.plotly_chart(bigram_heatmap(tb, 'Bigrams — Text B'), use_container_width=True)

        if stats_b['probable_key_lengths']:
            st.markdown("### 🗝️ Key Length Estimation (Text B)")
            col_kas, col_fri = st.columns(2)
            with col_kas:
                fig_kl = key_length_bar(stats_b['probable_key_lengths'], 'Kasiski + GCD Analysis')
                st.plotly_chart(fig_kl, use_container_width=True)
            with col_fri:
                st.markdown(f"""
                <div class='metric-card yellow' style='margin-top:20px;'>
                  <div class='metric-label'>Friedman Key Length Estimate</div>
                  <div class='metric-value'>{stats_b['friedman_key_length']}</div>
                  <div style='color:#7C6FA0; font-size:12px; margin-top:6px;'>
                    Based on IoC formula:<br>
                    k ≈ 0.0265·n / ((n-1)·IoC − 0.0385n + 0.065)
                  </div>
                </div>
                """, unsafe_allow_html=True)

        st.markdown("### 🕵️ Detectability / Cipher Strength Profile")
        profile_a = {
            'IoC_score': min(100, stats_a['ioc'] / 0.0667 * 100),
            'χ²_score': max(0, 100 - min(stats_a['chi_squared'] / 5, 100)),
            'Entropy_score': stats_a['entropy'] / 4.7 * 100,
            'Plaintext_like': stats_a['plaintext_likeness'],
        }
        profile_b = {
            'IoC_score': min(100, stats_b['ioc'] / 0.0667 * 100),
            'χ²_score': max(0, 100 - min(stats_b['chi_squared'] / 5, 100)),
            'Entropy_score': stats_b['entropy'] / 4.7 * 100,
            'Plaintext_like': stats_b['plaintext_likeness'],
        }
        cr1, cr2 = st.columns(2)
        with cr1:
            st.plotly_chart(detectability_radar(profile_a, 'Profile — Text A'), use_container_width=True)
        with cr2:
            st.plotly_chart(detectability_radar(profile_b, 'Profile — Text B'), use_container_width=True)

        with st.expander("📋 Top Bigrams Comparison"):
            bg_a = stats_a['top_bigrams']
            bg_b = stats_b['top_bigrams']
            cols = st.columns(2)
            with cols[0]:
                st.markdown("**Text A**")
                for bg, cnt in bg_a:
                    st.markdown(f"`{bg}` — {cnt}")
            with cols[1]:
                st.markdown("**Text B**")
                for bg, cnt in bg_b:
                    st.markdown(f"`{bg}` — {cnt}")

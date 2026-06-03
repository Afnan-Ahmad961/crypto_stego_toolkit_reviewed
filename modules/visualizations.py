"""
Plotly chart builders for the Streamlit dashboard.
"""
import plotly.graph_objects as go
import plotly.express as px
import numpy as np
import string

ENGLISH_FREQ = {
    'E': 12.70, 'T': 9.06, 'A': 8.17, 'O': 7.51, 'I': 6.97, 'N': 6.75,
    'S': 6.33, 'H': 6.09, 'R': 5.99, 'D': 4.25, 'L': 4.03, 'C': 2.78,
    'U': 2.76, 'M': 2.41, 'W': 2.36, 'F': 2.23, 'G': 2.02, 'Y': 1.97,
    'P': 1.93, 'B': 1.49, 'V': 0.98, 'K': 0.77, 'J': 0.15, 'X': 0.15,
    'Q': 0.10, 'Z': 0.07
}

BG = 'rgba(0,0,0,0)'
GRID = 'rgba(255,255,255,0.08)'
TEXT_COLOR = '#E8E0F0'
ACCENT1 = '#A78BFA'
ACCENT2 = '#34D399'
ACCENT3 = '#FB7185'
ACCENT4 = '#FBBF24'


def _base_layout(title='', height=320):
    return dict(
        title=dict(text=title, font=dict(color=TEXT_COLOR, size=14, family='monospace')),
        paper_bgcolor=BG,
        plot_bgcolor=BG,
        font=dict(color=TEXT_COLOR, family='monospace'),
        height=height,
        margin=dict(l=40, r=20, t=40, b=40),
        xaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
        yaxis=dict(gridcolor=GRID, zerolinecolor=GRID),
    )


def frequency_comparison_chart(plain_freq: dict, cipher_freq: dict, title='Frequency Analysis') -> go.Figure:
    letters = list(string.ascii_uppercase)
    fig = go.Figure()

    fig.add_trace(go.Bar(
        x=letters, y=[ENGLISH_FREQ.get(l, 0) for l in letters],
        name='English Expected', marker_color='rgba(167,139,250,0.4)',
        marker_line=dict(color=ACCENT1, width=1)
    ))
    fig.add_trace(go.Bar(
        x=letters, y=[plain_freq.get(l, 0) for l in letters],
        name='Plaintext', marker_color=ACCENT2, opacity=0.85
    ))
    fig.add_trace(go.Bar(
        x=letters, y=[cipher_freq.get(l, 0) for l in letters],
        name='Ciphertext', marker_color=ACCENT3, opacity=0.85
    ))

    layout = _base_layout(title, height=360)
    layout['barmode'] = 'group'
    layout['legend'] = dict(font=dict(color=TEXT_COLOR), bgcolor='rgba(0,0,0,0.3)')
    fig.update_layout(**layout)
    return fig


def ioc_gauge(ioc_value: float, label: str = 'Index of Coincidence') -> go.Figure:
    fig = go.Figure(go.Indicator(
        mode='gauge+number+delta',
        value=ioc_value,
        delta={'reference': 0.0667, 'valueformat': '.4f'},
        number={'valueformat': '.4f', 'font': {'color': TEXT_COLOR}},
        title={'text': label, 'font': {'color': TEXT_COLOR, 'size': 13}},
        gauge={
            'axis': {'range': [0.03, 0.09], 'tickcolor': TEXT_COLOR},
            'bar': {'color': ACCENT1},
            'steps': [
                {'range': [0.03, 0.045], 'color': 'rgba(251,113,133,0.4)'},
                {'range': [0.045, 0.06], 'color': 'rgba(251,191,36,0.3)'},
                {'range': [0.06, 0.09], 'color': 'rgba(52,211,153,0.3)'},
            ],
            'threshold': {
                'line': {'color': ACCENT2, 'width': 3},
                'thickness': 0.75,
                'value': 0.0667
            },
            'bgcolor': 'rgba(0,0,0,0)',
            'bordercolor': GRID,
        }
    ))
    fig.update_layout(paper_bgcolor=BG, font=dict(color=TEXT_COLOR), height=240,
                      margin=dict(l=20, r=20, t=40, b=10))
    return fig


def bigram_heatmap(text: str, title: str = 'Bigram Frequency Heatmap') -> go.Figure:
    from collections import Counter
    letters = list(string.ascii_uppercase)
    clean = ''.join(c for c in text.upper() if c.isalpha())
    bigrams = [clean[i:i+2] for i in range(len(clean) - 1)]
    counts = Counter(bigrams)

    matrix = [[counts.get(r + c, 0) for c in letters] for r in letters]
    fig = go.Figure(go.Heatmap(
        z=matrix, x=letters, y=letters,
        colorscale=[[0, 'rgba(30,10,60,1)'], [0.5, 'rgba(167,139,250,0.7)'], [1, 'rgba(52,211,153,1)']],
        showscale=True,
        colorbar=dict(tickcolor=TEXT_COLOR, tickfont=dict(color=TEXT_COLOR))
    ))
    layout = _base_layout(title, height=380)
    layout['xaxis']['title'] = 'Second letter'
    layout['yaxis']['title'] = 'First letter'
    fig.update_layout(**layout)
    return fig


def lsb_bitplane_chart(img_array: np.ndarray, title='LSB Bit Distribution') -> go.Figure:
    flat = img_array.flatten()
    bit_counts = [int(np.sum((flat >> b) & 1)) for b in range(8)]
    expected = len(flat) // 2

    fig = go.Figure()
    fig.add_trace(go.Bar(
        x=[f'Bit {b}' for b in range(8)],
        y=bit_counts,
        name='1-bit count',
        marker_color=[ACCENT3 if b == 0 else ACCENT1 for b in range(8)]
    ))
    fig.add_hline(y=expected, line_dash='dash', line_color=ACCENT2,
                  annotation_text='Random expected', annotation_font_color=ACCENT2)
    layout = _base_layout(title, height=280)
    fig.update_layout(**layout)
    return fig


def detectability_radar(scores: dict, title='Detectability Profile') -> go.Figure:
    categories = list(scores.keys())
    values = list(scores.values())
    values += values[:1]
    categories += categories[:1]

    fig = go.Figure(go.Scatterpolar(
        r=values, theta=categories,
        fill='toself',
        fillcolor='rgba(167,139,250,0.25)',
        line=dict(color=ACCENT1, width=2),
        marker=dict(color=ACCENT3, size=6)
    ))
    fig.update_layout(
        polar=dict(
            bgcolor='rgba(0,0,0,0)',
            radialaxis=dict(visible=True, range=[0, 100], gridcolor=GRID, tickcolor=TEXT_COLOR),
            angularaxis=dict(gridcolor=GRID, tickcolor=TEXT_COLOR, color=TEXT_COLOR)
        ),
        paper_bgcolor=BG,
        font=dict(color=TEXT_COLOR),
        title=dict(text=title, font=dict(color=TEXT_COLOR, size=13)),
        height=300,
        margin=dict(l=50, r=50, t=50, b=30),
        showlegend=False
    )
    return fig


def key_length_bar(key_len_probs: list, title='Probable Key Lengths') -> go.Figure:
    if not key_len_probs:
        fig = go.Figure()
        fig.update_layout(**_base_layout(title))
        return fig
    kls = [str(k) for k, _ in key_len_probs]
    probs = [p for _, p in key_len_probs]
    fig = go.Figure(go.Bar(
        x=kls, y=probs, marker_color=ACCENT4,
        text=[f'{p:.1%}' for p in probs], textposition='outside',
        textfont=dict(color=TEXT_COLOR)
    ))
    layout = _base_layout(title, height=260)
    layout['yaxis']['title'] = 'Relative frequency'
    fig.update_layout(**layout)
    return fig


def pixel_histogram(img_array: np.ndarray, title='Pixel Value Histogram') -> go.Figure:
    fig = go.Figure()
    colors = [ACCENT3, ACCENT2, ACCENT1]
    channel_names = ['Red', 'Green', 'Blue']
    if img_array.ndim == 2:
        counts, bins = np.histogram(img_array.flatten(), bins=64, range=(0, 256))
        fig.add_trace(go.Bar(x=list(range(64)), y=counts.tolist(), name='Gray',
                             marker_color=ACCENT1, opacity=0.8))
    else:
        for ch in range(min(3, img_array.shape[2])):
            counts, _ = np.histogram(img_array[:, :, ch].flatten(), bins=64, range=(0, 256))
            fig.add_trace(go.Bar(x=list(range(64)), y=counts.tolist(),
                                 name=channel_names[ch], marker_color=colors[ch], opacity=0.6))
    layout = _base_layout(title, height=280)
    layout['barmode'] = 'overlay'
    layout['legend'] = dict(font=dict(color=TEXT_COLOR), bgcolor='rgba(0,0,0,0.3)')
    fig.update_layout(**layout)
    return fig

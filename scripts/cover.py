"""Render the README illustration from the actual 60-minute demo fixture."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from hostlens import __version__, health
from hostlens.demo import T


def cover():
    data = health.fixture(T)["1"]
    palette = dict(ok="#14b596", failed="#f2676c", limited="#f6b54c", empty="#d8e2ee")
    names = ["Process", "TCP", "Files", "hosts", "Startup", "Security"]
    out = ['''<svg viewBox="0 0 1280 410" width="1280" height="410" xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="title desc">
<title id="title">HostLens · 60-minute sampling history</title>
<desc id="desc">Six simulated channels. A failed round, limited reads and missing data are different states.</desc>
<defs><linearGradient id="back" x2="1" y2=".35"><stop stop-color="#081c38"/><stop offset="1" stop-color="#0d4094"/></linearGradient></defs>
<rect width="1280" height="410" rx="26" fill="url(#back)"/>
<g font-family="Inter,Segoe UI,DejaVu Sans,sans-serif" fill="#ffffff">
<path d="M50 61 L76 51 L102 61 V80 Q102 104 76 115 Q50 104 50 80 Z" fill="#2963f3" stroke="#89c9ff" stroke-width="2"/>
<path d="M58 81 H68 L72 71 L79 92 L85 77 L89 81 H95" fill="none" stroke="white" stroke-width="3.5" stroke-linejoin="round" stroke-linecap="round"/>
<text x="48" y="191" font-size="63" font-weight="700" letter-spacing="-3">HostLens</text>
<text x="51" y="231" fill="#c2dafe" font-size="21">Local endpoint monitoring</text>
<path d="M51 268 H365" stroke="#336198"/>
<text x="51" y="308" font-size="16" fill="#85eed4" font-weight="600" letter-spacing="1.9">PYTHON   /   SQLITE</text>
<text x="51" y="349" font-size="17" fill="#b9d2fa">Explainable alerts · MIT</text>
<rect x="414" y="32" width="832" height="346" rx="20" fill="#f9fcff"/>
<text x="449" y="78" fill="#102947" font-weight="700" font-size="23">Sampling health</text>
<text x="449" y="105" fill="#597392" font-size="15">Synthetic example  /  60 min  /  6 sources</text>''']
    out.append(f'<text x="1208" y="84" fill="#245cda" font-size="21" text-anchor="end" font-weight="700">{data["occupied"]} / 60 min recorded</text>')
    out.append(f'<text x="122" y="92" fill="#87d7ff" font-size="19" font-weight="600">v{__version__}</text>')
    for j,(key,name) in enumerate(zip(health.CHANNELS,names)):
        y = 134 + j*29
        out.append(f'<text x="449" y="{y+16}" fill="#385276" font-size="16">{name}</text>')
        for i,slot in enumerate(data["slots"]):
            fill = palette[slot["status"][key]]
            out.append(f'<rect x="{555+i*11}" y="{y}" width="8" height="21" rx="2" fill="{fill}"/>')
    for x,label,key in [(450,"Observed","ok"),(636,"Limited","limited"),(808,"Failed","failed"),(978,"No record","empty")]:
        out.append(f'<rect x="{x}" y="331" width="13" height="13" rx="3" fill="{palette[key]}"/>')
        out.append(f'<text x="{x+23}" y="344" fill="#415e7f" font-size="16">{label}</text>')
    return "\n".join(out+["</g></svg>",""])


if __name__ == "__main__":
    (ROOT / "docs/assets/coverage.svg").write_bytes(cover().encode("utf-8"))

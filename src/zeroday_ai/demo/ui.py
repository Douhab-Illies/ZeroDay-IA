"""Éléments d'interface de la démo : style, icônes, blocs HTML.

Tout texte venant de l'utilisateur (nom de fichier, adresses) passe par html.escape.
"""
from html import escape
from urllib.parse import quote

import altair as alt
import streamlit as st

INK, MUTED, LINE, SUBTLE, ALERT = "#18181B", "#71717A", "#E4E4E7", "#F4F4F5", "#B91C1C"

# Icônes Lucide (MIT), trait de 1,5 px
_ICONS = {
    "shield": '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 '
              '4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
    "alert": '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/>'
             '<path d="M12 9v4"/><path d="M12 17h.01"/>',
    "check": '<circle cx="12" cy="12" r="10"/><path d="m9 12 2 2 4-4"/>',
    "file": '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/>',
}


_TONES = {"muted": MUTED, "ink": INK, "alert": ALERT}


def _icon_css() -> str:
    """Une classe CSS par icône et par teinte (st.html filtre <svg> et les images data:)."""
    rules = []
    for name, paths in _ICONS.items():
        for tone, color in _TONES.items():
            svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" '
                   f'stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">{paths}</svg>')
            rules.append(f'.zd-i-{name}-{tone} {{ background-image: url("data:image/svg+xml,{quote(svg)}"); }}')
    return "\n".join(rules)


def icon(name: str, size: int = 16, tone: str = "muted") -> str:
    return f'<span class="zd-icon zd-i-{name}-{tone}" style="width:{size}px;height:{size}px"></span>'


CSS = f"""
<style>
:root {{ --ink:{INK}; --muted:{MUTED}; --line:{LINE}; --subtle:{SUBTLE}; --alert:{ALERT}; }}
html, body, [class*="st-"] {{ font-feature-settings: "cv11", "ss01"; }}
h1, h2, h3 {{ letter-spacing: -0.02em; color: var(--ink); }}
h1 {{ font-size: 1.75rem !important; font-weight: 600 !important; }}
h3 {{ font-size: 1rem !important; font-weight: 600 !important; padding-top: 0.5rem !important; }}
.block-container {{ padding-top: 4.5rem; max-width: 1180px; }}
.zd-icon {{ display:inline-block; flex-shrink: 0; margin-top: 2px; background-size: contain;
             background-repeat: no-repeat; }}
.zd-title {{ font-size: 28px; font-weight: 600; letter-spacing: -0.02em; color: var(--ink); line-height: 1.25;
             word-break: break-all; margin: 0 0 8px; }}
.zd-brand {{ display:flex; align-items:center; gap:8px; font-weight:600; font-size:15px; color:var(--ink);
             letter-spacing:-0.01em; }}
.zd-muted {{ color: var(--muted); font-size: 14px; line-height: 1.5; }}
.zd-meta {{ color: var(--muted); font-size: 13px; font-variant-numeric: tabular-nums; }}
.zd-stats {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
             border-top:1px solid var(--line); border-bottom:1px solid var(--line); margin: 24px 0 8px; }}
.zd-stat {{ padding: 16px 0; }}
.zd-stat + .zd-stat {{ padding-left: 24px; border-left: 1px solid var(--line); }}
@media (max-width: 640px) {{ .zd-stat + .zd-stat {{ padding-left: 0; border-left: none; }} }}
.zd-stat .label {{ color: var(--muted); font-size: 13px; }}
.zd-stat .value {{ color: var(--ink); font-size: 26px; font-weight: 600; letter-spacing: -0.02em;
                   font-variant-numeric: tabular-nums; margin-top: 4px; }}
.zd-stat .value small {{ font-size: 13px; font-weight: 500; color: var(--muted); margin-left: 6px; }}
.zd-stat .value.alert {{ color: var(--alert); }}
.zd-note {{ display:flex; gap:10px; align-items:flex-start; color: var(--muted); font-size: 13px;
            line-height: 1.5; padding: 4px 0 4px 12px; border-left: 2px solid var(--line); margin: 16px 0; }}
.zd-note strong {{ color: var(--ink); font-weight: 500; }}
.zd-error {{ border: 1px solid #FECACA; border-radius: 6px; padding: 16px; margin: 16px 0; }}
.zd-error .title {{ display:flex; gap:8px; align-items:center; color: var(--alert); font-weight: 600;
                    font-size: 14px; }}
.zd-error p {{ color: var(--muted); font-size: 14px; margin: 6px 0 0 24px; }}
table.zd-list {{ width:100%; border-collapse: collapse; font-size: 14px; font-variant-numeric: tabular-nums; }}
table.zd-list th {{ text-align:left; font-weight:500; color: var(--muted); font-size: 12px;
                    padding: 8px 12px 8px 0; border-bottom: 1px solid var(--line); }}
table.zd-list td {{ padding: 12px 12px 12px 0; border-bottom: 1px solid var(--line); color: var(--ink);
                    vertical-align: top; }}
table.zd-list td.num, table.zd-list th.num {{ text-align: right; }}
table.zd-list .sub {{ color: var(--muted); font-size: 13px; }}
.zd-dot {{ display:inline-block; width:8px; height:8px; border-radius:50%; background: var(--alert);
           margin-right: 10px; vertical-align: 1px; }}
.zd-steps {{ counter-reset: step; list-style: none; padding: 0 !important; margin: 24px 0 !important;
              max-width: 640px; }}
.zd-steps li {{ counter-increment: step; display:flex; gap:16px; padding: 14px 0;
                border-top: 1px solid var(--line); color: var(--muted); font-size: 14px; line-height: 1.5; }}
.zd-steps li::before {{ content: counter(step); color: var(--ink); font-weight: 600;
                        font-variant-numeric: tabular-nums; min-width: 12px; }}
.zd-steps li strong {{ color: var(--ink); font-weight: 500; }}
.zd-empty {{ display:flex; gap:12px; align-items:center; color: var(--muted); font-size: 14px;
             padding: 24px 0; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); }}
.zd-skel {{ background: linear-gradient(90deg, var(--subtle) 0%, #EBEBED 50%, var(--subtle) 100%);
            background-size: 200% 100%; animation: zd-pulse 1.4s ease-in-out infinite; border-radius: 4px; }}
@keyframes zd-pulse {{ 0% {{ background-position: 200% 0; }} 100% {{ background-position: -200% 0; }} }}
@media (prefers-reduced-motion: reduce) {{ .zd-skel {{ animation: none; }} }}
[data-testid="stSidebar"] {{ border-right: 1px solid var(--line); }}
[data-testid="stSidebar"] h3 {{ font-size: 12px !important; font-weight: 500 !important; color: var(--muted);
                                text-transform: none; padding-top: 16px !important; }}
.stButton button, .stDownloadButton button {{ box-shadow: none; }}
{_icon_css()}
</style>
"""


def inject_css():
    st.html(CSS)


def brand():
    st.sidebar.html(f'<div class="zd-brand">{icon("shield", 18, "ink")} ZeroDay-AI</div>'
                    '<div class="zd-muted" style="margin-top:4px">Détection d\'attaques réseau, '
                    'y compris jamais vues.</div>')


def stats(items: list[tuple[str, str, str | None, bool]]):
    """[(libellé, valeur, complément, en alerte)] -> rangée de chiffres séparés par des filets."""
    cells = "".join(
        f'<div class="zd-stat"><div class="label">{escape(lab)}</div>'
        f'<div class="value{" alert" if hot else ""}">{escape(val)}'
        f'{f"<small>{escape(extra)}</small>" if extra else ""}</div></div>'
        for lab, val, extra, hot in items)
    st.html(f'<div class="zd-stats">{cells}</div>')


def note(text_html: str, kind: str = "info"):
    st.html(f'<div class="zd-note">{icon(kind)}<div>{text_html}</div></div>')


def error(title: str, detail: str):
    st.html(f'<div class="zd-error" role="alert"><div class="title">{icon("alert", tone="alert")}{escape(title)}</div>'
            f'<p>{escape(detail)}</p></div>')


def empty(text: str, kind: str = "check"):
    st.html(f'<div class="zd-empty">{icon(kind, 18)}<span>{escape(text)}</span></div>')


def skeleton(placeholder, message: str):
    bars = "".join(f'<div class="zd-skel" style="height:{h}px;width:{w}%;margin-top:12px"></div>'
                   for h, w in ((28, 40), (56, 100), (14, 70), (200, 100)))
    placeholder.html(f'<div aria-busy="true"><div class="zd-muted">{escape(message)}</div>{bars}</div>')


def steps(items: list[tuple[str, str]]):
    li = "".join(f"<li><div><strong>{escape(t)}</strong><br>{escape(d)}</div></li>" for t, d in items)
    st.html(f'<ol class="zd-steps">{li}</ol>')


def attack_list(rows: list[dict]):
    """Profils détectés : une ligne par profil, sans carte."""
    body = "".join(
        f'<tr><td><span class="zd-dot"></span>{escape(r["profil"])}'
        f'<div class="sub" style="margin-left:18px">{escape(r["cibles"])}</div></td>'
        f'<td class="num">{r["incidents"]}</td><td class="num">{r["connexions"]}</td>'
        f'<td class="sub">{escape(r["periode"])}</td></tr>'
        for r in rows)
    st.html('<table class="zd-list"><thead><tr><th>Profil</th><th class="num">Incidents</th>'
            '<th class="num">Connexions en alerte</th><th>Période (UTC)</th></tr></thead>'
            f'<tbody>{body}</tbody></table>')


def chart_theme(chart: alt.Chart) -> alt.Chart:
    return (chart.configure(font="Inter, system-ui, -apple-system, sans-serif", background="transparent")
            .configure_view(strokeWidth=0)
            .configure_axis(labelColor=MUTED, titleColor=MUTED, gridColor=SUBTLE, domainColor=LINE,
                            tickColor=LINE, labelFontSize=11, titleFontSize=11, titleFontWeight=400)
            .configure_legend(labelColor=INK, labelFontSize=12, orient="top", symbolType="stroke",
                              symbolStrokeWidth=2, padding=0))

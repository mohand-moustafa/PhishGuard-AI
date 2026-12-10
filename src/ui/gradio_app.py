import io
import os
import tempfile
import time
from functools import lru_cache
from html import escape
from pathlib import Path

import gradio as gr
import requests
from PIL import Image

from src.fusion.feature_extraction import extract_url_features
from src.fusion.pipeline import FusionPipeline

API_BASE_URL = os.environ.get(
    "PHISHGUARD_SANDBOX_API_URL",
    "http://127.0.0.1:8000/api/sandbox",
).rstrip("/")
SANDBOX_TOKEN = os.environ.get("PHISHGUARD_SANDBOX_TOKEN", "")

# Fusion decision threshold shown on the home page.
DECISION_THRESHOLD = "0.2233"


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
def show(value):
    if value is None:
        return "-"
    if isinstance(value, float):
        return f"{value:.4f}"
    return str(value)


def to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


@lru_cache(maxsize=1)
def get_pipeline():
    return FusionPipeline()


def clamp01(p):
    return max(0.0, min(1.0, p))


def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if url and not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def parse_override(text):
    """Returns (value, error_message)."""
    text = (text or "").strip()
    if not text:
        return None, None
    try:
        value = float(text)
        if not 0 <= value <= 1:
            raise ValueError
        return value, None
    except ValueError:
        return None, "The OCR override must be a number between 0 and 1."


# ----------------------------------------------------------------------------
# Static HTML (header, home page content)
# ----------------------------------------------------------------------------
LOGO = (
    '<svg viewBox="0 0 24 24" width="{s}" height="{s}" fill="none" stroke="currentColor" '
    'stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 3l8 3v6c0 4.5-3.2 8.3-8 9-4.8-.7-8-4.5-8-9V6l8-3z"/>'
    '<path d="M9 12l2 2 4-4"/></svg>'
)

HEADER_HTML = (
    '<div class="pg-brand">'
    f'<span class="pg-brand-logo">{LOGO.format(s=22)}</span>'
    '<span class="pg-brand-name">PhishGuard AI</span>'
    '<span class="pg-chip"><span class="pg-dot"></span>Sandbox isolated</span>'
    "</div>"
)

HERO_HTML = f"""
<div class="pg-hero">
  <span class="pg-corner pg-c-tl"></span><span class="pg-corner pg-c-tr"></span>
  <span class="pg-corner pg-c-bl"></span><span class="pg-corner pg-c-br"></span>
  <div class="pg-hero-grid">
    <div class="pg-hero-inner">
      <div class="pg-eyebrow"><span class="pg-dot"></span>Live threat detection engine</div>
      <h1 class="pg-hero-title">PhishGuard AI</h1>
      <p class="pg-hero-sub">Know if a website is phishing or legitimate before you trust it.</p>
      <div class="pg-brief">
        <p>PhishGuard decides whether a website is a phishing page or a legitimate one.</p>
        <p>It reads the address, looks at the page the way a user would, and reads the text on it.</p>
        <p>Three independent branches each give a probability, and a fusion layer turns them into one verdict.</p>
        <p>Every page is opened inside an isolated Docker sandbox, so nothing suspicious runs on your machine.</p>
      </div>
    </div>
    <div class="pg-radar-wrap">
      <div class="pg-radar">
        <div class="pg-radar-sweep"></div>
        <div class="pg-radar-cross"></div>
        <span class="pg-blip pg-blip-r" style="top:27%;left:66%"></span>
        <span class="pg-blip pg-blip-g" style="top:63%;left:29%;animation-delay:.6s"></span>
        <span class="pg-blip pg-blip-g" style="top:45%;left:74%;animation-delay:1.2s"></span>
        <span class="pg-blip pg-blip-r" style="top:76%;left:58%;animation-delay:1.8s"></span>
        <div class="pg-radar-core">{LOGO.format(s=26)}</div>
      </div>
      <div class="pg-radar-cap pg-mono">scanning: url / vision / ocr</div>
    </div>
  </div>
  <div class="pg-ticker">
    <div class="pg-ticker-track">
      <div class="pg-ticker-group">
        <span>URL features analyzed</span><span>ViT vision inspecting the page</span><span>Baidu OCR reading page text</span>
        <span>Docker sandbox armed</span><span>Fusion threshold {DECISION_THRESHOLD}</span>
      </div>
      <div class="pg-ticker-group">
        <span>URL features analyzed</span><span>ViT vision inspecting the page</span><span>Baidu OCR reading page text</span>
        <span>Docker sandbox armed</span><span>Fusion threshold {DECISION_THRESHOLD}</span>
      </div>
    </div>
  </div>
</div>
"""

STATS_HTML = f"""
<div class="pg-stats">
  <div class="pg-stat">
    <div class="pg-stat-label">Decision threshold</div>
    <div class="pg-stat-value pg-mono">{DECISION_THRESHOLD}</div>
    <div class="pg-stat-note">The fused score is compared against this value</div>
  </div>
  <div class="pg-stat">
    <div class="pg-stat-label">Detection branches</div>
    <div class="pg-stat-value pg-mono">3</div>
    <div class="pg-stat-note">URL, ViT vision, Baidu OCR</div>
  </div>
  <div class="pg-stat">
    <div class="pg-stat-label">Page capture</div>
    <div class="pg-stat-value">Docker</div>
    <div class="pg-stat-note">Isolated sandbox, no local execution</div>
  </div>
  <div class="pg-stat">
    <div class="pg-stat-label">Verdict</div>
    <div class="pg-stat-value">2 classes</div>
    <div class="pg-stat-note">Phishing or legitimate, with probabilities</div>
  </div>
</div>
"""

MODELING_HTML = f"""
<div class="pg-section">Modeling</div>
<div class="pg-cards">
  <div class="pg-card">
    <div class="pg-tag">Branch A</div>
    <div class="pg-card-title">URL analysis</div>
    <p class="pg-card-text">Features are extracted live from the address itself and scored by a classifier. No page load is needed.</p>
  </div>
  <div class="pg-card">
    <div class="pg-tag">Branch B</div>
    <div class="pg-card-title">Vision</div>
    <ul class="pg-card-list">
      <li><b>ViT</b> classifies the page screenshot (google/vit-base-patch16-224).</li>
      <li><b>Baidu OCR</b> reads the text on the page and scores it.</li>
    </ul>
  </div>
  <div class="pg-card pg-card-accent">
    <div class="pg-tag">Fusion</div>
    <div class="pg-card-title">Decision layer</div>
    <p class="pg-card-text">Combines the available branches into one phishing probability, reports its reliability, and decides at a threshold of <b class="pg-mono">{DECISION_THRESHOLD}</b>.</p>
  </div>
</div>
<div class="pg-section">Start an analysis</div>
"""

ENTRY_HTML = """
<div class="pg-entries">
  <div class="pg-entry">
    <div class="pg-entry-icon">
      <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/></svg>
    </div>
    <div class="pg-entry-title">Analyze by URL</div>
    <p class="pg-entry-text">Paste a link. The page is captured in the sandbox and all three branches run on it.</p>
  </div>
  <div class="pg-entry">
    <div class="pg-entry-icon">
      <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="14" rx="2"/><circle cx="9" cy="10" r="1.6"/><path d="M21 15l-5-5-8 8"/></svg>
    </div>
    <div class="pg-entry-title">Analyze by screenshot</div>
    <p class="pg-entry-text">Upload a screenshot. The vision branches (ViT and OCR) run on it without needing a URL.</p>
  </div>
</div>
"""


def page_head(title: str, text: str) -> str:
    return (
        '<div class="pg-pagehead">'
        f'<h2 class="pg-pagetitle">{escape(title)}</h2>'
        f'<p class="pg-pagetext">{escape(text)}</p>'
        "</div>"
    )


def section(title: str, note: str = "") -> str:
    note_html = f'<div class="pg-section-note">{escape(note)}</div>' if note else ""
    return f'<div class="pg-section">{escape(title)}</div>{note_html}'


# ----------------------------------------------------------------------------
# Result renderers
# ----------------------------------------------------------------------------
ICON_SAFE = (
    '<svg viewBox="0 0 24 24" width="38" height="38" fill="none" stroke="currentColor" '
    'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 3l8 3v6c0 4.5-3.2 8.3-8 9-4.8-.7-8-4.5-8-9V6l8-3z"/>'
    '<path d="M8.5 12.5l2.5 2.5 4.5-5"/></svg>'
)
ICON_ALERT = (
    '<svg viewBox="0 0 24 24" width="38" height="38" fill="none" stroke="currentColor" '
    'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 3L2 20h20L12 3z"/><path d="M12 10v5"/><path d="M12 18v.01"/></svg>'
)
ICON_IDLE = (
    '<svg viewBox="0 0 24 24" width="38" height="38" fill="none" stroke="currentColor" '
    'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 3l8 3v6c0 4.5-3.2 8.3-8 9-4.8-.7-8-4.5-8-9V6l8-3z"/></svg>'
)
ICONS = {"legit": ICON_SAFE, "phishing": ICON_ALERT, "warn": ICON_ALERT, "idle": ICON_IDLE, "scan": ICON_IDLE}


def fusion_html(rows) -> str:
    body = "".join(
        '<div class="pg-fitem">'
        f'<div class="pg-fkey">{escape(str(k))}</div>'
        f'<div class="pg-fval">{escape(str(v))}</div>'
        "</div>"
        for k, v in rows
    )
    return f'<div class="pg-fusion">{body}</div>'


FUSION_IDLE_ROWS = [
    ("Fusion mode", "Waiting for analysis"),
    ("Branches", "A: URL, B: Vision (ViT + OCR)"),
    ("Reliability", "-"),
    ("Threshold", DECISION_THRESHOLD),
]


def bar_row(label: str, raw) -> str:
    p = to_float(raw)
    if p is None:
        value, width, level = "n/a", 0, "na"
    else:
        p = clamp01(p)
        value, width = f"{p * 100:.1f}%", p * 100
        level = "high" if p >= 0.7 else "mid" if p >= 0.4 else "low"
    return (
        '<div class="pg-brow">'
        '<div class="pg-brow-head">'
        f'<span class="pg-brow-label">{label}</span>'
        f'<span class="pg-brow-value pg-mono">{value}</span>'
        "</div>"
        f'<div class="pg-bar"><div class="pg-bar-fill pg-{level}" style="width:{width:.1f}%"></div></div>'
        "</div>"
    )


def branches_html(prob_a=None, prob_vit=None, prob_ocr=None) -> str:
    return (
        '<div class="pg-branches">'
        '<div class="pg-bcard">'
        '<div class="pg-tag">Branch A</div>'
        '<div class="pg-bcard-title">URL</div>'
        f"{bar_row('URL features', prob_a)}"
        "</div>"
        '<div class="pg-bcard">'
        '<div class="pg-tag">Branch B</div>'
        '<div class="pg-bcard-title">Vision</div>'
        f"{bar_row('ViT vision', prob_vit)}"
        f"{bar_row('Baidu OCR', prob_ocr)}"
        "</div>"
        "</div>"
    )


def tile(label: str, p: float, kind: str) -> str:
    level = "high" if kind == "bad" else "low"
    return (
        f'<div class="pg-tile pg-tile-{kind}">'
        f'<div class="pg-tile-label">{label}</div>'
        f'<div class="pg-tile-value pg-mono">{p * 100:.1f}%</div>'
        f'<div class="pg-bar"><div class="pg-bar-fill pg-{level}" style="width:{p * 100:.1f}%"></div></div>'
        "</div>"
    )


def final_html(state: str, title: str, subtitle: str, phishing_prob=None) -> str:
    """state: idle | phishing | legit | warn"""
    tiles = ""
    p = to_float(phishing_prob)
    if p is not None:
        p = clamp01(p)
        tiles = (
            '<div class="pg-tiles">'
            f"{tile('Phishing probability', p, 'bad')}"
            f"{tile('Legitimate probability', 1 - p, 'good')}"
            "</div>"
        )
    return (
        f'<div class="pg-final pg-{state}">'
        '<div class="pg-final-top">'
        f'<div class="pg-icon">{ICONS.get(state, ICON_IDLE)}</div>'
        "<div>"
        f'<div class="pg-final-title">{escape(title)}</div>'
        f'<div class="pg-final-sub">{escape(subtitle)}</div>'
        "</div>"
        "</div>"
        f"{tiles}"
        "</div>"
    )


BRANCHES_IDLE = branches_html()
FINAL_IDLE = final_html("idle", "No result yet", "Run an analysis to see the final prediction.")


# ----------------------------------------------------------------------------
# Handlers
# ----------------------------------------------------------------------------
def message_outputs(title, subtitle, screenshot=None, status="Idle"):
    return (
        fusion_html(FUSION_IDLE_ROWS),
        BRANCHES_IDLE,
        final_html("warn", title, subtitle),
        screenshot,
        status,
    )


def render_result(result, input_label, screenshot_path, status):
    raw_decision = str(result.get("decision", "unknown")).lower()
    if raw_decision == "phishing":
        state, title, sub = "phishing", "Phishing detected", "Do not enter any credentials or personal data on this site."
    elif raw_decision == "legitimate":
        state, title, sub = "legit", "Legitimate website", "No phishing indicators were found. This site looks safe."
    else:
        state, title, sub = "warn", raw_decision.capitalize(), "The pipeline could not reach a clear decision."

    rows = [
        ("Input", input_label),
        ("Fusion mode", f"{show(result.get('source'))} ({show(result.get('branches_used'))})"),
        ("Reliability", show(result.get("reliability")).capitalize()),
        ("Threshold", show(result.get("threshold"))),
    ]
    if result.get("fallback"):
        rows.append(("Fallback", show(result.get("fallback"))))
    if result.get("errors"):
        rows.append(("Notes", show(result["errors"])))

    return (
        fusion_html(rows),
        branches_html(result.get("prob_a"), result.get("prob_b"), result.get("prob_c")),
        final_html(state, title, sub, result.get("confidence")),
        screenshot_path,
        status,
    )


def analyze_url_via_api(url, timeout=300):
    if not SANDBOX_TOKEN:
        raise RuntimeError("The sandbox access token is not configured on the server.")

    headers = {"Authorization": f"Bearer {SANDBOX_TOKEN}"}
    response = requests.post(
        f"{API_BASE_URL}/analyze",
        json={"url": url},
        headers=headers,
        timeout=15,
    )
    response.raise_for_status()
    analysis_id = response.json().get("analysis_id")
    if not analysis_id:
        raise RuntimeError("The sandbox API did not return an analysis ID.")

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = requests.get(
            f"{API_BASE_URL}/report/{analysis_id}",
            headers=headers,
            timeout=15,
        )
        response.raise_for_status()
        record = response.json()
        state = record.get("status")

        if state == "completed":
            report = record.get("report")
            result = report.get("fusion_prediction") if isinstance(report, dict) else None
            if not isinstance(result, dict):
                raise RuntimeError("The completed analysis has no fusion prediction.")

            screenshot = None
            screenshot_bytes = None
            screenshots = report.get("screenshots")
            if isinstance(screenshots, dict) and screenshots.get("viewport"):
                image_response = requests.get(
                    f"{API_BASE_URL}/screenshot/{analysis_id}",
                    params={"view": "viewport"},
                    headers=headers,
                    timeout=15,
                )
                image_response.raise_for_status()
                screenshot_bytes = image_response.content
                with Image.open(io.BytesIO(screenshot_bytes)) as image:
                    screenshot = image.convert("RGB")
            return result, screenshot, screenshot_bytes, "Sandbox capture and fusion analysis completed."

        if state in {"failed", "timed_out"}:
            raise RuntimeError(record.get("error") or f"Sandbox analysis {state}.")
        time.sleep(1.5)

    raise TimeoutError("Sandbox analysis exceeded the display timeout.")


def _run_url_core(url, prob_c_input):
    url = normalize_url(url)
    if not url:
        return message_outputs("URL required", "Enter the website address you want to check.", status="Waiting for a URL")

    prob_c, error = parse_override(prob_c_input)
    if error:
        return message_outputs("Invalid override", error, status="Validation error")

    try:
        result, screenshot, screenshot_bytes, status = analyze_url_via_api(url)
    except (requests.RequestException, RuntimeError, TimeoutError, OSError, ValueError) as exc:
        return message_outputs("Analysis failed", str(exc), status="Sandbox analysis failed")

    if prob_c is not None:
        if screenshot_bytes is None:
            return message_outputs(
                "Screenshot unavailable",
                "The OCR override requires a screenshot from the sandbox.",
                screenshot,
                status,
            )
        try:
            with tempfile.TemporaryDirectory(prefix="phishguard-ui-") as directory:
                screenshot_path = Path(directory) / "viewport.png"
                screenshot_path.write_bytes(screenshot_bytes)
                result = get_pipeline().predict(
                    url,
                    screenshot_path=str(screenshot_path),
                    features=extract_url_features(url),
                    prob_c=prob_c,
                )
        except (
            AttributeError,
            FileNotFoundError,
            ImportError,
            KeyError,
            OSError,
            requests.RequestException,
            RuntimeError,
            TypeError,
            ValueError,
        ) as exc:
            return message_outputs("Analysis failed", str(exc), screenshot, status)

    return render_result(result, url, screenshot, status)


def run_screenshot(screenshot, prob_c_input):
    if not screenshot:
        return message_outputs("Screenshot required", "Upload a page screenshot first.", status="Waiting for a screenshot")

    prob_c, error = parse_override(prob_c_input)
    if error:
        return message_outputs("Invalid override", error, screenshot, "Validation error")

    try:
        result = get_pipeline().predict(
            "",
            screenshot_path=screenshot,
            features=None,
            prob_c=prob_c,
        )
    except (
        AttributeError,
        FileNotFoundError,
        ImportError,
        KeyError,
        OSError,
        RuntimeError,
        TypeError,
        ValueError,
    ) as exc:
        return message_outputs("Analysis failed", str(exc), screenshot, "Screenshot-only analysis failed")

    return render_result(result, "Screenshot only (no URL)", screenshot, "Using the uploaded screenshot")


def scanning_outputs(status):
    return (
        fusion_html(FUSION_IDLE_ROWS),
        BRANCHES_IDLE,
        final_html("scan", "Scanning", "Running the branches. This can take a few seconds."),
        None,
        status,
    )


def run_url(url, prob_c_input):
    if normalize_url(url) and parse_override(prob_c_input)[1] is None:
        yield scanning_outputs("Capturing the page in the Docker sandbox...")
    yield _run_url_core(url, prob_c_input)


def run_screenshot_page(screenshot, prob_c_input):
    if screenshot and parse_override(prob_c_input)[1] is None:
        fusion, branches, final, _shot, _status = scanning_outputs("")
        yield fusion, branches, final, "Analyzing the screenshot..."
    fusion, branches, final, _shot, status = run_screenshot(screenshot, prob_c_input)
    yield fusion, branches, final, status


def show_page(name):
    return (
        gr.update(visible=name == "home"),
        gr.update(visible=name == "url"),
        gr.update(visible=name == "shot"),
    )


# ----------------------------------------------------------------------------
# Styling
# ----------------------------------------------------------------------------
custom_css = """
:root {
  --pg-bg: #070b14;
  --pg-panel: #0d1526;
  --pg-panel2: #111c32;
  --pg-line: #1e2c48;
  --pg-text: #e8eef9;
  --pg-muted: #8c9bb8;
  --pg-cyan: #22d3ee;
  --pg-green: #22c55e;
  --pg-red: #ef4444;
  --pg-amber: #f59e0b;
}
body, .gradio-container { background: var(--pg-bg) !important; color: var(--pg-text); }
.gradio-container { max-width: none !important; width: 100% !important; position: relative; z-index: 1;
  padding-left: clamp(16px, 3vw, 48px) !important; padding-right: clamp(16px, 3vw, 48px) !important; background: transparent !important; }
.gradio-container .main, .gradio-container .wrap, .gradio-container .contain, .app { max-width: none !important; }
footer { display: none !important; }
body::before { content: ""; position: fixed; inset: 0; z-index: 0; pointer-events: none;
  background: radial-gradient(800px 380px at 4% -6%, rgba(34,211,238,.10), transparent 62%),
    linear-gradient(rgba(34,211,238,.03) 1px, transparent 1px), linear-gradient(90deg, rgba(34,211,238,.03) 1px, transparent 1px);
  background-size: auto, 48px 48px, 48px 48px; }
.pg-mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; font-variant-numeric: tabular-nums; }

/* ---- Top bar ---- */
.pg-topbar { position: sticky; top: 0; z-index: 60; padding: 6px 2px; margin-bottom: 12px;
  background: rgba(7,11,20,.88); backdrop-filter: blur(10px); -webkit-backdrop-filter: blur(10px); border-bottom: 1px solid var(--pg-line); }
.pg-brand { display: flex; align-items: center; gap: 9px; padding: 4px 0; }
.pg-brand-logo { color: var(--pg-cyan); display: flex; }
.pg-brand-name { font-size: 16px; font-weight: 700; letter-spacing: -0.01em; }
.pg-chip { display: inline-flex; align-items: center; gap: 6px; margin-left: 6px; padding: 3px 9px; font-size: 12px;
  color: var(--pg-muted); border: 1px solid var(--pg-line); border-radius: 999px; background: var(--pg-panel); }
.pg-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--pg-green); display: inline-block; }
/* ---- Hero ---- */
.pg-hero { position: relative; overflow: hidden; border: 1px solid var(--pg-line); border-radius: 16px; padding: 26px 30px 0;
  background: radial-gradient(600px 220px at 92% -12%, rgba(34,211,238,.12), transparent 62%), var(--pg-panel); }
.pg-corner { display: none; }
.pg-hero-grid { display: grid; grid-template-columns: 1fr auto; gap: 32px; align-items: center; }
.pg-eyebrow { display: inline-flex; align-items: center; gap: 7px; font-size: 12.5px; color: var(--pg-cyan);
  padding: 3px 11px; border: 1px solid rgba(34,211,238,.30); border-radius: 999px; background: rgba(34,211,238,.06); }
.pg-hero-title { margin: 12px 0 0; font-size: clamp(30px, 3.4vw, 44px); font-weight: 800; letter-spacing: -0.03em; line-height: 1.1; color: #fff; }
.pg-hero-sub { margin: 6px 0 0; font-size: 16.5px; color: var(--pg-muted); }
.pg-brief { margin-top: 16px; padding-left: 16px; border-left: 2px solid var(--pg-cyan); display: grid; grid-template-columns: 1fr 1fr; gap: 8px 32px; }
.pg-brief p { margin: 0; font-size: 14.5px; line-height: 1.55; color: #cdd7ea; }

.pg-radar-wrap { display: flex; flex-direction: column; align-items: center; gap: 8px; }
.pg-radar { position: relative; width: 170px; height: 170px; border-radius: 50%; overflow: hidden; border: 1px solid rgba(34,211,238,.45);
  background: repeating-radial-gradient(circle, transparent 0 28px, rgba(34,211,238,.20) 28px 29px), radial-gradient(circle, rgba(34,211,238,.10), transparent 72%); }
.pg-radar-sweep { position: absolute; inset: 0; border-radius: 50%;
  background: conic-gradient(from 0deg, rgba(34,211,238,.5), rgba(34,211,238,0) 30%, transparent); animation: pg-spin 5s linear infinite; }
@keyframes pg-spin { to { transform: rotate(360deg); } }
.pg-radar-cross::before, .pg-radar-cross::after { content: ""; position: absolute; background: rgba(34,211,238,.25); }
.pg-radar-cross::before { left: 0; right: 0; top: 50%; height: 1px; }
.pg-radar-cross::after { top: 0; bottom: 0; left: 50%; width: 1px; }
.pg-blip { position: absolute; width: 7px; height: 7px; border-radius: 50%; transform: translate(-50%, -50%); animation: pg-blip 2.6s ease-in-out infinite; }
.pg-blip-r { background: var(--pg-red); box-shadow: 0 0 8px rgba(239,68,68,.8); }
.pg-blip-g { background: var(--pg-green); box-shadow: 0 0 8px rgba(34,197,94,.8); }
@keyframes pg-blip { 0%, 100% { opacity: .3; } 50% { opacity: 1; } }
.pg-radar-core { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; color: #fff; }
.pg-radar-cap { font-size: 11.5px; color: var(--pg-muted); }

.pg-ticker { margin: 22px -30px 0; padding: 9px 0; border-top: 1px solid var(--pg-line); background: rgba(7,11,20,.5); overflow: hidden; }
.pg-ticker-track { display: flex; width: max-content; animation: pg-marquee 40s linear infinite; }
.pg-ticker-group { display: flex; gap: 44px; padding-right: 44px; }
.pg-ticker-group span { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 12px; color: var(--pg-muted); white-space: nowrap; }
.pg-ticker-group span::before { content: "\\25B8  "; color: var(--pg-cyan); }
@keyframes pg-marquee { to { transform: translateX(-50%); } }

/* ---- Stats ---- */
.pg-stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-top: 12px; }
.pg-stat { padding: 14px 16px; border: 1px solid var(--pg-line); border-radius: 12px; background: var(--pg-panel); }
.pg-stat-label { font-size: 12.5px; color: var(--pg-muted); }
.pg-stat-value { font-size: 26px; font-weight: 800; letter-spacing: -0.02em; margin: 3px 0 1px; color: var(--pg-cyan); }
.pg-stat-note { font-size: 12.5px; color: var(--pg-muted); }

/* ---- Sections and cards ---- */
.pg-section { display: flex; align-items: center; gap: 10px; font-size: 18px; font-weight: 700; letter-spacing: -0.01em; margin: 26px 0 10px; }
.pg-section::before { content: ""; width: 3px; height: 18px; border-radius: 2px; background: var(--pg-cyan); }
.pg-section-note { font-size: 13.5px; color: var(--pg-muted); margin: -4px 0 10px; }
.pg-cards { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
.pg-card { padding: 18px; border: 1px solid var(--pg-line); border-radius: 12px; background: var(--pg-panel); }
.pg-card-accent { border-color: rgba(34,211,238,.4); }
.pg-tag { display: inline-block; font-size: 11.5px; font-weight: 600; color: var(--pg-cyan); padding: 2px 8px; border-radius: 5px; background: rgba(34,211,238,.10); }
.pg-card-title { font-size: 16.5px; font-weight: 700; margin: 9px 0 5px; }
.pg-card-text { margin: 0; font-size: 14px; line-height: 1.55; color: #b7c3dc; }
.pg-card-list { margin: 0; padding-left: 18px; font-size: 14px; line-height: 1.55; color: #b7c3dc; }
.pg-card-list li + li { margin-top: 5px; }
.pg-card-list b, .pg-card-text b { color: #fff; }

/* ---- Entry cards, with both buttons together in one row below ---- */
.pg-entries { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.pg-entry { padding: 18px; border: 1px solid var(--pg-line); border-radius: 12px; background: var(--pg-panel2); }
.pg-entry-icon { width: 38px; height: 38px; border-radius: 10px; display: flex; align-items: center; justify-content: center;
  color: var(--pg-cyan); background: rgba(34,211,238,.10); border: 1px solid rgba(34,211,238,.28); }
.pg-entry-title { font-size: 17px; font-weight: 700; margin: 11px 0 3px; }
.pg-entry-text { margin: 0; font-size: 14px; line-height: 1.5; color: var(--pg-muted); }
.pg-entry-btns { margin-top: 12px; }
.pg-back button { font-weight: 600 !important; }

/* ---- Page heads ---- */
.pg-pagehead { margin: 10px 0 4px; }
.pg-pagetitle { margin: 0; font-size: clamp(24px, 2.4vw, 30px); font-weight: 800; letter-spacing: -0.025em; }
.pg-pagetext { margin: 5px 0 0; font-size: 14.5px; color: var(--pg-muted); }

/* ---- Fusion diagnostics ---- */
.pg-fusion { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }
.pg-fitem { padding: 10px 14px; border: 1px solid var(--pg-line); border-radius: 10px; background: var(--pg-panel); }
.pg-fkey { font-size: 12px; color: var(--pg-muted); }
.pg-fval { font-size: 14px; font-weight: 600; margin-top: 2px; word-break: break-word; }

/* ---- Branches ---- */
.pg-branches { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; align-items: start; }
.pg-bcard { padding: 16px 18px; border: 1px solid var(--pg-line); border-radius: 12px; background: var(--pg-panel); }
.pg-bcard-title { font-size: 16px; font-weight: 700; margin: 7px 0 12px; }
.pg-brow + .pg-brow { margin-top: 13px; }
.pg-brow-head { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 6px; }
.pg-brow-label { font-size: 14px; color: #cdd7ea; }
.pg-brow-value { font-size: 16px; font-weight: 700; }
.pg-bar { height: 7px; border-radius: 999px; background: #18253f; overflow: hidden; }
.pg-bar-fill { height: 100%; border-radius: 999px; transition: width .5s ease; }
.pg-low { background: var(--pg-green); }
.pg-mid { background: var(--pg-amber); }
.pg-high { background: var(--pg-red); }
.pg-na { background: transparent; }

/* ---- Final prediction ---- */
.pg-final { position: relative; overflow: hidden; padding: 22px 24px; border-radius: 14px; border: 1.5px solid; }
.pg-final::before { content: ""; position: absolute; left: 0; right: 0; top: 0; height: 4px; }
.pg-final-top { display: flex; align-items: center; gap: 16px; }
.pg-icon { width: 56px; height: 56px; border-radius: 50%; display: flex; align-items: center; justify-content: center; flex-shrink: 0; color: #fff; }
.pg-icon svg { width: 55%; height: 55%; }
.pg-final-title { font-size: clamp(24px, 2.6vw, 32px); font-weight: 800; letter-spacing: -0.02em; line-height: 1.15; }
.pg-final-sub { font-size: 14.5px; margin-top: 4px; color: #b7c3dc; }

.pg-idle { background: var(--pg-panel); border-color: var(--pg-line); }
.pg-idle::before { background: var(--pg-line); }
.pg-idle .pg-icon { background: #334766; }

.pg-legit { background: rgba(34,197,94,.09); border-color: var(--pg-green); box-shadow: 0 10px 40px -22px rgba(34,197,94,.6); }
.pg-legit::before { background: var(--pg-green); }
.pg-legit .pg-icon { background: var(--pg-green); }
.pg-legit .pg-final-title { color: #4ade80; }

.pg-phishing { background: rgba(239,68,68,.10); border-color: var(--pg-red); box-shadow: 0 10px 40px -22px rgba(239,68,68,.7); }
.pg-phishing::before { background: repeating-linear-gradient(-45deg, #ef4444 0 12px, #1a0508 12px 24px); }
.pg-phishing .pg-icon { background: var(--pg-red); animation: pg-alarm 1.1s ease-out 2; }
.pg-phishing .pg-final-title { color: #f87171; }

.pg-warn { background: rgba(245,158,11,.09); border-color: var(--pg-amber); }
.pg-warn::before { background: var(--pg-amber); }
.pg-warn .pg-icon { background: var(--pg-amber); }
.pg-warn .pg-final-title { color: #fbbf24; }

.pg-scan { background: rgba(34,211,238,.07); border-color: var(--pg-cyan); }
.pg-scan::before { background: linear-gradient(90deg, transparent, var(--pg-cyan), transparent); background-size: 40% 100%;
  background-repeat: no-repeat; animation: pg-indet 1.1s linear infinite; }
.pg-scan .pg-icon { background: var(--pg-cyan); color: #03131a; animation: pg-pulse 1.3s ease-out infinite; }
.pg-scan .pg-final-title { color: #67e8f9; }

@keyframes pg-alarm { 0% { box-shadow: 0 0 0 0 rgba(239,68,68,.55); } 100% { box-shadow: 0 0 0 16px rgba(239,68,68,0); } }
@keyframes pg-pulse { 0% { box-shadow: 0 0 0 0 rgba(34,211,238,.55); } 100% { box-shadow: 0 0 0 16px rgba(34,211,238,0); } }
@keyframes pg-indet { from { background-position: -40% 0; } to { background-position: 140% 0; } }

.pg-tiles { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 18px; }
.pg-tile { padding: 14px 16px; border-radius: 10px; background: rgba(7,11,20,.55); border: 1px solid var(--pg-line); }
.pg-tile-label { font-size: 12.5px; color: var(--pg-muted); }
.pg-tile-value { font-size: 28px; font-weight: 800; line-height: 1.2; margin: 2px 0 8px; }
.pg-tile-bad .pg-tile-value { color: #f87171; }
.pg-tile-good .pg-tile-value { color: #4ade80; }

/* ---- Inputs ---- */
.gradio-container input[type=text]:focus, .gradio-container textarea:focus { border-color: var(--pg-cyan) !important; }

@media (prefers-reduced-motion: reduce) {
  .pg-radar-sweep, .pg-blip, .pg-ticker-track, .pg-phishing .pg-icon, .pg-scan::before, .pg-scan .pg-icon { animation: none !important; }
}
@media (max-width: 1000px) {
  .pg-hero-grid { grid-template-columns: 1fr; }
  .pg-radar-wrap { display: none; }
  .pg-stats { grid-template-columns: repeat(2, 1fr); }
  .pg-brief { grid-template-columns: 1fr; }
}
@media (max-width: 760px) {
  .pg-hero { padding: 20px 18px 0; }
  .pg-ticker { margin: 18px -18px 0; }
  .pg-stats, .pg-cards, .pg-entries, .pg-branches, .pg-tiles { grid-template-columns: 1fr; }
}
"""

theme = gr.themes.Base(
    primary_hue="cyan",
    neutral_hue="slate",
    font=[gr.themes.GoogleFont("Inter"), "ui-sans-serif", "system-ui", "sans-serif"],
    font_mono=[gr.themes.GoogleFont("JetBrains Mono"), "ui-monospace", "monospace"],
).set(
    body_background_fill_dark="#060a12",
    background_fill_primary_dark="#0c1424",
    background_fill_secondary_dark="#0c1424",
    block_background_fill_dark="#0c1424",
    block_border_color_dark="#1c2a45",
    border_color_primary_dark="#1c2a45",
    input_background_fill_dark="#08101d",
    input_border_color_dark="#1c2a45",
    body_text_color_dark="#e8eef9",
    body_text_color_subdued_dark="#8c9bb8",
    button_primary_background_fill_dark="#22d3ee",
    button_primary_background_fill_hover_dark="#67e8f9",
    button_primary_text_color_dark="#03131a",
    button_secondary_background_fill_dark="#101b30",
    button_secondary_background_fill_hover_dark="#16264a",
    button_secondary_border_color_dark="#1c2a45",
    button_secondary_text_color_dark="#e8eef9",
    block_radius="14px",
    button_large_radius="12px",
)

FORCE_DARK_JS = "() => { document.body.classList.add('dark'); }"

# Jump to the top of the page after switching pages.
SCROLL_TOP_JS = (
    "() => { const up = () => { window.scrollTo(0, 0); document.documentElement.scrollTop = 0; "
    "document.body.scrollTop = 0; }; up(); setTimeout(up, 60); setTimeout(up, 200); }"
)


def scroll_js(elem_id: str) -> str:
    """Smooth-scroll to the results section of a page."""
    return (
        "() => { setTimeout(() => { const el = document.getElementById('%s'); "
        "if (el) { el.scrollIntoView({behavior: 'smooth', block: 'start'}); } }, 80); }" % elem_id
    )


# ----------------------------------------------------------------------------
# UI
# ----------------------------------------------------------------------------
def build_results(with_shot: bool, key: str):
    gr.HTML(section("Branch probabilities"), elem_id=f"pg-results-{key}")
    branches = gr.HTML(BRANCHES_IDLE)

    gr.HTML(section("Final prediction"))
    final = gr.HTML(FINAL_IDLE)

    gr.HTML(section("Fusion diagnostics"))
    fusion = gr.HTML(fusion_html(FUSION_IDLE_ROWS))

    shot = None
    if with_shot:
        gr.HTML(section("Captured screenshot"))
        shot = gr.Image(label="Page captured in the sandbox", interactive=False, height=320)

    status = gr.Textbox(label="Status", value="Ready.", interactive=False, max_lines=2)
    return fusion, branches, final, shot, status


with gr.Blocks(theme=theme, css=custom_css, js=FORCE_DARK_JS, title="PhishGuard AI") as demo:

    # Show the brand and sandbox isolation status in the public header.
    with gr.Row(equal_height=True, elem_classes="pg-topbar"):
        with gr.Column(scale=1, min_width=260):
            gr.HTML(HEADER_HTML)

    # ------------------------------ Home page ------------------------------
    with gr.Column(visible=True) as home_page:
        gr.HTML(HERO_HTML)
        gr.HTML(STATS_HTML)
        gr.HTML(MODELING_HTML)
        gr.HTML(ENTRY_HTML)
        with gr.Row(elem_classes="pg-entry-btns"):
            go_url_btn = gr.Button("Analyze by URL", variant="primary", size="lg")
            go_shot_btn = gr.Button("Analyze by screenshot", variant="primary", size="lg")

    # ------------------------------ URL page -------------------------------
    with gr.Column(visible=False) as url_page:
        url_back_btn = gr.Button("Back to home", variant="secondary", size="sm", elem_classes="pg-back")
        gr.HTML(page_head("Analyze by URL", "Enter a website address. The page is captured in the sandbox and all three branches run on it."))
        url_in = gr.Textbox(
            label="Target website URL",
            placeholder="https://example.com",
            info="The https:// prefix is added automatically if you leave it out.",
            lines=1,
            max_lines=1,
        )
        analyze_btn = gr.Button("Analyze website", variant="primary", size="lg")
        with gr.Accordion("Advanced options", open=False):
            probc_url_in = gr.Textbox(
                label="Baidu OCR probability override (0 to 1)",
                placeholder="Leave blank to run Baidu OCR automatically",
            )
        url_fusion, url_branches, url_final, url_shot, url_status = build_results(with_shot=True, key="url")

    # --------------------------- Screenshot page ---------------------------
    with gr.Column(visible=False) as shot_page:
        shot_back_btn = gr.Button("Back to home", variant="secondary", size="sm", elem_classes="pg-back")
        gr.HTML(page_head("Analyze by screenshot", "Upload a page screenshot. The vision branches (ViT and Baidu OCR) run on it, no URL needed."))
        img_in = gr.Image(
            type="filepath",
            label="Page screenshot",
            sources=["upload", "clipboard"],
            height=300,
        )
        analyze_shot_btn = gr.Button("Analyze screenshot", variant="primary", size="lg")
        with gr.Accordion("Advanced options", open=False):
            probc_shot_in = gr.Textbox(
                label="Baidu OCR probability override (0 to 1)",
                placeholder="Leave blank to run Baidu OCR automatically",
            )
        shot_fusion, shot_branches, shot_final, _unused, shot_status = build_results(with_shot=False, key="shot")

    # ------------------------------ Events ---------------------------------
    pages = [home_page, url_page, shot_page]

    # Page navigation: switch the page, then jump to its top
    go_url_btn.click(fn=lambda: show_page("url"), inputs=None, outputs=pages).then(
        fn=None, inputs=None, outputs=None, js=SCROLL_TOP_JS)
    go_shot_btn.click(fn=lambda: show_page("shot"), inputs=None, outputs=pages).then(
        fn=None, inputs=None, outputs=None, js=SCROLL_TOP_JS)
    url_back_btn.click(fn=lambda: show_page("home"), inputs=None, outputs=pages).then(
        fn=None, inputs=None, outputs=None, js=SCROLL_TOP_JS)
    shot_back_btn.click(fn=lambda: show_page("home"), inputs=None, outputs=pages).then(
        fn=None, inputs=None, outputs=None, js=SCROLL_TOP_JS)

    # URL analysis: bring the results into view and stream the scanning state
    url_outputs = [url_fusion, url_branches, url_final, url_shot, url_status]
    analyze_btn.click(fn=None, inputs=None, outputs=None, js=scroll_js("pg-results-url"))
    analyze_btn.click(fn=run_url, inputs=[url_in, probc_url_in], outputs=url_outputs, show_progress="hidden")
    url_in.submit(fn=None, inputs=None, outputs=None, js=scroll_js("pg-results-url"))
    url_in.submit(fn=run_url, inputs=[url_in, probc_url_in], outputs=url_outputs, show_progress="hidden")

    # Screenshot analysis
    shot_outputs = [shot_fusion, shot_branches, shot_final, shot_status]
    analyze_shot_btn.click(fn=None, inputs=None, outputs=None, js=scroll_js("pg-results-shot"))
    analyze_shot_btn.click(fn=run_screenshot_page, inputs=[img_in, probc_shot_in], outputs=shot_outputs, show_progress="hidden")

demo.queue(default_concurrency_limit=1, max_size=8)


if __name__ == "__main__":
    demo.launch(
        server_name=os.environ.get("GRADIO_SERVER_NAME", "127.0.0.1"),
        server_port=int(os.environ.get("GRADIO_SERVER_PORT", "7860")),
        inbrowser=False,
        show_api=False,
        max_file_size="10mb",
    )

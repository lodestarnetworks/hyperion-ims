"""Build an offline number lookup from the checkout's read-only console renderer."""
import argparse
import base64
import hashlib
from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parent


def section(source, start, finish):
    if source.count(start) != 1 or source.count(finish) != 1:
        raise ValueError(f"Check the source boundaries around {start}")
    a, b = source.index(start), source.index(finish)
    if a >= b:
        raise ValueError("The source order has changed")
    return source[a:b]


def digest(s):
    return "sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()


def build(repo):
    assets = repo / "internal/web/static/assets"
    js = (assets / "app.js").read_text(encoding="utf-8")
    # Reuse the real DOM helpers, HTTP wrapper and number-lookup page. Omit
    # session storage, polling, sign-in, boot, page navigation and other pages.
    script = "\n".join([
        "(() => {\n'use strict';",
        section(js, "const SVGNS =", "function floatingState("),
        section(js, "const state = { me:", "try { state.node = sessionStorage"),
        section(js, "const maintenancePath = ", "function maintenanceSnapshot(").splitlines()[0],
        section(js, "const api = {", "function toast("),
        section(js, "function phead(", "function table("),
        section(js, "function field(", "function inp("),
        section(js, "const PAGES = {};", "async function route()"),
        section(js, "// " + "-" * 64 + " number lookup", "// " + "-" * 64 + " overview"),
        (SOURCE / "samples.js").read_text(encoding="utf-8"),
        "})();",
    ])
    styles = "\n".join([*(assets.joinpath(f).read_text(encoding="utf-8") for f in ("app.css", "ims.css")), BANNER])
    logo = (assets / "hyperion.svg").read_text(encoding="utf-8")
    if re.search(r"(?i)</script|\b(?:sessionStorage|localStorage|EventSource|WebSocket|XMLHttpRequest)\b", script):
        raise ValueError("Review the script before embedding it")
    if re.search(r"(?i)</style|@import|url\s*\(", styles) or re.search(r"(?i)<script|href=|on\w+=", logo):
        raise ValueError("Unexpected external asset")
    if script.count("await fetch(") != 1 or script.count("PAGES.operations =") != 1 or script.count("function opsServiceEvidence(") != 1:
        raise ValueError("Inspect the console API before generating the sample")
    policy = ("default-src 'none'; base-uri 'none'; connect-src 'none'; form-action 'none'; "
              f"object-src 'none'; script-src '{digest(script)}'; style-src '{digest(styles)}'")
    return f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Hyperion IMS | Offline number lookup</title>
<style>{styles}</style>
</head>
<body>
<header id="lab">
<div class="shell">
<div class="lab-id">{logo}<span>IMS</span></div>
<div class="lab-badge">Offline preview</div>
<label for="case">Example <select id="case"></select></label>
</div></header>
<div class="lab-caption"><div class="shell">
<p>Choose an example to load its fictional number. These records stay on this device. No request reaches the network.</p>
<p id="lab-note" aria-live="polite"></p>
</div></div>
<noscript>This example requires local JavaScript.</noscript>
<div id="page"></div>
<script>{script}</script>
</body>
</html>
"""


BANNER = """
#lab {background:#0b5068;color:#fff}
#lab .shell {display:flex; align-items:center; gap:10px 24px; padding:14px 0; flex-wrap:wrap}
.lab-id {display:flex;gap:8px;align-items:center}
.lab-id svg {width:145px;display:block}
.lab-id span {font-weight:600;letter-spacing:.09em;border-left:1px solid #a1c9d6;padding-left:10px}
.lab-badge {border:1px solid #d5f0a6;border-radius:5px;font-size:13px;padding:2px 9px;color:#e3ffb0;font-weight:700}
#lab label {margin-left:auto;display:flex;gap:10px;align-items:center;font-size:14px;font-weight:600}
#case {padding:7px 12px;font:inherit;color:#114351;background:#fff;border:1px solid #7aadb8;border-radius:6px;min-width:0;flex:1}
#case:focus-visible {outline:3px solid #d5f2ad}
.lab-caption {background:white;color:#326073;font-size:14px;padding:10px 0}
.lab-caption p {margin:0}
#lab-note {color:#154756;font-weight:600;margin-top:3px}
#lab label {min-width:0}
#case {max-width:100%}
@media(max-width:720px){#lab label {margin-left:0;width:100%}#lab .shell{justify-content:space-between;column-gap:6px}.lab-id svg{width:115px}.lab-caption{font-size:13px}}
@media(max-width:480px){#lab label{display:grid;gap:4px;grid-template-columns:minmax(0,1fr)}#case{width:100%}}
"""


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("repo", type=Path, help="Trusted Hyperion checkout or tree containing internal/web/static/assets")
    p.add_argument("output", type=Path)
    args = p.parse_args()
    page = build(args.repo)
    args.output.write_text(page, encoding="utf-8")

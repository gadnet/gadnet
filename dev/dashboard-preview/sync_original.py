import gettext
import html
import re
from pathlib import Path

root = Path(__file__).resolve().parents[2]
source = (root / "router/api/templates/admin_dashboard.html").read_text()
page = Path(__file__).with_name("index.html")
text = page.read_text()
with (root / "router/locale/pl/LC_MESSAGES/messages.mo").open("rb") as stream:
    translate = gettext.GNUTranslations(stream).gettext


def clean(fragment: str) -> str:
    fragment = re.sub(
        r"{{\s*_\('([^']*)'\)\s*}}", lambda m: html.escape(translate(m[1])), fragment
    )
    fragment = re.sub(r"{%.*?%}", "", fragment, flags=re.DOTALL)
    fragment = re.sub(r"{{.*?}}", "", fragment, flags=re.DOTALL)
    return fragment.replace("/static/", "/api/static/")


top = source[
    source.index('<div class="gn-home gn-topbar">') : source.index(
        '<section id="overview"'
    )
]
header = source[
    source.index('<section id="overview"') : source.index(
        '<dialog id="voiceCaptureDialog"'
    )
]
header = header.replace(" disabled hidden", "").replace(
    ' id="voiceSettings"', ' hidden id="voiceSettings"'
)
header += "</div></section>"
verdict = source[
    source.index('<div class="overview-verdict">') : source.index(
        '<div class="overview-stats">'
    )
]
verdict = verdict.replace(
    '{% include "partials/security_news.html" %}',
    (root / "router/api/templates/partials/security_news.html")
    .read_text()
    .replace(
        'aria-label="Wiadomości ze świata bezpieczeństwa" hidden',
        'aria-label="Wiadomości ze świata bezpieczeństwa"',
    ),
)
header = header.replace("</div></section>", "</div>" + verdict + "</section>")
a = text.index('<div class="gn-toolbar">')
b = text.index('<div class="preview-scenarios">', a)
text = text[:a] + clean(top + header) + text[b:]
a = text.index('<section id="verdict"')
b = text.index("</section>", a) + len("</section>")
text = text[:a] + text[b:]
a = text.index('<dialog id="system-drawer"')
b = text.index("</dialog>", a) + len("</dialog>")
old = text[a:b]
system = old[
    old.index('<section id="system-panel"') : old.index('<section id="logs-panel"')
]
logs = old[old.index('<section id="logs-panel"') : old.rindex("</dialog>")]
drawer = source[
    source.index('<dialog id="gn-system-drawer"') : source.index(
        '<div id="gn-legacy-workspace"'
    )
]
drawer = (
    clean(drawer)
    .replace('<div id="gn-system-content"></div>', system)
    .replace('<div id="gn-logs-content"></div>', logs)
)
text = text[:a] + drawer + text[b:]
styles = ["framework", "main", "admin-header", "admin-pages"]
links = "".join(
    f'<link rel="stylesheet" href="/api/static/css/{name}.css">' for name in styles
)
text = text.replace(
    '<link rel="stylesheet" href="/api/static/css/dashboard-home.css">',
    links
    + '<link rel="stylesheet" href="/api/static/css/dashboard-home.css"><link rel="stylesheet" href="/api/static/css/dashboard-preview.css">',
)
text = text.replace(
    "</style>",
    "#person-info a.person-fact{padding:8px 10px;border-radius:6px}.gn-aside .gn-links a{padding:10px;border-radius:6px}.gn-aside .gn-links a:hover{background:#1c334a}#dashboard .overview-header{display:flex;align-items:center;justify-content:space-between}#overview-title{margin:0}#gn-inventory-state{font-size:12px}.gn-home .gn-card{margin-bottom:0}#gn-system-drawer [hidden]{display:none!important}</style>",
)
text = text.replace("preview.js?v=6", "preview.js?v=7")
page.write_text(text)

import re

with open("C:/app/alpine/api/templates/admin_dashboard.html", encoding="utf-8") as f:
    content = f.read()

matches = re.findall(r"\{\{\s*_\('([^']+)'\)\s*\}\}", content)
matches += re.findall(r'\{\{\s*_\("([^"]+)"\)\s*\}\}', content)

with open(
    "C:/app/alpine/router/locale/pl/LC_MESSAGES/messages.po", encoding="utf-8"
) as f:
    po_content = f.read()

missing = []
for key in set(matches):
    if f'msgid "{key}"' not in po_content:
        missing.append(key)

print("Missing in PO:")
for m in sorted(missing):
    print(m)

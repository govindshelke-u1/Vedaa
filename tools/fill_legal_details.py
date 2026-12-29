"""
Fills the business details into the legal pages.

1. Open legal-details.json and replace every value that starts with "FILL:".
2. Run this file:   python tools/fill_legal_details.py   (from the project folder; this file and the JSON live in a "tools"
   folder OUTSIDE Front-End, so they are never published on the website)
It can be run again whenever you change a value.
"""
import json, re, sys, html
from pathlib import Path

here = Path(__file__).parent
# The legal pages are found next to this file, or in the Front-End folder next to the "tools" folder.
folder = here if (here / "terms.html").exists() else here.parent / "Front-End"
PAGES = ["terms.html", "privacy.html", "refund-policy.html", "contact.html", "pricing.html"]
details = json.loads((here / "legal-details.json").read_text(encoding="utf-8"))
details = {k: str(v).strip() for k, v in details.items() if not k.startswith("_")}

missing = sorted(k for k, v in details.items() if not v or v.upper().startswith("FILL"))
pattern = re.compile(r'(<span data-v="([A-Z0-9_]+)">)(.*?)(</span>)', re.S)

def replace_in(text):
    def sub(m):
        key = m.group(2)
        if key in details and key not in missing:
            return m.group(1) + html.escape(details[key], quote=False) + m.group(4)
        return m.group(1) + "{{" + key + "}}" + m.group(4)
    return pattern.sub(sub, text)

for name in PAGES:
    path = folder / name
    if not path.exists():
        print("Skipped (not found):", name)
        continue
    path.write_text(replace_in(path.read_text(encoding="utf-8")), encoding="utf-8")
    print("Updated:", name)

if missing:
    print("\nStill to fill in legal-details.json (" + str(len(missing)) + "):")
    for k in missing:
        print("  -", k)
    print("\nThe pages show these in red and a DRAFT banner until they are filled in.")
else:
    print("\nAll details are filled in. The DRAFT banner will no longer show.")

import argparse
import hashlib
import json
import sqlite3
import unicodedata
import urllib.request
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    out = Path(__file__).resolve().parents[2] / "router/api/data/keyword_dictionary"
    out.mkdir(parents=True, exist_ok=True)
    sources = {}
    for name in ("pl_PL.aff", "pl_PL.dic", "README_pl.txt"):
        url = f"https://raw.githubusercontent.com/LibreOffice/dictionaries/{args.revision}/pl_PL/{name}"
        with urllib.request.urlopen(url, timeout=60) as response:
            sources[name] = response.read()
    (out / "NOTICE.txt").write_bytes(sources["README_pl.txt"].rstrip(b"\r\n") + b"\n")
    rules = []
    for line in sources["pl_PL.aff"].decode("iso8859-2").splitlines():
        parts = line.split()
        if parts and parts[0] == "SFX" and len(parts) >= 5:
            _, flag, strip, add, condition = parts[:5]
            if "/" in add:
                raise ValueError("Continuation flags need a dictionary reader update")
            rules.append(
                [
                    flag,
                    "" if strip == "0" else strip,
                    "" if add == "0" else add,
                    condition,
                ]
            )
    (out / "suffixes.json").write_text(
        json.dumps(rules, ensure_ascii=False, separators=(",", ":")), encoding="utf-8"
    )
    path = out / "pl.sqlite"
    path.unlink(missing_ok=True)
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE words (folded TEXT, stem TEXT, flags TEXT, PRIMARY KEY (folded, stem)) WITHOUT ROWID"
        )
        rows = []
        for line in sources["pl_PL.dic"].decode("iso8859-2").splitlines()[1:]:
            value = line.split()[0]
            stem, _, flags = value.partition("/")
            folded = (
                "".join(
                    c
                    for c in unicodedata.normalize("NFKD", stem)
                    if not unicodedata.category(c).startswith("M")
                )
                .replace("ł", "l")
                .replace("Ł", "L")
                .lower()
            )
            rows.append((folded, stem, flags))
        db.executemany("INSERT OR REPLACE INTO words VALUES (?, ?, ?)", rows)
        db.commit()
        db.execute("VACUUM")
    (out / "source.json").write_text(
        json.dumps(
            {
                "project": "LibreOffice/dictionaries: pl_PL (SJP)",
                "revision": args.revision,
                "license": "Apache-2.0 (one of the upstream license choices)",
                "sha256": {
                    name: hashlib.sha256(data).hexdigest()
                    for name, data in sources.items()
                },
                "rules": "Suffix forms only; negating prefixes are deliberately excluded.",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        f"{len(rows)} dictionary stems, {len(rules)} suffix rules, {path.stat().st_size} bytes"
    )


if __name__ == "__main__":
    main()
